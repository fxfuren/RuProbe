import asyncio
import json
from datetime import datetime, timezone
from unittest.mock import AsyncMock, Mock

import pytest
from sqlalchemy import select

from ruprobe_bot import handlers
from ruprobe_bot.agent_client import JobProgress, JobSnapshot
from ruprobe_bot.archive import bound_check, details, history, keyboard
from ruprobe_bot.db import Database
from ruprobe_bot.models import Check
from ruprobe_bot.settings import Settings


@pytest.mark.parametrize('fallback', [False, True])
async def test_delivery_and_restart(tmp_path, monkeypatch, fallback):
    source = tmp_path / 'ru.json'
    source.write_text(json.dumps(dict(schema_version=1, observations=[dict(
        observed_at=datetime.now(timezone.utc).isoformat(), source='saved-monitor',
        point_id='p', country='RU', region='region', operator='op', target_type='domain',
        target='test.example', protocol='https', status='ok', http_code=403)])))
    settings = Settings(_env_file=None, DB_PATH=tmp_path / 'test.db', NEW_CARD=True, RU_FILE=str(source))
    db = Database(settings)
    bot = AsyncMock()
    bot.send_rich_message.return_value = Mock(message_id=7)
    if fallback:
        bot.send_rich_message.side_effect = RuntimeError()
    bot.send_message.side_effect = [Mock(message_id=i) for i in range(7 if fallback else 8, 9)]
    agent = AsyncMock()
    agent.__aenter__.return_value = agent
    agent.run_job.return_value = ('j', JobSnapshot('j', 'done', JobProgress(1, 1), [dict(
        target='test.example', kind='domain', facts={'tls_full': {'http_status': 200, 'total_ms': 9}}
    )]))
    monkeypatch.setattr(handlers, 'AgentClient', Mock(return_value=agent))
    message = Mock(bot=bot, answer=AsyncMock(return_value=Mock(message_id=6)))
    message.chat.id = 42
    try:
        await db.create_all()
        scheduled = []
        original = handlers._schedule

        async def schedule(*args):
            task = await original(*args)
            scheduled.append(task)
            return task

        monkeypatch.setattr(handlers, '_schedule', schedule)
        await asyncio.gather(*(handlers._start_probe(message, 'test.example', db, settings, AsyncMock(), None)
                               for _ in range(2)))
        task, = scheduled
        assert await task
        async with db.session() as session:
            key = (await session.scalars(select(Check.id))).one()
        sends = bot.send_message.await_args_list
        assert len(sends) == 1 + int(fallback)
        assert 'report:map' not in bot.send_rich_message.await_args.kwargs['reply_markup'].model_dump_json()
        rich = str(bot.send_rich_message.await_args.kwargs['rich_message'])
        assert all(label in rich for label in ('ICMP', 'TCP', 'HTTP'))
        assert 'default' not in rich
        assert [b.text for row in keyboard(key, True).inline_keyboard for b in row] == ['Повторить']
        local = sends[0].kwargs['text'] if fallback else str(bot.send_rich_message.await_args.kwargs['rich_message'])
        assert '200' in local and '403' not in local
        assert sends[-1].kwargs['reply_parameters'].message_id == 7
        assert 'Результаты различаются' in sends[-1].kwargs['text']
        assert 'history' not in keyboard(key, False).model_dump_json()
    finally:
        await db.dispose()
    source.unlink()
    db = Database(settings)
    try:
        assert not await bound_check(db, key, 43, 7)
        assert not await bound_check(db, key, 42, 8)
        check = await bound_check(db, key, 42, 7)
        assert 'saved-monitor' in details(check)
        assert 'HTTP 200' in await history(db, check)
        assert 'saved-monitor' in await history(db, check)
        agent.run_job.assert_awaited_once()
    finally:
        await db.dispose()
