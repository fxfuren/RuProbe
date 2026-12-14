import asyncio
import json
import os
import socket
from unittest.mock import AsyncMock, Mock
from pathlib import Path
import subprocess
import sys

import httpx
import pytest
from aiogram import Router
from sqlalchemy import select

from ruprobe_bot import handlers
from ruprobe_bot.agent_client import AgentClient
from ruprobe_bot.db import Database
from ruprobe_bot.models import ProbeResult, Target, Verdict, VerdictClass
from ruprobe_bot.models import Check, CheckStatus, TargetKind
from ruprobe_bot.service import create_check
from ruprobe_bot.settings import Settings


def test_network_guard():
    with pytest.raises(AssertionError):
        socket.getaddrinfo('agent.invalid', 443)
    with socket.socket(type=socket.SOCK_DGRAM) as sock:
        for args in [(), (0,)]:
            with pytest.raises(AssertionError):
                sock.sendto(b'', *args, ('192.0.2.1', 53))


async def test_input_to_sqlite_and_both_reports(tmp_path, monkeypatch):
    settings = Settings(BOT_TOKEN='test', DB_PATH=tmp_path / 'flow.sqlite3')
    target = '192.0.2.0/30'
    rows = [dict(target=f'192.0.2.{i}', facts={'tcp': {'rtt_ms': 10 + i}}) for i in (1, 2)]

    def respond(request):
        if request.method == 'POST':
            assert json.loads(request.content)['targets'] == [target]
            return httpx.Response(202, json=dict(job_id='flow', total=2))
        assert request.method == 'GET' and request.url.path == '/jobs/flow'
        return httpx.Response(200, json=dict(job_id='flow', status='done', results=rows,
                                             progress=dict(completed=2, total=2)))

    bot = AsyncMock()
    bot.send_rich_message.return_value = Mock(message_id=8)
    message = Mock(text=f' {target} ', bot=bot, answer=AsyncMock(return_value=Mock(message_id=7)))
    message.chat.id = 42
    tasks = []

    def schedule(coro):
        task = asyncio.create_task(coro)
        tasks.append(task)
        return task

    monkeypatch.setattr(handlers, 'router', Router())
    monkeypatch.setattr(handlers, 'asyncio', Mock(wraps=asyncio, create_task=schedule))
    db = Database(settings)
    try:
        await db.create_all()
        async with httpx.AsyncClient(base_url='https://agent.invalid', transport=httpx.MockTransport(respond)) as http:
            monkeypatch.setattr(handlers, 'AgentClient', lambda *a, **kw: AgentClient(str(http.base_url), client=http))
            router = handlers.build_router(db, settings)
            await router.message.trigger(message, bot=bot, state=AsyncMock(), raw_state=None)
            task, = tasks
            await asyncio.wait_for(task, 5)
    finally:
        await db.dispose()

    db = Database(settings)
    try:
        async with db.session() as session:
            check = (await session.scalars(select(Check))).one()
            assert (check.status, check.agent_job_id, check.chat_id) == (CheckStatus.DONE, 'flow', 42)
            assert (await session.get(Target, check.target_id)).value == target
            results = (await session.scalars(select(ProbeResult).where(
                ProbeResult.check_id == check.id).order_by(ProbeResult.target_value))).all()
            short = bot.send_message.await_args.kwargs['text']
            rich = bot.send_rich_message.await_args.kwargs['rich_message'].model_dump_json()
            for result, row in zip(results, rows, strict=True):
                assert result.target_value == row['target']
                assert result.raw['tcp'] == row['facts']['tcp']
                verdict = (await session.scalars(select(Verdict).where(Verdict.probe_result_id == result.id))).one()
                assert verdict.klass == VerdictClass.INSUFFICIENT_DATA
                for report in (short, rich):
                    assert result.target_value in report and f'{result.rtt_ms:.0f} мс' in report
    finally:
        await db.dispose()


async def test_script_ignores_inherited_database(tmp_path):
    script = Path(__file__).resolve().parents[2] / 'tools' / 'integration_check.py'
    path = tmp_path / 'control.sqlite3'
    db = Database(Settings(BOT_TOKEN='test', DB_PATH=path))
    try:
        await db.create_all()
        point = await db.ensure_observation_point()
        key = await create_check(db, target_value='control.example', target_kind=TargetKind.DOMAIN,
                                 observation_point_id=point.id)
        subprocess.run([sys.executable, '-B', str(script)], cwd=tmp_path, check=True,
                       env=dict(os.environ, DB_PATH=str(path)), timeout=60)
        async with db.session() as session:
            assert (await session.get(Check, key)).status == CheckStatus.PENDING
    finally:
        await db.dispose()
