import asyncio
from unittest.mock import AsyncMock, Mock

import httpx
import pytest
from sqlalchemy import select, text

from ruprobe_bot import handlers, service
from ruprobe_bot.agent_client import AgentClient
from ruprobe_bot.db import Database
from ruprobe_bot.models import Check, CheckStatus, TargetKind
from ruprobe_bot.settings import Settings


@pytest.fixture
async def case(tmp_path):
    settings = Settings(BOT_TOKEN='test', DB_PATH=tmp_path / 'life.sqlite3')
    db = Database(settings)
    try:
        await db.create_all()
        point = await db.ensure_observation_point()
        key = await service.create_check(db, target_value='test.example', target_kind=TargetKind.DOMAIN,
                                         observation_point_id=point.id)
        yield db, settings, key, point.id
    finally:
        await db.dispose()


async def run(case, handler):
    db, settings, key, point = case
    async with httpx.AsyncClient(base_url='https://agent.example', transport=httpx.MockTransport(handler)) as http:
        return await service.run_check(db, AgentClient(str(http.base_url), client=http), settings,
                                       targets=['test.example'], check_id=key, observation_point_id=point)


def accepted(total=1):
    return httpx.Response(202, json={'job_id': 'j1', 'total': total})


def done(**changes):
    body = dict(job_id='j1', status='done', progress=dict(completed=1, total=1),
                results=[dict(target='test.example', facts={})])
    return httpx.Response(200, json={**body, **changes})


@pytest.mark.parametrize('cancel', [True, False])
async def test_accepted_before_first_get(case, cancel, caplog):
    db, _, key, _ = case
    caplog.set_level('INFO', logger=service.__name__)
    entered, release = asyncio.Event(), asyncio.Event()

    async def handler(request):
        if request.method == 'POST':
            return accepted(2)
        entered.set()
        await release.wait()
        return done(progress=dict(completed=2, total=2), results=[
            dict(target='one.example', facts={}), dict(target='two.example', facts={})])

    task = asyncio.create_task(run(case, handler))
    try:
        await asyncio.wait_for(entered.wait(), 5)
        async with db.session() as session:
            row = await session.get(Check, key)
            assert (row.status, row.agent_job_id) == (CheckStatus.RUNNING, 'j1')
        assert f'check_id={key} job_id=j1' in caplog.text and 'test.example' not in caplog.text
    finally:
        if cancel:
            task.cancel()
        release.set()
    if cancel:
        with pytest.raises(asyncio.CancelledError):
            await task
    else:
        report = await task
        assert report.status == CheckStatus.DONE and len(report.reports) == 2
    async with db.session() as session:
        row = await session.get(Check, key)
        assert row.status == (CheckStatus.FAILED if cancel else CheckStatus.DONE)
        assert bool(row.error) == cancel


@pytest.mark.parametrize('mode', ['404', 'invalid', 'unknown', 'failed', 'partial', 'changed_total',
                                  'bad_row', 'bad_id', 'incomplete', 'timeout', 'write'])
async def test_failure_report_matches_storage(case, mode):
    db, settings, key, _ = case
    settings = settings.model_copy(update={'poll_timeout_s': 0.1})
    if mode == 'write':
        async with db.engine.begin() as conn:
            await conn.execute(text("CREATE TRIGGER reject BEFORE INSERT ON verdicts BEGIN SELECT RAISE(ABORT,'test'); END"))

    async def handler(request):
        if request.method == 'POST':
            return accepted(2 if mode in ('changed_total', 'partial') else 1)
        if mode == 'timeout':
            await asyncio.sleep(0.25)
        return {
            '404': httpx.Response(404), 'invalid': httpx.Response(200, content=b'{'),
            'unknown': done(status='unexpected'), 'failed': done(status='failed', error='stopped'),
            'partial': done(progress=dict(completed=2, total=2)), 'bad_row': done(results=[{}]),
            'bad_id': done(job_id='other'), 'incomplete': done(progress=dict(completed=0, total=1)),
        }.get(mode, done())

    report = await run((db, settings, key, case[3]), handler)
    async with db.session() as session:
        row = await session.get(Check, key)
        assert row.status == report.status == CheckStatus.FAILED
        assert row.error == report.error and row.error and row.finished_at
        assert not report.reports
        assert await session.scalar(text('SELECT count(*) FROM probe_results')) == int(mode == 'failed')
        assert not await session.scalar(text('SELECT count(*) FROM verdicts'))


async def test_initial_delivery_failure(case):
    db, settings, _, _ = case
    message = Mock(answer=AsyncMock(side_effect=RuntimeError('offline')))
    message.chat.id = 42
    with pytest.raises(RuntimeError, match='offline'):
        await handlers._start_probe(message, 'test.example', db, settings, AsyncMock(), None)
    async with db.session() as session:
        row = await session.scalar(select(Check).where(Check.chat_id == 42))
        assert row.status == CheckStatus.FAILED and row.error


async def test_database_outage_recovered_once(case, caplog):
    db, _, key, _ = case
    async with db.engine.begin() as conn:
        await conn.execute(text("CREATE TRIGGER offline BEFORE UPDATE ON checks BEGIN SELECT RAISE(ABORT,'offline'); END"))
    report = await run(case, lambda req: accepted())
    assert report.status == CheckStatus.FAILED and report.error
    assert f'check_id={key}: не удалось записать FAILED' in caplog.text
    async with db.engine.begin() as conn:
        await conn.execute(text('DROP TRIGGER offline'))
    assert await service.mark_stale_checks_failed(db) == 1
    assert await service.mark_stale_checks_failed(db) == 0
    async with db.session() as session:
        assert (await session.get(Check, key)).status == CheckStatus.FAILED


async def test_background_setup_failure(case, monkeypatch):
    db, settings, key, _ = case
    monkeypatch.setattr(handlers, 'AgentClient', Mock(side_effect=RuntimeError('setup')))
    with pytest.raises(RuntimeError, match='setup'):
        await handlers._run_and_report(bot=AsyncMock(), db=db, settings=settings, check_id=key,
                                       target='test.example', observation='local', chat_id=1, status_message_id=2)
    async with db.session() as session:
        assert (await session.get(Check, key)).status == CheckStatus.FAILED


async def test_delivery_after_commit(case):
    db, _, key, _ = case
    report = await run(case, lambda req: accepted() if req.method == 'POST' else done())
    assert report.status == CheckStatus.DONE
    assert report.reports[0].classification.klass.name == 'INSUFFICIENT_DATA'
    bot = AsyncMock()
    bot.send_rich_message.side_effect = bot.send_message.side_effect = RuntimeError('offline')
    with pytest.raises(RuntimeError, match='offline'):
        await handlers._deliver_report(bot=bot, report=report, observation='local', chat_id=1, status_message_id=2)
    async with db.session() as session:
        assert (await session.get(Check, key)).status == CheckStatus.DONE
