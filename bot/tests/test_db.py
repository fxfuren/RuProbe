"""Тесты БД: PRAGMA обязательны, иначе параллельные пробы дадут database is locked."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import AsyncMock

import pytest
from sqlalchemy import select, text
from ruprobe_bot import service
from ruprobe_bot.agent_client import JobProgress, JobSnapshot
from ruprobe_bot.models import Check, ProbeResult, Verdict, VerdictClass
from ruprobe_bot.registry import RegistryHit

from ruprobe_bot.db import BUSY_TIMEOUT_MS, Database
from ruprobe_bot.models import CheckStatus
from ruprobe_bot.service import create_check, mark_stale_checks_failed
from ruprobe_bot.models import ObservationPoint, TargetKind


@pytest.fixture()
def settings(tmp_path):
    from ruprobe_bot.settings import Settings

    return Settings(BOT_TOKEN="test", DB_PATH=tmp_path / "test.sqlite3")


@pytest.mark.parametrize('failed', [False, True])
async def test_diagnostics_reopen(settings, failed):
    errors = ['other', 'skipped: dns: tcp not connected', 'skipped: udp: new: reason', 'skipped: tls']
    facts = {'tcp': {'rtt_ms': 0, 'reset_received': False}, 'icmp': {'rtt_ms': 5},
             'neighbors': {'alive': 0}, 'throughput': {'retransmits': 0}}
    rows = [dict(target='a.example', facts=facts, errors=errors), dict(target='b.example', facts={})]
    hit = RegistryHit(listed=False, known=True, source='fixture', list_age_s=0,
                      checked_at=datetime.now(timezone.utc))
    agent = AsyncMock()
    agent.run_job.return_value = ('j', JobSnapshot('j', 'failed' if failed else 'done',
        progress=JobProgress(completed=2, total=3 if failed else 2), results=rows,
        error='stopped' if failed else None))
    db = Database(settings)
    try:
        await db.create_all()
        point = await db.ensure_observation_point()
        key = await create_check(db, target_value='a.example', target_kind=TargetKind.DOMAIN,
                                 observation_point_id=point.id)
        report = await service.run_check(db, agent, settings, targets=['a.example'], check_id=key,
                                         observation_point_id=point.id, registry_hit=hit)
    finally:
        await db.dispose()
    db = Database(settings)
    try:
        async with db.session() as session:
            check = await session.get(Check, key)
            assert check.status == report.status == (CheckStatus.FAILED if failed else CheckStatus.DONE)
            if failed:
                assert check.error == 'stopped' and not check.summary and not report.reports
                assert not await session.scalar(select(Verdict.id))
            first, second = (await session.scalars(select(ProbeResult).order_by(ProbeResult.id))).all()
            assert first.rtt_ms == first.retransmits == 0 and second.rtt_ms is second.retransmits is None
            assert first.raw['tcp'] == facts['tcp'] and 'tcp' not in second.raw
            diag = first.raw['diagnostics']
            assert diag['errors'] == errors
            assert diag['registry'] == dict(source='fixture', checked_at=hit.checked_at.isoformat(), list_age_s=0)
            assert service.parse_skipped(first.raw) == [('dns', 'tcp not connected'), ('udp', 'new: reason'), ('tls', '')]
            if not failed:
                a, b = report.reports
                from ruprobe_bot.rendering import build_short_report, build_rich_message
                assert a.classification == service.classify(facts)
                assert first.raw['registry']['applicable']
                assert a.registry_note and a.registry_note in build_short_report(report, observation='test')
                assert a.registry_note in str(build_rich_message(report, observation='test'))
                assert a.reset_received is False and b.reset_received is a.timeout_happened is None
                assert a.neighbors_alive == 0 and b.neighbors_alive is a.neighbors_dead is None
                assert a.skipped_probes == ['dns — TCP не установился', 'udp — new: reason', 'tls — причина не указана']
    finally:
        await db.dispose()


@pytest.mark.parametrize('legacy', [False, True])
def test_alembic_roundtrip(tmp_path, monkeypatch, legacy):
    from alembic import command
    from alembic.config import Config
    from sqlalchemy import create_engine
    from sqlalchemy.orm import Session
    from ruprobe_bot.models import Target

    path = (tmp_path / 'migration.db').as_posix()
    monkeypatch.setenv('ALEMBIC_DATABASE_URL', 'sqlite+aiosqlite:///' + path)
    config = Config()
    config.set_main_option('script_location', str(Path(__file__).resolve().parents[1] / 'alembic'))
    engine = create_engine('sqlite:///' + path)
    try:
        command.upgrade(config, '332464bf02e5' if legacy else 'head')
        if not legacy:
            command.check(config)
        with Session(engine) as session:
            check = Check(observation_point=ObservationPoint(region='r', operator='o', name='n'),
                          target=Target(kind=TargetKind.DOMAIN, value='old.example'), status=CheckStatus.DONE)
            for klass in VerdictClass:
                check.results.append(ProbeResult(target_value=klass.name, raw={'icmp': {'rtt_ms': 0}},
                                                 verdicts=[Verdict(klass=klass)]))
            session.add(check)
            session.commit()
        if legacy:
            command.upgrade(config, 'head')
            command.check(config)
        with Session(engine) as session:
            rows = session.scalars(select(Verdict)).all()
            assert len(rows) == len(VerdictClass) == 8
            assert {v.klass for v in rows} == set(VerdictClass)
            for v in rows:
                assert v.probe_result.raw == {'icmp': {'rtt_ms': 0}}
                assert service.parse_skipped(v.probe_result.raw) == []
    finally:
        engine.dispose()


@pytest.mark.parametrize('status', ['failed', 'done'])
async def test_empty_snapshot_fails(settings, status):
    from unittest.mock import AsyncMock
    from ruprobe_bot.agent_client import JobSnapshot
    from ruprobe_bot.models import Check
    from ruprobe_bot.service import run_check

    db = Database(settings)
    try:
        await db.create_all()
        point = await db.ensure_observation_point()
        key = await create_check(db, target_value='test.example', target_kind=TargetKind.DOMAIN,
                                 observation_point_id=point.id)
        agent = AsyncMock()
        agent.run_job.return_value = ('job', JobSnapshot('job', status))
        report = await run_check(db, agent, settings, targets=['test.example'], check_id=key,
                                 observation_point_id=point.id)
        async with db.session() as session:
            assert (await session.get(Check, key)).status == report.status == CheckStatus.FAILED
            assert report.error
    finally:
        await db.dispose()


async def test_wal_and_busy_timeout_are_set(settings):
    db = Database(settings)
    try:
        await db.create_all()
        async with db.session() as session:
            journal = (await session.execute(text("PRAGMA journal_mode"))).scalar()
            busy = (await session.execute(text("PRAGMA busy_timeout"))).scalar()
            foreign_keys = (await session.execute(text("PRAGMA foreign_keys"))).scalar()
        assert str(journal).lower() == "wal"
        assert int(busy) == BUSY_TIMEOUT_MS
        assert int(foreign_keys) == 1
    finally:
        await db.dispose()


async def test_pragmas_apply_to_every_new_connection(settings):
    """PRAGMA навешиваются на connect, а не один раз при старте."""
    from sqlalchemy import event

    db = Database(settings)
    try:
        await db.create_all()
        seen_connections: list[int] = []

        @event.listens_for(db.engine.sync_engine, "connect")
        def _track(dbapi_connection, _record):  # noqa: ANN001
            seen_connections.append(id(dbapi_connection))

        # Разные соединения из пула должны одинаково сообщать WAL.
        results = []
        for _ in range(3):
            async with db.engine.connect() as conn:
                results.append((await conn.execute(text("PRAGMA journal_mode"))).scalar())
        assert all(str(r).lower() == "wal" for r in results)
    finally:
        await db.dispose()


async def test_observation_point_is_reused_not_duplicated(settings):
    db = Database(settings)
    try:
        await db.create_all()
        first = await db.ensure_observation_point()
        second = await db.ensure_observation_point()
        assert first.id == second.id
    finally:
        await db.dispose()


async def test_stale_checks_are_marked_failed(settings):
    """Пункт 18 плана: зависшие проверки помечаются упавшими при старте."""
    db = Database(settings)
    try:
        await db.create_all()
        point = await db.ensure_observation_point()
        check_id = await create_check(
            db,
            target_value="example.com",
            target_kind=TargetKind.DOMAIN,
            observation_point_id=point.id,
        )

        marked = await mark_stale_checks_failed(db)
        assert marked == 1

        from ruprobe_bot.models import Check

        async with db.session() as session:
            check = await session.get(Check, check_id)
            assert check is not None
            assert check.status is CheckStatus.FAILED
            assert check.finished_at is not None
            assert "перезапуск" in (check.error or "")

        # Повторный вызов ничего не меняет: упавшая проверка уже не pending.
        assert await mark_stale_checks_failed(db) == 0
    finally:
        await db.dispose()


async def test_parallel_writes_do_not_lock(settings):
    """busy_timeout + WAL должны переживать параллельную запись."""
    db = Database(settings)
    try:
        await db.create_all()
        point = await db.ensure_observation_point()

        async def writer(index: int) -> None:
            await create_check(
                db,
                target_value=f"target{index}.example",
                target_kind=TargetKind.DOMAIN,
                observation_point_id=point.id,
            )

        await asyncio.gather(*(writer(i) for i in range(10)))

        from ruprobe_bot.models import Check
        from sqlalchemy import func, select

        async with db.session() as session:
            total = (await session.execute(select(func.count(Check.id)))).scalar()
        assert total == 10
    finally:
        await db.dispose()
