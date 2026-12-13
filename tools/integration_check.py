"""Автономная проверка: синтетический ответ → SQLite → оба отчёта."""

import asyncio
import ipaddress
import socket
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import AsyncMock, Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'bot' / 'src'))

from ruprobe_bot.agent_client import AgentClient, JobProgress, JobSnapshot
from ruprobe_bot.db import Database
from ruprobe_bot.models import Check, CheckStatus, TargetKind
from ruprobe_bot.registry import BlockRegistry
from ruprobe_bot.rendering import build_rich_message, build_short_report, enforce_limits
from ruprobe_bot.service import create_check, mark_stale_checks_failed, run_check
from ruprobe_bot.settings import Settings


def offline(event, args):
    if event in ('socket.connect', 'socket.sendto', 'socket.getaddrinfo'):
        host = args[0] if event == 'socket.getaddrinfo' else args[1][0]
        if not ipaddress.ip_address(host).is_loopback:
            raise AssertionError('External network disabled')


async def main(root):
    settings = Settings(_env_file=None, BOT_TOKEN='test', DB_PATH=root / 'test.sqlite3',
                        AGENT_URL='http://127.0.0.1:8080')
    db = Database(settings)
    registry = Mock(spec=BlockRegistry, cache_path=root / 'registry.txt')
    registry.lookup.return_value = None
    telegram = AsyncMock()
    agent = AsyncMock(spec=AgentClient)
    target = 'a-b.example'
    snapshot = JobSnapshot('local', 'done', JobProgress(1, 1), [
        {'target': target, 'facts': {'tcp': {'connected': True, 'rtt_ms': 167.521}}, 'errors': []}
    ])

    async def simulate(targets, **kwargs):
        assert targets == [target]
        if callback := kwargs.get('on_accepted'):
            await callback(snapshot.job_id)
        return snapshot.job_id, snapshot

    agent.run_job.side_effect = simulate
    try:
        await db.create_all()
        point = await db.ensure_observation_point()
        key = await create_check(db, target_value=target, target_kind=TargetKind.DOMAIN,
                                 observation_point_id=point.id)
        report = await run_check(db, agent, settings, targets=[target], check_id=key,
                                 observation_point_id=point.id, probes=['tcp'],
                                 registry_hit=registry.lookup(target))
        async with db.session() as session:
            check = await session.get(Check, key)
            if check.status != CheckStatus.DONE or len(report.reports) != 1:
                raise RuntimeError(report.error or 'Missing result')
        await telegram.send_message(build_short_report(report, observation=point.label()))
        await telegram.send_message(enforce_limits(build_rich_message(report, observation=point.label())))
        await create_check(db, target_value=target, target_kind=TargetKind.DOMAIN,
                           observation_point_id=point.id)
        if await mark_stale_checks_failed(db) != 1 or await mark_stale_checks_failed(db):
            raise RuntimeError('Recovery is not idempotent')
    finally:
        await db.dispose()


if __name__ == '__main__':
    sys.addaudithook(offline)
    with TemporaryDirectory() as directory:
        asyncio.run(main(Path(directory)))
