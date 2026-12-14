import json
import os
import shutil
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture
def sandbox(tmp_path):
    bot = tmp_path / 'bot'
    bot.mkdir()
    for folder in ('src/ruprobe_bot', 'alembic'):
        shutil.copytree(ROOT / 'bot' / folder, bot / folder, ignore=shutil.ignore_patterns('__pycache__', '.env'))
    shutil.copy(ROOT / 'bot/alembic.ini', bot)
    shutil.copy(ROOT / 'compose.yaml', tmp_path)
    (tmp_path / '.env').write_text('BOT_TOKEN=fake\nDB_PATH=data/test.db\nREGISTRY_CACHE_PATH=data/cache\nTHROUGHPUT_BYTES=12345\n')
    keys = ('PATH', 'SYSTEMROOT', 'TEMP', 'TMP', 'HOME', 'USERPROFILE', 'PROGRAMFILES', 'PROGRAMDATA', 'PATHEXT')
    env = {k: os.environ[k] for k in keys if k in os.environ}
    return dict(env=dict(env, PYTHONPATH=str(bot / 'src')), text=True)


@pytest.mark.parametrize('folder', ['.', 'bot'])
def test_local(tmp_path, sandbox, folder):
    cwd = tmp_path / folder
    code = ('from ruprobe_bot.settings import Settings; s=Settings(); '
            'print(s.db_path); print(s.registry_cache_path); '
            'print(Settings(_env_file=None).db_path); print(Settings(_env_file=None).registry_cache_path)')
    paths = subprocess.check_output([sys.executable, '-c', code], cwd=cwd, **sandbox)
    assert paths.splitlines() == [str(tmp_path / p) for p in (
        'data/test.db', 'data/cache', '.tmp/ruprobe.sqlite3', '.tmp/registry_cache.txt')]


def test_migrations(tmp_path, sandbox):
    for folder, ini in [('.', 'bot/alembic.ini'), ('bot', 'alembic.ini')]:
        cmd = [sys.executable, '-m', 'alembic', '-c', ini, 'upgrade', 'head']
        subprocess.run(cmd, cwd=tmp_path / folder, check=True, **sandbox)
        with sqlite3.connect((tmp_path / 'data/test.db').as_uri() + '?mode=ro', uri=True) as db:
            assert db.execute('select * from alembic_version').fetchone()
    assert not (tmp_path / 'bot/data').exists()
    other = tmp_path / 'override.db'
    sandbox['env']['ALEMBIC_DATABASE_URL'] = f'sqlite+aiosqlite:///{other}'
    result = subprocess.run(cmd, cwd=tmp_path / 'bot', capture_output=True, check=True, **sandbox)
    assert other.exists() and 'ALEMBIC_DATABASE_URL' in result.stderr


@pytest.mark.skipif(not shutil.which('docker'), reason='Docker CLI unavailable')
def test_compose(tmp_path, sandbox):
    cmd = ['docker', 'compose', '--env-file', '.env', 'config', '--format', 'json']
    sandbox['env']['DOCKER_CONFIG'] = str(tmp_path / 'docker-config')
    bot = json.loads(subprocess.check_output(cmd, cwd=tmp_path, **sandbox))['services']['bot']
    env = bot['environment']
    assert env['REGISTRY_CACHE_PATH'] == '/data/registry_cache.txt'
    assert env['DB_PATH'] == '/data/ruprobe.sqlite3'
    assert env['AGENT_URL'] == 'http://agent:8080'
    assert env['THROUGHPUT_BYTES'] == '12345'
    assert any(v['source'] == 'ruprobe-data' and v['target'] == '/data' for v in bot['volumes'])
