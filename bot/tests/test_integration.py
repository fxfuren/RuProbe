import os
from pathlib import Path
import subprocess
import sys

from ruprobe_bot.db import Database
from ruprobe_bot.models import Check, CheckStatus, TargetKind
from ruprobe_bot.service import create_check
from ruprobe_bot.settings import Settings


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
