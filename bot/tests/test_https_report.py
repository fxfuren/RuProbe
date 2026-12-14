import pytest

from ruprobe_bot.agent_client import JobProgress, JobSnapshot
from ruprobe_bot.classifier import classify
from ruprobe_bot.db import Database
from ruprobe_bot.models import CheckStatus, TargetKind, VerdictClass
from ruprobe_bot.registry import RegistryHit
from ruprobe_bot.rendering import build_rich_message, build_short_report
from ruprobe_bot.service import CheckReport, TargetReport, create_check, save_results
from ruprobe_bot.settings import Settings


def cards(item):
    report = CheckReport(1, CheckStatus.DONE, 'test', [item])
    return (build_short_report(report, observation='test'),
            str(build_rich_message(report, observation='test').model_dump()))


@pytest.mark.parametrize('code,meaning', [(200, 'успешный ответ'), (204, 'успешный ответ'),
    (302, 'перенаправление'), (399, 'перенаправление'), (403, 'ошибка'),
    (404, 'ошибка'), (500, 'ошибка')])
def test_https_only(code, meaning):
    raw = {'tls_full': {'tls_handshake': True, 'http_status': code}}
    item = TargetReport('a.example', 'domain', classify(raw), raw=raw)
    assert item.classification.klass == (VerdictClass.AVAILABLE if code < 400 else VerdictClass.HTTP_ERROR)
    for text in cards(item):
        assert f'{meaning} HTTP {code}' in text
        assert 'подлинн' not in text


@pytest.mark.parametrize('tls,expected', [(None, 'недостаточно данных'),
    ({'error': 'tls: failed to verify certificate: x509: invalid'}, 'Ошибка проверки сертификата'),
    ({'error': 'context canceled'}, 'Проверка HTTPS отменена'),
    ({'timeout_happened': True}, 'Таймаут запроса HTTPS')])
def test_started_or_legacy(tls, expected):
    raw = {'tcp': {'connected': True}}
    if tls:
        raw['tls_full'] = tls
    for text in cards(TargetReport('a.example', 'domain', classify(raw), raw=raw)):
        assert expected in text
        assert 'истекло время задания' not in text
        assert 'блокировка' not in text


def test_background_deadline_without_skip():
    raw = {'tcp': {'connected': True}, 'udp': {'error': 'context deadline exceeded'},
           'tls_full': {'tls_handshake': True, 'http_status': 200}}
    for text in cards(TargetReport('a.example', 'domain', classify(raw), raw=raw)):
        assert 'HTTP 200' in text and 'Диагностика неполная' in text


async def test_wire_deadlines_and_registry_outage(tmp_path):
    tcp = {'connected': True}
    rows = [dict(target='a.example', kind='domain', facts={'tcp': tcp,
                 'tls_full': {'tls_handshake': True, 'http_status': 200, 'total_ms': 12}},
                 errors=['skipped: throughput: overall deadline exceeded']),
            dict(target='b.example', kind='domain', facts={'tcp': tcp},
                 errors=['skipped: tls_full: overall deadline exceeded'])]
    snapshot = JobSnapshot('j', 'done', progress=JobProgress(completed=2, total=2), results=rows)
    db = Database(Settings(BOT_TOKEN='test', DB_PATH=tmp_path / 'test.sqlite3'))
    try:
        await db.create_all()
        point = await db.ensure_observation_point()
        key = await create_check(db, target_value='a.example', target_kind=TargetKind.DOMAIN,
                                 observation_point_id=point.id)
        ok, skipped = await save_results(db, key, snapshot, RegistryHit(listed=False, known=False))
    finally:
        await db.dispose()
    assert ok.classification.klass is VerdictClass.AVAILABLE
    assert ok.classification == classify(rows[0]['facts'])
    for text in cards(ok):
        assert 'HTTP 200' in text and 'Диагностика неполная' in text
        assert ok.registry_note and ok.registry_note in text
    assert skipped.classification.klass is VerdictClass.INSUFFICIENT_DATA
    assert 'https_incomplete' in {s.code for s in skipped.classification.signals}
    for text in cards(skipped):
        assert 'Проверка HTTPS не завершена: истекло время задания' in text
        assert 'блокировка' not in text
