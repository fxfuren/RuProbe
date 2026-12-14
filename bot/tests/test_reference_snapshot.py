import sys
from contextlib import nullcontext
from datetime import timezone
from types import SimpleNamespace
from unittest.mock import Mock

from sqlalchemy import select

from ruprobe_bot.agent_client import JobProgress, JobSnapshot
from ruprobe_bot.classifier import classify
from ruprobe_bot.db import Database
from ruprobe_bot.models import ProbeResult, TargetKind
from ruprobe_bot.registry import RegistryHit
from ruprobe_bot.service import create_check, dns_text, report_from_result, save_results
from ruprobe_bot.settings import Settings


def test_legacy_dns():
    assert dns_text({}) == 'Нет данных DNS'
    assert 'В ответе DNS нет IPv4' in dns_text({'dns': {'addresses': ['::1', 'invalid']}})
    raw = {'dns': {'answers': [{'addresses': ['192.0.2.1', '192.0.2.1']}]},
           'registry': {'listed': False, 'complete': False, 'sources': ['a']}}
    text = dns_text(raw)
    assert text.count('192.0.2.1') == 1 and 'неизвестен' in text


async def test_address_snapshot(tmp_path, monkeypatch):
    settings = Settings(_env_file=None, DB_PATH=tmp_path / 'test.db', DISTRICT='ЦФО',
                        MMDB_ASN='asn.mmdb', MMDB_CITY='city.mmdb')
    a, b, v6 = '192.0.2.1', '192.0.2.2', '2001:db8::1'
    registry = Mock()
    registry.lookup_ip.side_effect = [
        RegistryHit(True, prefix=a + '/32', list_age_s=90000, source='a'),
        RegistryHit(False, sources=('a',)),
    ]

    def open_database(path):
        if path.endswith('asn.mmdb'):
            return nullcontext({a: {'autonomous_system_number': 64500,
                                    'autonomous_system_organization': 'Example'}})
        return nullcontext({a: {'city': {'names': {'ru': 'Омск'}}},
                            b: {'city': {'names': {'en': 'Perm'}}}})

    monkeypatch.setitem(sys.modules, 'maxminddb', SimpleNamespace(open_database=open_database))
    facts = {'dns': {'answers': [{'resolver': 'system', 'status': 'ok', 'addresses': [a, a, v6]},
                                 {'resolver': 'other', 'status': 'ok', 'addresses': [a, b]}]}}
    rows = [dict(target='a.example', kind='domain', facts=facts),
            dict(target=b, kind='net', facts={'tcp': {'rtt_ms': 0}})]
    db = Database(settings)
    try:
        await db.create_all()
        point = await db.ensure_observation_point()
        key = await create_check(db, target_value='a.example', target_kind=TargetKind.DOMAIN,
                                 observation_point_id=point.id)
        domain, direct = await save_results(db, key, JobSnapshot('j', 'done', JobProgress(2, 2), rows),
                                            registry=registry, settings=settings)
        assert [c.args[0] for c in registry.lookup_ip.call_args_list] == [a, b]
        assert domain.classification == classify(facts) and 'reference' not in facts
        assert domain.observed_at.tzinfo == timezone.utc and domain.complete
        assert domain.check_id == key and domain.observation_point_id == point.id
        assert domain.district == 'ЦФО' and not domain.registry_note
        assert list(direct.raw['reference']['addresses']) == [b]
        text = dns_text(domain.raw)
        assert all(s in text for s in ('AS64500', 'Example', 'Омск', 'Perm', v6, 'устарел', 'неизвестен'))
        assert 'Омск' not in dns_text(direct.raw)
        monkeypatch.setitem(sys.modules, 'maxminddb', None)
        async with db.session() as session:
            saved = await session.scalar(select(ProbeResult).order_by(ProbeResult.id))
            restored = report_from_result(saved, domain.classification)
            assert dns_text(restored.raw) == text and restored.observed_at == domain.observed_at
        key = await create_check(db, target_value='a.example', target_kind=TargetKind.DOMAIN,
                                 observation_point_id=point.id)
        result, = await save_results(db, key, JobSnapshot('k', 'done', JobProgress(1, 1), rows[:1]),
                                     settings=settings)
        assert result.classification == domain.classification and 'Омск' not in dns_text(result.raw)
    finally:
        await db.dispose()
