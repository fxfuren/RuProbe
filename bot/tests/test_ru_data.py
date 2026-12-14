import json
from datetime import datetime, timezone

import pytest

from ruprobe_bot import ru_data


@pytest.fixture
def export(tmp_path, monkeypatch):
    monkeypatch.setattr(ru_data, '_now', lambda: datetime(2026, 12, 14, 12, tzinfo=timezone.utc))

    def save(*changes):
        base = dict(source='monitor', point_id='a', region='Москва', operator='ISP', country='RU',
                    observed_at='2026-12-14T12:00:00Z', target_type='domain', target='Example.org.',
                    protocol='https', status='ok', http_code=200)
        path = tmp_path / 'ru.json'
        rows = [base | change for change in changes]
        path.write_text(json.dumps(dict(schema_version=1, observations=rows)), encoding='utf-8')
        return path

    return save


def test_latest_and_history(export):
    path = export({}, dict(observed_at='2026-12-14T11:59:00Z', http_code=404),
                  dict(point_id='b', observed_at='2026-12-14T11:45:00+00:00', http_code=503),
                  dict(point_id='c', status='error', http_code=None))
    data = ru_data.snapshot(path, 'example.org', 'HTTPS')
    path.unlink()
    text = ru_data.format_ru(json.loads(json.dumps(data)))
    assert 'Ответивших точек: 2. Ошибок измерений: 1' in text
    assert 'Результаты различаются' in text and '404' not in text
    assert 'monitor' in text and '11:45:00' in text


@pytest.mark.parametrize('change', [
    dict(country='DE'), dict(target='sub.example.org'), dict(protocol='ssh', http_code=None),
    dict(observed_at='2026-12-14T11:44:59Z'), dict(observed_at='2026-12-14T12:00:01Z'),
    dict(observed_at='2026-12-14T12:00:00'), dict(observed_at='bad'), dict(status='unknown'),
    dict(http_code=600), dict(point_id=None), dict(target_type='ip'),
])
def test_exclusions(export, change):
    data = ru_data.snapshot(export(change), 'example.org', 'https')
    assert data['state'] == 'empty'
    assert ru_data.format_ru(data) == 'РФ: нет свежих данных'


def test_partial_network_and_exact_ip(export):
    path = export(*(dict(target_type='ip', target=f'192.0.2.{i}') for i in [3, 4, 7, 8]),
                  dict(target_type='ip', target='192.0.2.4', point_id='b'))
    data = ru_data.snapshot(path, '192.0.2.4/30', 'https')
    assert [r['target'] for r in data['observations']] == ['192.0.2.4', '192.0.2.7', '192.0.2.4']
    assert 'Адресов с данными: 2' in ru_data.format_ru(data)
    assert len(ru_data.snapshot(path, '192.0.2.7', 'https')['observations']) == 1


def test_disabled_and_bad_source(tmp_path):
    assert ru_data.format_ru(ru_data.snapshot(None, 'example.org', 'https')) == ''
    path = tmp_path / 'bad.json'
    for contents in (None, '{', '{"schema_version":2,"observations":[]}'):
        if contents:
            path.write_text(contents, encoding='utf-8')
        assert ru_data.snapshot(path, 'example.org', 'https')['state'] == 'source_error'
