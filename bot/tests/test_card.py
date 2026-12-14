import zlib

import pytest

from ruprobe_bot.card import card, map_png, map_text


def render(facts):
    return card('a.example', facts, {'region': 'Москва', 'operator': 'Сеть'}, '2026-01-01T10:00:00Z')


@pytest.mark.parametrize('code, meaning', [
    (200, 'Сайт доступен'), (302, 'Перенаправление'),
    (403, 'Сайт ответил с ошибкой'), (500, 'Сайт ответил с ошибкой'),
])
def test_http_response_survives_partial_measurement(code, meaning):
    text = render({'tls_full': {'http_status': code, 'total_ms': 12.5},
                   'diagnostics': {'errors': ['skipped: throughput: overall deadline exceeded']}})
    assert text == f'a.example\n{meaning}\n\nICMP: —\nTCP: —\nHTTP: {code}'


@pytest.mark.parametrize('facts, expected', [
    ({}, 'нет данных'),
    ({'error': 'agent failed'}, 'нет данных'),
    ({'tls_full': {'error': 'context canceled'}}, 'проверка отменена'),
    ({'tls_full': {'error': 'x509: invalid'}}, 'Ошибка проверки сертификата'),
    ({'tls_full': {'timeout_happened': True}}, 'недоступно с этой точки'),
    ({'diagnostics': {'errors': ['skipped: tls_full: overall deadline exceeded']}}, 'Время проверки истекло'),
])
def test_no_http(facts, expected):
    text = render(facts)
    assert expected in text and 'tls_full' not in text


def test_metrics():
    assert 'ICMP: 0/2' in render({'icmp': {'sent': 2, 'received': 0}})
    assert 'ICMP: —' in render({'icmp': {'method': 'tcp_fallback', 'alive': False}})
    assert 'ICMP: да\nTCP: нет' in render({'icmp': {'alive': True}, 'tcp': {'connected': False}})


def test_single_point_map(monkeypatch):
    text = map_text('Москва', 'Центральный федеральный округ')
    assert '1 точка' in text and '%' not in text and 'ЦФО' in text
    assert 'ЦФО' not in text.split('Нет данных:')[1]
    assert map_png('Москва', None) is None
    assert map_png('Москва', 'Москва') is None
    png = map_png('Москва', 'ЦФО')
    assert png.startswith(b'\x89PNG\r\n\x1a\n')
    pixels = zlib.decompress(png.split(b'IDAT', 1)[1])
    assert len(pixels) == 641 * 288
    assert pixels[78 * 641 + 7] == 2 and pixels[78 * 641 + 135] == 1
    def fail_encoding(_):
        raise zlib.error('encoding failed')

    monkeypatch.setattr(zlib, 'compress', fail_encoding)
    assert map_png('Москва', 'ЦФО') is None


def test_groups_exclude_unknown():
    rows = [dict(district='ЦФО', operator='A', available=v) for v in (True, False, None)]
    rows.extend([dict(district='ЦФО', operator='B'), dict(district='ПФО', operator='A', available=True)])
    text = map_text(rows, None)
    assert 'ЦФО · A: доступно 1/2, нет данных: 1' in text
    assert 'ЦФО · B: доступно —, нет данных: 1' in text
    assert 'ПФО · A: доступно 1/1' in text
