"""Plain text and an offline tile map for saved observations only."""

from ipaddress import ip_address
import struct
import zlib
from collections import defaultdict

__all__ = ['card', 'map_text', 'map_png']


def _label(value):
    return ' '.join(str(value or '').split())[:256] or '—'


def _point(observation):
    if isinstance(observation, dict):
        return ' · '.join(_label(observation.get(k)) for k in ('region', 'operator'))
    return _label(observation)


def _metric(data, key):
    if data.get('method') == 'tcp_fallback' or 'cancel' in str(data.get('error')).lower():
        return '—'
    sent, received = data.get('sent'), data.get('received')
    if type(sent) is type(received) is int and sent > 0 and 0 <= received <= sent:
        return f'{received}/{sent}'
    value = data.get(key)
    return 'да' if value is True else 'нет' if value is False else '—'


def _https(facts, tls):
    code = tls.get('http_status')
    if type(code) is int and 200 <= code < 600:
        meaning = {2: 'Сайт доступен', 3: 'Перенаправление'}.get(code // 100, 'Сайт ответил с ошибкой')
        return meaning, str(code)
    error = str(tls.get('error', '')).lower()
    if 'certificate' in error or 'x509:' in error:
        return 'Ошибка проверки сертификата', 'нет'
    errors = (facts.get('diagnostics') or {}).get('errors') or facts.get('errors') or []
    skip = next((str(e).lower() for e in errors if str(e).startswith('skipped: tls_full:')), '')
    if 'cancel' in error + skip:
        return 'нет данных', '— (проверка отменена)'
    if skip:
        return 'Время проверки истекло' if 'deadline' in skip else 'нет данных', '—'
    if (tls.get('timeout_happened') or tls.get('reset_received') or
            any(s in error for s in ('connection refused', 'connection reset', 'timeout',
                                     'deadline exceeded', 'unreachable', 'handshake failure', 'eof'))):
        return 'недоступно с этой точки', 'нет'
    return 'нет данных', '—'


def card_parts(target, facts):
    try:
        ip_address(target)
        domain = False
    except ValueError:
        domain = True
    tls = facts.get('tls_full') or {}
    result, https = _https(facts, tls)
    icmp = _metric(facts.get('icmp') or {}, 'alive')
    tcp = _metric(facts.get('tcp') or {}, 'connected')
    rows = [('ICMP', icmp), ('TCP', tcp)]
    if domain or tls:
        rows.append(('HTTP', https))
    else:
        result = {'да': 'TCP-соединение установлено', 'нет': 'TCP-соединение не установлено'}.get(tcp, 'нет данных')
    return _label(target), result, rows


def card(target: str, facts: dict, observation: str | dict, timestamp: str) -> str:
    title, result, rows = card_parts(target, facts)
    return '\n'.join([title, result, '', *(f'{name}: {value}' for name, value in rows)])


# Original tile schematic and lettering by RuProbe, CC0 1.0; no geographic boundaries.
_TILES = {
    'СЗФО': ('Северо-Западный', 1, 0), 'ЦФО': ('Центральный', 0, 1),
    'ЮФО': ('Южный', 0, 2), 'СКФО': ('Северо-Кавказский', 1, 3),
    'ПФО': ('Приволжский', 1, 1), 'УФО': ('Уральский', 2, 1),
    'СФО': ('Сибирский', 3, 1), 'ДФО': ('Дальневосточный', 4, 0),
}


def _district(value):
    name = _label(value).lower().removesuffix(' федеральный округ').removesuffix(' фо')
    return next((k for k, (title, _, _) in _TILES.items() if name in (k.lower(), title.lower())), None)


def map_text(observation: str | dict | list, district: str | None) -> str:
    """A list represents unique points of one run, with district/operator and optional available: bool."""
    if isinstance(observation, list):
        groups = defaultdict(list)
        for row in observation:
            key = (_district(row.get('district')) or 'Округ не указан', _label(row.get('operator')))
            groups[key].append(row.get('available'))
        lines = ['Точки наблюдения: 1 точка' if len(observation) == 1 else f'Точек: {len(observation)}']
        for (area, operator), values in sorted(groups.items()):
            known = [v for v in values if type(v) is bool]
            ratio = f'{sum(known)}/{len(known)}' if known else '—'
            lines.append(f'{area} · {operator}: доступно {ratio}, нет данных: {len(values)-len(known)}')
        return '\n'.join(lines)[:2048]
    area = _district(district)
    missing = ', '.join(k for k in _TILES if k != area)
    return (f'1 точка: {_point(observation)}\n{area or "Округ не указан"}\n'
            f'Нет данных: {missing}\nСхема округов: RuProbe (CC0)')


# Five-bit rows, rendered at 4x scale without system fonts.
_FONT = {
    'С': (15, 16, 16, 16, 15), 'З': (30, 1, 14, 1, 30), 'Ф': (4, 31, 21, 31, 4),
    'О': (14, 17, 17, 17, 14), 'Ц': (18, 18, 18, 31, 1), 'Ю': (18, 21, 29, 21, 18),
    'К': (17, 18, 28, 18, 17), 'П': (31, 17, 17, 17, 17), 'У': (17, 17, 15, 1, 14),
    'Д': (6, 10, 10, 31, 17),
}


def _chunk(tag, data):
    return struct.pack('>I', len(data)) + tag + data + struct.pack('>I', zlib.crc32(tag + data))


def _png(area):
    width, height = 640, 288
    rows = [bytearray(width + 1) for _ in range(height)]  # leading PNG filter byte
    for label, (_, col, row) in _TILES.items():
        x, y = col * 128 + 7, row * 72 + 6
        for line in rows[y:y + 60]:
            line[x:x + 116] = bytes([2 if label == area else 1]) * 116
        for i, char in enumerate(label):
            left = x + 60 - 12 * len(label) + i * 24
            for j, bits in enumerate(_FONT[char]):
                pixels = bytes(3 if bits & (16 >> b) else 2 if label == area else 1
                               for b in range(5) for _ in range(4))
                for line in rows[y + 20 + j * 4:y + 24 + j * 4]:
                    line[left:left + 20] = pixels
    return (b'\x89PNG\r\n\x1a\n' + _chunk(b'IHDR', struct.pack('>IIBBBBB', width, height, 8, 3, 0, 0, 0))
            + _chunk(b'PLTE', bytes.fromhex('ffffff 687381 00695c ffffff'))
            + _chunk(b'tEXt', b'Author\0RuProbe (CC0 1.0)')
            + _chunk(b'IDAT', zlib.compress(b''.join(rows))) + _chunk(b'IEND', b''))


def map_png(observation: str | dict | list, district: str | None) -> bytes | None:
    area = _district(district)
    if not area or not observation or isinstance(observation, list):
        return None
    try:
        return _png(area)
    except Exception:
        return None
