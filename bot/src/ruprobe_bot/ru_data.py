"""Read local monitoring exports: {"schema_version": 1, "observations": [...]} ."""

import json
import re
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address, ip_network
from pathlib import Path


def _now():
    return datetime.now(timezone.utc)


def _target(value):
    if '%' in value:
        raise ValueError
    if '/' in value:
        return 'cidr', ip_network(value)
    try:
        return 'ip', ip_address(value)
    except ValueError:
        name = value.encode('idna').decode('ascii').lower().removesuffix('.')
        if len(name) > 253 or re.fullmatch(r'[0-9.]+', name) or not all(
            re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label)
            for label in name.split('.')
        ):
            raise ValueError
        return 'domain', name


def _observation(row, kind, wanted, protocol, now):
    fields = ('source', 'point_id', 'country', 'region', 'operator', 'target_type',
              'target', 'protocol', 'status', 'observed_at')
    if not isinstance(row, dict) or not all(
        isinstance(row.get(k), str) and row[k].strip() and row[k].isprintable() for k in fields
    ):
        return None
    if row['country'] != 'RU' or row['protocol'].lower() != protocol:
        return None
    code = row.get('http_code')
    if row['status'] not in ('ok', 'unavailable', 'error'):
        return None
    if code is not None and (type(code) is not int or not 100 <= code <= 599
                             or protocol not in ('http', 'https') or row['status'] == 'error'):
        return None
    stamp = row['observed_at']
    if not re.fullmatch(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?(?:Z|\+00:00)', stamp):
        return None
    when = datetime.fromisoformat(stamp.replace('Z', '+00:00'))
    if not now - timedelta(minutes=15) <= when <= now:
        return None
    actual, value = _target(row['target'])
    if actual != row['target_type']:
        return None
    if kind == 'cidr':
        if actual != 'ip' or value not in wanted:
            return None
    elif (actual, value) != (kind, wanted):
        return None
    result = {k: row[k] for k in fields}
    result.update(target=str(value), protocol=protocol, http_code=code,
                  observed_at=when.isoformat(timespec='microseconds').replace('+00:00', 'Z'))
    return result


def snapshot(path: str | Path | None, target: str, protocol: str) -> dict:
    """Return JSON-ready data; an unset path disables the adapter."""
    if not path:
        return {'state': 'disabled', 'observations': []}
    try:
        file = Path(path)
        if str(file).startswith(('\\\\', '//')) or not file.is_file():
            raise ValueError
        doc = json.loads(file.read_text(encoding='utf-8'))
        if (not isinstance(doc, dict) or type(doc.get('schema_version')) is not int
                or doc['schema_version'] != 1 or not isinstance(doc.get('observations'), list)):
            raise ValueError
    except (OSError, ValueError, RecursionError):
        return {'state': 'source_error', 'observations': []}

    try:
        kind, wanted = _target(target.strip())
    except ValueError:
        return {'state': 'empty', 'observations': []}
    protocol = protocol.strip().lower()
    now = _now()
    latest = {}
    for row in doc['observations']:
        try:
            item = _observation(row, kind, wanted, protocol, now)
        except ValueError:
            continue
        if item is None:
            continue
        key = item['target'], item['protocol'], item['source'], item['point_id']
        if key not in latest or item['observed_at'] > latest[key]['observed_at']:
            latest[key] = item
    rows = list(latest.values())
    return {
        'state': 'ok' if rows else 'empty', 'target_type': kind, 'target': str(wanted),
        'protocol': protocol, 'observations': rows,
        'address_count': len({r['target'] for r in rows if r['target_type'] == 'ip'}),
    }


def format_ru(data: dict) -> str:
    """Render a saved snapshot without reading the export or checking the clock."""
    if data.get('state') == 'disabled':
        return ''
    rows = data.get('observations', [])
    if not rows:
        return 'РФ: нет свежих данных'
    answers = [r for r in rows if r['status'] != 'error']
    points = {(r['source'], r['point_id']) for r in answers}
    lines = [f"РФ: {data['target']} ({data['protocol'].upper()})",
             f'Ответивших точек: {len(points)}. Ошибок измерений: {len(rows) - len(answers)}']
    if data['target_type'] == 'cidr':
        lines.append(f"Адресов с данными: {data['address_count']}. Вывод только по этим адресам.")
    if data.get('different') or len({(r['status'], r['http_code']) for r in answers}) > 1:
        lines.append('Результаты различаются')
    labels = {'ok': 'доступно', 'unavailable': 'недоступно', 'error': 'ошибка измерения'}
    for r in rows:
        code = f", HTTP {r['http_code']}" if r['http_code'] else ''
        lines.append(f"{r['source']} · {r['point_id']} ({r['region']}, {r['operator']}) · "
                     f"{r['observed_at']} · {r['target']}: {labels[r['status']]}{code}")
    return '\n'.join(lines)
