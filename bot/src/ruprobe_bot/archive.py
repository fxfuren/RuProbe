"""Просмотр снимков из SQLite без повторных измерений."""

import asyncio
import json
from ipaddress import ip_address, ip_network

from aiogram.types import InlineKeyboardButton, InlineKeyboardMarkup, ReplyParameters
from sqlalchemy import select
from sqlalchemy.orm import joinedload, selectinload

from .models import Check, CheckStatus, ProbeResult, TargetKind
from .ru_data import format_ru, snapshot
from .service import dns_text


def keyboard(key, private, action='home', page=0, pages=1):
    def button(title, name, index=0):
        return InlineKeyboardButton(text=title, callback_data=f'report:{name}:{key}:{index}')

    if action == 'home':
        rows = [[button('Повторить', 'repeat')]]
    else:
        row = [button('Назад', 'home')]
        if page:
            row.insert(0, button('←', action, page - 1))
        if page + 1 < pages:
            row.append(button('→', action, page + 1))
        rows = [row]
    return InlineKeyboardMarkup(inline_keyboard=rows)


async def bound_check(db, key, chat_id, message_id):
    if not message_id or not 0 < key < 2**63:
        return None
    async with db.session() as session:
        return await session.scalar(select(Check).where(
            Check.id == key, Check.chat_id == chat_id, Check.message_id == message_id,
            Check.status == CheckStatus.DONE,
        ).options(joinedload(Check.target), joinedload(Check.observation_point),
                  selectinload(Check.results).selectinload(ProbeResult.verdicts)))


def matches(check, value):
    target = check.target.value
    try:
        if check.target.kind == TargetKind.DOMAIN:
            return target.rstrip('.').lower().encode('idna') == value.rstrip('.').lower().encode('idna')
        if check.target.kind == TargetKind.CIDR:
            return ip_address(value) in ip_network(target, strict=False)
        return ip_address(value) == ip_address(target)
    except ValueError:
        return False


async def supplement(bot, db, key, chat_id, message_id, path, *, reply_id):
    check = await bound_check(db, key, chat_id, message_id)
    if not check or not any(matches(check, r.target_value) for r in check.results):
        return
    protocol = 'https' if check.target.kind == TargetKind.DOMAIN else 'tcp'
    data = await asyncio.to_thread(snapshot, path, check.target.value, protocol)
    for result in check.results:
        if not matches(check, result.target_value):
            continue
        code = (result.raw.get('tls_full') or {}).get('http_status')
        connected = (result.raw.get('tcp') or {}).get('connected')
        for obs in data['observations']:
            if obs['status'] == 'error':
                continue
            if protocol == 'https' and code and (obs['status'] == 'unavailable' or
                                                  obs['http_code'] not in (None, code)):
                data['different'] = True
            if protocol == 'tcp' and isinstance(connected, bool) and (
                ip_address(result.target_value) == ip_address(obs['target'])
                and connected != (obs['status'] == 'ok')
            ):
                data['different'] = True
    text = format_ru(data)
    if not text:
        return
    if data['state'] in ('ok', 'empty'):
        async with db.session() as session:
            row = await session.get(Check, key)
            if not row or (row.chat_id, row.message_id) != (chat_id, message_id):
                return
            row.summary = json.dumps({'version': 1, 'local': row.summary, 'ru': data}, ensure_ascii=False)
            await session.commit()
    await bot.send_message(chat_id=chat_id, text=text[:4000], parse_mode=None,
                           reply_parameters=ReplyParameters(message_id=reply_id))


def saved_ru(check):
    try:
        summary = json.loads(check.summary or '{}')
        if isinstance(summary, dict) and summary.get('version') == 1 and 'ru' in summary:
            return format_ru(summary['ru'])
    except (ValueError, KeyError, TypeError):
        pass
    return ''


async def history(db, check):
    async with db.session() as session:
        runs = (await session.scalars(select(Check).where(
            Check.chat_id == check.chat_id, Check.target_id == check.target_id,
        ).order_by(Check.id.desc()).limit(10).options(
            joinedload(Check.observation_point), joinedload(Check.target), selectinload(Check.results)
        ))).all()
    previous = {}
    lines = []
    for run in reversed(runs):
        result = next((r for r in run.results if matches(run, r.target_value)), None)
        facts = result.raw if result and run.status == CheckStatus.DONE else {}
        tls = facts.get('tls_full') or {}
        code = tls.get('http_status') or '—'
        ms = tls.get('total_ms')
        line = f'{run.created_at:%d.%m.%Y %H:%M:%S} UTC · {run.observation_point.label()}'
        if run.target.kind == TargetKind.DOMAIN:
            line += f" · HTTP {code} · {ms if ms is not None else '—'} мс"
            if code != '—':
                last = previous.get(run.observation_point_id)
                if last:
                    line += f' (было {last[0]}'
                    if isinstance(ms, (float, int)) and isinstance(last[1], (float, int)):
                        line += f', {ms-last[1]:+.1f} мс'
                    line += ')'
                previous[run.observation_point_id] = code, ms
        else:
            line += f' · строк: {len(run.results)}'
        if run.status != CheckStatus.DONE:
            line += ' · нет данных'
        lines.append(line + '\n' + saved_ru(run))
    return 'История: ' + check.target.value + '\n' + '\n'.join(reversed(lines))


def details(check, dns=False):
    lines = [check.observation_point.label()]
    for row in sorted(check.results, key=lambda r: r.id):
        lines.extend([row.target_value, dns_text(row.raw)])
        if dns:
            continue
        for verdict in row.verdicts:
            lines.append(f'{verdict.klass.value} · уверенность {verdict.confidence:.0%}')
            lines.extend(s['description'] for s in verdict.signals if isinstance(s, dict) and s.get('description'))
            lines.append(verdict.notes or '')
        lines.extend((row.raw.get('diagnostics') or {}).get('errors') or [])
    if not dns:
        lines.append(saved_ru(check))
    return '\n'.join(str(line) for line in lines if line)
