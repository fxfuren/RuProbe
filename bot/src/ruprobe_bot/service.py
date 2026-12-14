"""Сервисный слой: связывает агент, БД и классификатор.

Здесь же две обязанности из плана, которые легко забыть:

* пункт 18: при старте помечать зависшие проверки как упавшие. Агент теряет
  in-flight задания при рестарте, и без этого в Telegram навсегда повиснут
  прогресс-сообщения;
* запись результата и вердикта в одной транзакции, чтобы не было результатов
  без классификации.
"""

from __future__ import annotations

import asyncio
import logging

from collections.abc import Callable
from dataclasses import dataclass, field
from ipaddress import ip_address
from datetime import datetime, timezone

from sqlalchemy import select, update

from .agent_client import AgentClient, AgentError, AgentJobLost, JobSnapshot
from .classifier import Classification, classify, parse_skipped
from .db import Database
from .registry import BlockRegistry, RegistryHit, registry_note_for
from .models import (
    Check,
    CheckStatus,
    ProbeResult,
    Target,
    TargetKind,
    Verdict,
    VerdictClass,
)
from .settings import Settings

# Наборы зондов по виду цели (план фикса 177.3.213.44, фаза 1).
# DOMAIN — полный набор; NET — без dns/doh/sni/sni_control/throughput:
# SNI с IP как SNI невалиден, throughput без живого сервиса — шум.
# tcp_alt_ports и udp нужны для IP: без них нельзя развести правило
# по порту и правило по адресу, и не проверяется блокировка транспорта.
DOMAIN_PROBES = ["dns", "tcp", "icmp", "tls_full"]
NET_PROBES = ["tcp", "tcp_alt_ports", "udp", "icmp", "neighbors"]
# Для CIDR/RANGE соседи не нужны на каждую цель: они берутся один раз
# на префикс, иначе шум.
CIDR_PROBES = ["tcp", "tcp_alt_ports", "udp", "icmp"]
RANGE_PROBES = ["tcp", "tcp_alt_ports", "udp", "icmp"]
# Совместимость: DEFAULT_PROBES — набор для домена.
DEFAULT_PROBES = DOMAIN_PROBES


def probes_for(kind: TargetKind) -> list[str]:
    """Набор зондов по виду цели — единый источник (фаза 1 плана)."""
    if kind is TargetKind.NET:
        return list(NET_PROBES)
    if kind is TargetKind.CIDR:
        return list(CIDR_PROBES)
    if kind is TargetKind.RANGE:
        return list(RANGE_PROBES)
    return list(DOMAIN_PROBES)


@dataclass(slots=True)
class TargetReport:
    """Результат по одной цели батча, готовый к рендерингу."""

    target: str
    kind: str
    classification: Classification
    rtt_ms: float | None = None
    reset_received: bool | None = None
    timeout_happened: bool | None = None
    tls_reset_received: bool | None = None
    tls_timeout_happened: bool | None = None
    throughput_bps: float | None = None
    retransmits: int | None = None
    neighbors_alive: int | None = None
    neighbors_dead: int | None = None
    neighbors_probed: int | None = None
    icmp_method: str = ""
    skipped_probes: list[str] = field(default_factory=list)
    registry_note: str = ""
    raw: dict = field(default_factory=dict)
    check_id: int | None = None
    observation_point_id: int | None = None
    observed_at: datetime | None = None
    source: str = 'go-agent'
    complete: bool | None = None
    district: str = ''


@dataclass(slots=True)
class CheckReport:
    """Итог проверки целиком."""

    check_id: int
    status: CheckStatus
    observation: str
    reports: list[TargetReport] = field(default_factory=list)
    error: str | None = None
    started_at: datetime | None = None
    finished_at: datetime | None = None


def classify_target_kind(raw: str, agent_kind: str) -> TargetKind:
    """Сопоставляет вид цели из агента нашей модели."""
    mapping = {
        "domain": TargetKind.DOMAIN,
        "net": TargetKind.NET,
        "range": TargetKind.RANGE,
        "cidr": TargetKind.CIDR,
    }
    return mapping.get(agent_kind, TargetKind.NET)


async def mark_stale_checks_failed(db: Database) -> int:
    """Помечает незавершённые проверки как упавшие.

    Вызывается один раз при старте бота. Любая проверка в статусе pending/running
    после рестарта процесса потеряна: ни опроса, ни прогресс-сообщения для неё
    больше не будет.
    """
    now = datetime.now(timezone.utc)
    async with db.session() as session:
        stmt = (
            update(Check)
            .where(Check.status.in_([CheckStatus.PENDING, CheckStatus.RUNNING]))
            .values(
                status=CheckStatus.FAILED,
                error="Проверка прервана перезапуском бота или агента",
                finished_at=now,
            )
        )
        result = await session.execute(stmt)
        await session.commit()
        return result.rowcount or 0


async def get_or_create_target(session, raw: str, kind: TargetKind) -> Target:
    stmt = select(Target).where(Target.kind == kind, Target.value == raw)
    target = (await session.execute(stmt)).scalar_one_or_none()
    if target is None:
        target = Target(kind=kind, value=raw)
        session.add(target)
        await session.flush()
    return target


async def create_check(
    db: Database,
    *,
    target_value: str,
    target_kind: TargetKind,
    observation_point_id: int,
    chat_id: int | None = None,
) -> int:
    """Создаёт запись проверки в статусе pending и возвращает её id."""
    async with db.session() as session:
        target = await get_or_create_target(session, target_value, target_kind)
        check = Check(
            observation_point_id=observation_point_id,
            target_id=target.id,
            status=CheckStatus.PENDING,
            chat_id=chat_id,
        )
        session.add(check)
        await session.commit()
        await session.refresh(check)
        return check.id


async def mark_check_running(db: Database, check_id: int, agent_job_id: str, message_id: int | None) -> None:
    async with db.session() as session:
        check = await session.get(Check, check_id)
        if check is None:
            return
        check.status = CheckStatus.RUNNING
        check.agent_job_id = agent_job_id
        if message_id is not None:
            check.message_id = message_id
        await session.commit()


async def fail_check(db: Database, check_id: int, error: str) -> None:
    async with db.session() as session:
        check = await session.get(Check, check_id)
        if check is None:
            return
        if check.status in (CheckStatus.DONE, CheckStatus.FAILED):
            return
        check.status = CheckStatus.FAILED
        check.error = error
        check.finished_at = datetime.now(timezone.utc)
        await session.commit()


def _format_skipped(skipped: list[tuple[str, str]]) -> list[str]:
    descriptions = {
        'overall deadline exceeded': 'истекло общее время проверки',
        'tcp not connected': 'TCP не установился',
        '': 'причина не указана',
    }
    groups: dict[str, list[str]] = {}
    for name, reason in skipped:
        groups.setdefault(reason, []).append(name)
    return [f"{', '.join(names)} — {descriptions.get(reason, reason)}"
            for reason, names in groups.items()]


def _any_flag(*values: bool | None) -> bool | None:
    present = [value for value in values if value is not None]
    return any(present) if present else None


def _addresses(values) -> tuple[list[str], list[str]]:
    families = {4: {}, 6: {}}
    for value in values if isinstance(values, list) else []:
        if not isinstance(value, str) or '%' in value:
            continue
        try:
            addr = ip_address(value.strip())
        except ValueError:
            continue
        families[addr.version][str(addr)] = None
    return list(families[4]), list(families[6])


def _dns(raw: dict) -> tuple[list[str], list[str]]:
    dns = raw.get('dns')
    if not isinstance(dns, dict):
        return [], []
    values = dns.get('addresses')
    combined = list(values) if isinstance(values, list) else []
    for answer in dns.get('answers') or []:
        if isinstance(answer, dict) and isinstance(answer.get('addresses'), list):
            combined.extend(answer['addresses'])
    return _addresses(combined)


def _location(record: dict) -> str:
    parts = []
    for part in [record.get('country'), *(record.get('subdivisions') or []), record.get('city')]:
        names = (part or {}).get('names') or {}
        name = names.get('ru') or names.get('en') or (part or {}).get('iso_code')
        if isinstance(name, str) and name not in parts:
            parts.append(name)
    return ', '.join(parts)


def _enrich(addresses: dict[str, dict], registry: BlockRegistry | None, settings: Settings | None):
    log = logging.getLogger(__name__)
    for ip, fields in addresses.items():
        if registry is not None and ':' not in ip:
            try:
                fields['registry'] = registry.lookup_ip(ip).snapshot()
            except Exception:
                fields['registry'] = RegistryHit(False).snapshot()
                log.warning('registry lookup failed')
    if not settings or not addresses:
        return
    for kind, path in [('asn', settings.mmdb_asn), ('city', settings.mmdb_city)]:
        if not path:
            continue
        try:
            import maxminddb
            with maxminddb.open_database(path) as reader:
                for ip, fields in addresses.items():
                    try:
                        row = reader.get(ip) or {}
                        if kind == 'city':
                            if location := _location(row):
                                fields['location'] = location
                        else:
                            number = row.get('autonomous_system_number')
                            org = row.get('autonomous_system_organization')
                            if type(number) is int:
                                fields['asn'] = number
                            if isinstance(org, str):
                                fields['organization'] = org
                    except Exception:
                        log.debug('MMDB %s record unavailable', kind)
        except Exception:
            log.warning('MMDB %s unavailable', kind)


def _reference(raw: dict) -> dict:
    ref = raw.get('reference')
    return ref if isinstance(ref, dict) and ref.get('version') == 1 else {}


def dns_text(raw: dict) -> str:
    """Plain text from saved data only, including pre-v1 DNS facts."""
    ref = _reference(raw)
    v4, v6 = (ref.get('ipv4', []), ref.get('ipv6', [])) if ref else _dns(raw)
    direct = ref.get('direct', False)
    lines = []
    if not v4 and not v6:
        lines.append('Нет данных DNS')
    elif not direct:
        if not v4:
            lines.append('В ответе DNS нет IPv4')
        lines.append('Ответ DNS не подтверждает адрес HTTPS-соединения.')
    for ip in [*v4, *v6]:
        fields = ref.get('addresses', {}).get(ip, {})
        parts = [f"IPv{6 if ':' in ip else 4}: {ip}"]
        if 'asn' in fields:
            parts.append(f"AS{fields['asn']}")
        if fields.get('organization'):
            parts.append(f"Организация сети: {fields['organization']}")
        if fields.get('location'):
            parts.append(f"Примерно: {fields['location']}")
        lines.append(' · '.join(parts))
        if note := fields.get('registry', {}).get('note'):
            lines.append(note)
    if not ref and isinstance(raw.get('registry'), dict):
        old = raw['registry']
        if 'listed' in old:
            age = ((raw.get('diagnostics') or {}).get('registry') or {}).get('list_age_s')
            lines.append(registry_note_for(RegistryHit(**{**old, 'list_age_s': age})))
    return '\n'.join(lines)


def report_from_result(result: ProbeResult, classification: Classification, *,
                       observation_point_id: int | None = None,
                       observed_at: datetime | None = None) -> TargetReport:
    raw = result.raw
    ref = _reference(raw)
    stamp = observed_at or result.created_at
    if ref.get('observed_at'):
        stamp = datetime.fromisoformat(ref['observed_at'])
    if stamp is not None:
        stamp = stamp.astimezone(timezone.utc) if stamp.tzinfo else stamp.replace(tzinfo=timezone.utc)
    tcp = raw.get('tcp') or {}
    tls = raw.get('tls_full') or {}
    sni = raw.get('sni') or {}
    neighbors = raw.get('neighbors') or {}
    return TargetReport(
        target=result.target_value, kind=result.target_kind, classification=classification,
        check_id=result.check_id, observation_point_id=ref.get('observation_point_id', observation_point_id),
        observed_at=stamp, source=ref.get('source', 'go-agent'), complete=ref.get('complete'),
        district=ref.get('district', ''), raw=raw, rtt_ms=result.rtt_ms,
        reset_received=tcp.get('reset_received'), timeout_happened=tcp.get('timeout_happened'),
        tls_reset_received=_any_flag(tls.get('reset_received'), sni.get('reset_received')),
        tls_timeout_happened=_any_flag(tls.get('timeout_happened'), sni.get('silent_drop')),
        throughput_bps=result.throughput_bps, retransmits=result.retransmits,
        neighbors_alive=neighbors.get('alive'), neighbors_dead=neighbors.get('dead'),
        neighbors_probed=neighbors.get('probed'), icmp_method=str((raw.get('icmp') or {}).get('method') or ''),
        skipped_probes=_format_skipped(parse_skipped(raw)),
    )


async def save_results(
    db: Database, check_id: int, snapshot: JobSnapshot, registry_hit: RegistryHit | None = None,
    *, registry: BlockRegistry | None = None, settings: Settings | None = None,
) -> list[TargetReport]:
    """Классифицирует факты и сохраняет результаты вместе с вердиктами."""
    failed = snapshot.status == 'failed'
    if not failed and (snapshot.status != 'done' or snapshot.error):
        raise AgentError(snapshot.error or 'Агент не завершил измерение')
    if not isinstance(snapshot.results, list):
        raise AgentError('Некорректный набор результатов')
    if not failed and (not snapshot.results or len(snapshot.results) != snapshot.progress.total
                       or snapshot.progress.completed != snapshot.progress.total):
        raise AgentError('Агент вернул пустой или неполный набор результатов')
    for item in snapshot.results:
        if (not isinstance(item, dict) or not isinstance(item.get('target'), str)
                or not item['target'].strip() or not isinstance(item.get('facts'), dict)):
            raise AgentError('Некорректная строка результата измерения')
    reports: list[TargetReport] = []
    observed = datetime.now(timezone.utc)
    addresses: dict[str, dict] = {}
    references = []
    for item in snapshot.results:
        target = item['target']
        direct = target_kind_for(target) is TargetKind.NET
        v4, v6 = _addresses([target]) if direct else _dns(item['facts'])
        references.append({
            'version': 1, 'source': 'go-agent', 'observed_at': observed.isoformat(),
            'district': settings.district if settings else '', 'direct': direct,
            'complete': not failed and bool(item['facts']) and not item.get('errors'),
            'ipv4': v4, 'ipv6': v6,
            'addresses': {ip: addresses.setdefault(ip, {}) for ip in [*v4, *v6]},
        })
    if addresses and (registry is not None or settings is not None):
        await asyncio.to_thread(_enrich, addresses, registry, settings)

    async with db.session() as session:
        check = await session.get(Check, check_id)
        if check is None:
            raise ValueError(f"check {check_id} not found")

        for index, (item, ref) in enumerate(zip(snapshot.results, references)):
            raw = dict(item['facts'])
            diagnostics = {'errors': item['errors']} if 'errors' in item else {}
            if diagnostics:
                raw['diagnostics'] = diagnostics
            classification = None if failed else classify(raw)
            ref['observation_point_id'] = check.observation_point_id
            raw = {**raw, 'reference': ref}
            # Совместимость со старым вызовом: не переносить пометку на соседние строки.
            legacy = registry is None and registry_hit is not None and index == 0
            if legacy:
                diagnostics['registry'] = {
                    'source': registry_hit.source,
                    'checked_at': registry_hit.checked_at.isoformat() if registry_hit.checked_at else None,
                    'list_age_s': registry_hit.list_age_s,
                }
                raw = {
                    **raw,
                    "registry": {
                        "listed": registry_hit.listed,
                        "source": registry_hit.source,
                        "prefix": registry_hit.prefix,
                        "known": registry_hit.known,
                        "applicable": registry_hit.applicable,
                        "complete": registry_hit.complete,
                        "sources": list(registry_hit.sources),
                        "legacy": registry_hit.legacy,
                    },
                }
            if diagnostics:
                raw['diagnostics'] = diagnostics
            tcp = raw.get("tcp") or {}
            throughput = raw.get("throughput") or {}
            tls_full = raw.get("tls_full") or {}
            sni = raw.get("sni") or {}

            # RST/timeout берём не только из tcp, но и OR по sni/tls_full:
            # RST и молчаливый drop на TLS-слое терять нельзя (план, дефект 3.6).
            reset_received = bool(
                tcp.get("reset_received")
                or sni.get("reset_received")
                or tls_full.get("reset_received")
            )
            timeout_happened = bool(
                tcp.get("timeout_happened")
                or sni.get("silent_drop")
                or tls_full.get("timeout_happened")
            )

            probe_result = ProbeResult(
                check_id=check_id,
                target_value=item.get("target", "unknown"),
                target_kind=item.get("kind", "unknown"),
                rtt_ms=_first_rtt(tcp, raw),
                reset_received=reset_received,
                timeout_happened=timeout_happened,
                throughput_bps=throughput.get("throughput_bps"),
                retransmits=throughput.get("retransmits"),
                raw=raw,
            )
            session.add(probe_result)
            if classification is None:
                continue
            await session.flush()

            session.add(
                Verdict(
                    probe_result_id=probe_result.id,
                    klass=classification.klass,
                    confidence=classification.confidence,
                    signals=classification.signals_as_dicts(),
                    notes=classification.notes or None,
                )
            )

            report = report_from_result(probe_result, classification)
            if legacy:
                report.registry_note = registry_note_for(registry_hit)
            reports.append(report)

        check.status = CheckStatus.FAILED if failed else CheckStatus.DONE
        if failed:
            check.error = snapshot.error or 'Агент не завершил измерение'
        check.finished_at = datetime.now(timezone.utc)
        check.summary = None if failed else _build_summary(reports)
        await session.commit()

    return reports


def _first_rtt(tcp: dict, raw: dict) -> float | None:
    """RTT берём у TCP, а при его отсутствии — у ICMP.

    Отсутствие значения не подменяется нулём: ноль означал бы «мгновенно»,
    а это другое утверждение.
    """
    if tcp.get("rtt_ms") is not None:
        return float(tcp["rtt_ms"])
    icmp = raw.get("icmp") or {}
    if icmp.get("rtt_ms") is not None:
        return float(icmp["rtt_ms"])
    return None


def _build_summary(reports: list[TargetReport]) -> str:
    counts: dict[str, int] = {}
    for report in reports:
        key = report.classification.klass.value
        counts[key] = counts.get(key, 0) + 1
    parts = [f"{klass}: {count}" for klass, count in sorted(counts.items())]
    return "; ".join(parts) if parts else "нет результатов"


async def run_check(
    db: Database,
    agent: AgentClient,
    settings: Settings,
    *,
    targets: list[str],
    observation_point_id: int,
    check_id: int,
    probes: list[str] | None = None,
    port: int | None = None,
    registry_hit: RegistryHit | None = None,
    registry: BlockRegistry | None = None,
    on_progress: Callable[[JobSnapshot], object] | None = None,
) -> CheckReport:
    """Полный цикл: задание → опрос → классификация → запись."""
    probes = probes or DEFAULT_PROBES
    log = logging.getLogger(__name__)

    async def accepted(job_id: str) -> None:
        await mark_check_running(db, check_id, job_id, message_id=None)
        log.info('check_id=%s job_id=%s', check_id, job_id)

    started = datetime.now(timezone.utc)
    try:
        job_id, snapshot = await agent.run_job(
            targets,
            probes=probes,
            timeout_ms=settings.agent_timeout_ms,
            port=port,
            neighbor_limit=settings.neighbor_limit,
            neighbor_scope=settings.neighbor_scope,
            poll_interval=settings.poll_interval_s,
            poll_timeout=settings.poll_timeout_s,
            on_progress=on_progress,
            on_accepted=accepted,
        )
        if snapshot.job_id != job_id:
            raise AgentError('Ответ относится к другому заданию')
        reports = await save_results(db, check_id, snapshot, registry_hit=registry_hit,
                                     registry=registry, settings=settings)
    except (Exception, asyncio.CancelledError) as exc:
        if isinstance(exc, asyncio.CancelledError):
            reason = 'Измерение отменено'
        elif isinstance(exc, AgentJobLost):
            reason = 'Агент потерял задание'
        elif isinstance(exc, AgentError):
            reason = str(exc) or 'Ошибка агента'
        else:
            reason = 'Ошибка обработки или записи измерения'
            log.error('check_id=%s failure=%s', check_id, type(exc).__name__)
        try:
            await fail_check(db, check_id, reason)
        except Exception:
            log.error('check_id=%s: не удалось записать FAILED', check_id)
        if isinstance(exc, asyncio.CancelledError):
            raise
        return CheckReport(
            check_id=check_id,
            status=CheckStatus.FAILED,
            observation="",
            error=reason,
            started_at=started,
            finished_at=datetime.now(timezone.utc),
        )

    failed = snapshot.status == 'failed'
    return CheckReport(
        check_id=check_id,
        status=CheckStatus.FAILED if failed else CheckStatus.DONE,
        error=(snapshot.error or 'Агент не завершил измерение') if failed else None,
        observation="",
        reports=reports,
        started_at=started,
        finished_at=datetime.now(timezone.utc),
    )


def target_kind_for(raw: str) -> TargetKind:
    raw = raw.strip()
    if "/" in raw:
        return TargetKind.CIDR
    left, sep, right = raw.partition("-")
    try:
        start = ip_address(left.strip())
        if not sep:
            return TargetKind.NET
        if start.version == ip_address(right.strip()).version:
            return TargetKind.RANGE
    except ValueError:
        pass
    return TargetKind.DOMAIN


__all__ = [
    "DEFAULT_PROBES",
    "DOMAIN_PROBES",
    "NET_PROBES",
    "CIDR_PROBES",
    "RANGE_PROBES",
    "probes_for",
    "parse_skipped",
    "target_kind_for",
    "CheckReport",
    "TargetReport",
    "classify_target_kind",
    "create_check",
    "fail_check",
    "mark_check_running",
    "mark_stale_checks_failed",
    "run_check",
    "save_results",
    "report_from_result",
    "dns_text",
    "VerdictClass",
]
