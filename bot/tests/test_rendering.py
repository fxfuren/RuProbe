"""Тесты рендеринга: лимиты rich-сообщений и осторожность формулировок.

Пункт валидации из плана: rich-сообщение с таблицей не превышает 32768 символов
и 500 блоков.
"""

from __future__ import annotations

from datetime import datetime, timezone
from unittest.mock import AsyncMock, Mock

import pytest
from ruprobe_bot import handlers, service
from ruprobe_bot.classifier import classify
from ruprobe_bot.models import TargetKind

from aiogram.types import InputRichMessage

from ruprobe_bot.classifier import Classification, class_label
from ruprobe_bot.models import CheckStatus, VerdictClass
from ruprobe_bot.rendering import (
    DISCLAIMER,
    build_rich_message,
    build_short_report,
    dominant_class,
    enforce_limits,
    message_char_count,
)
from ruprobe_bot.service import CheckReport, TargetReport


def make_report(count: int, klass: VerdictClass = VerdictClass.BLOCK_SNI) -> CheckReport:
    reports = []
    for i in range(count):
        reports.append(
            TargetReport(
                target=f"10.0.0.{i % 250}",
                kind="net",
                classification=Classification(
                    klass=klass,
                    confidence=0.75,
                    signals=[],
                ),
                rtt_ms=1234.5,
                reset_received=False,
                timeout_happened=True,
                throughput_bps=6553.0,
                retransmits=3,
            )
        )
    return CheckReport(
        check_id=1,
        status=CheckStatus.DONE,
        observation="Регион / Оператор",
        reports=reports,
        started_at=datetime(2026, 11, 11, 21, 0, tzinfo=timezone.utc),
        finished_at=datetime(2026, 11, 11, 21, 1, tzinfo=timezone.utc),
    )


def test_rich_message_stays_within_limits():
    report = make_report(30)
    message = build_rich_message(report, observation=report.observation)
    assert isinstance(message, InputRichMessage)
    assert len(message.blocks or []) <= 500
    assert message_char_count(message) <= 32768


def test_rich_message_fits_even_with_many_targets():
    report = make_report(400)
    message = enforce_limits(build_rich_message(report, observation=report.observation))
    assert len(message.blocks or []) <= 500
    assert message_char_count(message) <= 32768


def test_single_input_field_is_set():
    """У InputRichMessage заполняется ровно одно из markdown/html/blocks."""
    message = build_rich_message(make_report(3), observation="R / O")
    filled = [f for f in ("markdown", "html", "blocks") if getattr(message, f, None)]
    assert filled == ["blocks"]


def test_report_keeps_rst_and_timeout_apart():
    report = make_report(1)
    report.reports[0].reset_received = True
    report.reports[0].timeout_happened = False
    text = str(build_rich_message(report, observation="R / O").model_dump())
    assert "RST" in text

    report.reports[0].reset_received = False
    report.reports[0].timeout_happened = True
    text = str(build_rich_message(report, observation="R / O").model_dump())
    assert "таймаут" in text


def test_report_never_asserts_a_cause():
    """Формулировка не должна утверждать причину — только сигнатуры."""
    report = make_report(2)
    dumped = str(build_rich_message(report, observation="R / O").model_dump())
    # Disclaimer присутствует дословно.
    assert DISCLAIMER in dumped
    for forbidden in ("заблокирован РКН", "точно заблокирован", "установлена причина"):
        assert forbidden not in dumped


def test_failed_check_report_is_rendered():
    report = CheckReport(
        check_id=1,
        status=CheckStatus.FAILED,
        observation="R / O",
        error="Агент потерял задание",
    )
    message = build_rich_message(report, observation=report.observation)
    dumped = str(message.model_dump())
    assert "Агент потерял задание" in dumped


def test_short_report_for_single_target():
    report = make_report(1)
    report.reports[0].reset_received = True
    text = build_short_report(report, observation="R / O")
    assert "10.0.0.0" in text
    assert "RST" in text


def test_short_report_for_failed_check():
    report = CheckReport(check_id=1, status=CheckStatus.FAILED, observation="", error="timeout")
    assert "timeout" in build_short_report(report, observation="")


def test_dominant_class_picks_weightiest():
    reports = [
        TargetReport(
            target="a",
            kind="net",
            classification=Classification(klass=VerdictClass.BLOCK_SNI, confidence=0.9),
        ),
        TargetReport(
            target="b",
            kind="net",
            classification=Classification(klass=VerdictClass.DEGRADATION, confidence=0.2),
        ),
    ]
    assert dominant_class(reports) is VerdictClass.BLOCK_SNI


def test_every_class_has_a_label():
    for klass in VerdictClass:
        assert class_label(klass)


def formats(report):
    return (build_short_report(report, observation=report.observation),
            str(build_rich_message(report, observation=report.observation).model_dump()))


@pytest.mark.parametrize('reason,expected', [('', 'причина не указана'),
    ('overall deadline exceeded', 'истекло общее время проверки'), ('new: reason', 'new: reason')])
def test_domain_without_https(reason, expected):
    raw = {'tcp': {'connected': True, 'rtt_ms': 167.521},
           'neighbors': {'alive': 0, 'dead': 16, 'probed': 16},
           'diagnostics': {'errors': [f'skipped: tls_full: {reason}']}}
    report = make_report(0)
    kind = handlers._target_kind('a-b.example')
    assert kind is TargetKind.DOMAIN
    report.reports.append(TargetReport('a-b.example', kind.value, classify(raw), raw=raw,
        rtt_ms=167.521, neighbors_alive=0, neighbors_dead=16, neighbors_probed=16,
        skipped_probes=service._format_skipped(service.parse_skipped(raw))))
    for text in formats(report):
        for part in (report.observation, 'недостаточно данных', '168 мс', '0/16', 'tls_full', expected, 'TCP-соединение установлено'):
            assert part in text
        assert '0%' not in text and 'TCP не установился' not in text
    assert 'уверенность —' in formats(report)[0]


@pytest.mark.parametrize('status,word', [(200, 'ответ'), (302, 'перенаправление'), (403, 'ошибка HTTP'), (503, 'ошибка HTTP')])
def test_http_meaning(status, word):
    raw = {'tcp': {'connected': True}, 'tls_full': {'tls_handshake': True, 'http_status': status}}
    report = make_report(0)
    report.reports.append(TargetReport('a-b.example', 'domain', classify(raw), raw=raw))
    for text in formats(report):
        assert word in text and f'HTTP {status}' in text and report.observation in text
        assert 'сетевой отказ' not in text
        if status == 302:
            assert 'HTTPS доступен' not in text


@pytest.mark.asyncio
@pytest.mark.parametrize('count', [1, 3])
async def test_fallback_once(count):
    report = make_report(count)
    report.reports[0].classification = Classification(VerdictClass.INSUFFICIENT_DATA, 0)
    report.reports[0].skipped_probes = ['tls_full — неизвестная причина']
    if count > 1:
        for text in formats(report):
            assert 'Основной вывод' not in text
            assert 'недостаточно данных: 1' in text and f'{class_label(VerdictClass.BLOCK_SNI)}: 2' in text
    report.reports[0].skipped_probes.append('x' * 40000)
    bot = AsyncMock()
    bot.send_rich_message.side_effect = RuntimeError('unsupported')
    await handlers._deliver_report(bot=bot, report=report, observation=report.observation, chat_id=1, status_message_id=2)
    bot.send_rich_message.assert_awaited_once()
    rich = bot.send_rich_message.await_args.kwargs['rich_message']
    assert message_char_count(rich) <= 32768 and len(rich.blocks) <= 500
    assert 'неизвестная причина' in str(rich.model_dump())
    assert all(len(row) <= 20 for block in rich.blocks for row in getattr(block, 'cells', []))
    bot.send_message.assert_awaited_once()
    text = bot.send_message.await_args.kwargs['text']
    assert len(text) <= 4096 and report.observation in text and 'неизвестная причина' in text


@pytest.mark.asyncio
async def test_four_inputs(monkeypatch):
    start = AsyncMock()
    monkeypatch.setattr(handlers, '_start_probe', start)
    router = handlers.build_router(Mock(), Mock())
    callbacks = {h.callback.__name__: h.callback for h in router.message.handlers}
    state = AsyncMock()
    message = AsyncMock(text='/check a-b.example')
    await callbacks['handle_check_command'](message, state)
    message.text = 'a-b.example'
    await callbacks['handle_target'](message, state)
    await callbacks['handle_fallback'](message, state)
    await router.callback_query.handlers[0].callback(AsyncMock(data='quick:a-b.example', message=message), state)
    assert [c.args[1] for c in start.await_args_list] == ['a-b.example'] * 4
