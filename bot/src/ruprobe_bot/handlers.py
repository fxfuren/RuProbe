"""Хендлеры бота: команды, FSM ввода цели, запуск проверки.

Долгая работа (проба) не блокирует хендлер: он создаёт запись проверки и
запускает задачу, а прогресс идёт через черновик rich-сообщения. Черновик живёт
30 секунд, поэтому обновляется заметно чаще, а финальный результат приходит
обычным sendRichMessage.
"""

from __future__ import annotations

import asyncio
import logging
from time import monotonic
from weakref import WeakKeyDictionary

from aiogram import Bot, F, Router
from aiogram.filters import Command, CommandStart
from aiogram.fsm.context import FSMContext
from aiogram.fsm.state import State, StatesGroup
from aiogram.types import CallbackQuery, Message

from .agent_client import AgentClient, JobSnapshot
from .db import Database
from .keyboards import MAIN_MENU, quick_targets
from .archive import bound_check, details, history, keyboard, supplement
from .models import Check, TargetKind
from .registry import BlockRegistry
from .rendering import (
    InputRichBlockParagraph,
    InputRichMessage,
    build_rich_message,
    build_short_report,
    enforce_limits,
    compact_report,
)
from .service import CheckReport, create_check, fail_check, probes_for, run_check, target_kind_for
from .settings import Settings

log = logging.getLogger(__name__)

router = Router(name="ruprobe")
_limits = WeakKeyDictionary()


class ProbeFlow(StatesGroup):
    waiting_target = State()


HELP_TEXT = (
    "RuProbe проверяет доступность цели с точки наблюдения «регион + оператор».\n\n"
    "Что можно вводить:\n"
    "• домен — example.com\n"
    "• адрес — 1.1.1.1\n"
    "• подсеть — 192.0.2.0/29\n"
    "• диапазон — 1.2.3.4-1.2.3.20\n\n"
    "Для домена: DNS (системный, публичный, DoH), TCP, TCP по альтернативным "
    "портам, проверка SNI с ClientHello, контрольная проба с другим SNI, полный "
    "TLS, замер пропускной способности, UDP/QUIC, ICMP и соседи.\n"
    "Для голого IP: TCP, TCP по альтернативным портам, UDP/QUIC, ICMP и соседи "
    "— без DNS и без SNI-проб: SNI с IP как именем невалиден.\n\n"
    "Результат — вероятностная классификация по сигнатурам, а не утверждение "
    "о причине. Классы: блокировка по адресу/порту, блокировка по SNI, "
    "деградация пропускной способности, вмешательство в DNS, "
    "недоступность не по ТСПУ."
)


def build_router(db: Database, settings: Settings, registry: BlockRegistry | None = None) -> Router:
    """Собирает роутер с доступом к БД, настройкам и реестру блокировок."""

    @router.message(CommandStart())
    async def handle_start(message: Message, state: FSMContext) -> None:
        await state.clear()
        await message.answer(
            "RuProbe. Отправьте цель — домен, IP, подсеть или диапазон — "
            "и я проверю её с текущей точки наблюдения.\n\n"
            f"Точка наблюдения: {settings.region} / {settings.operator}",
            reply_markup=MAIN_MENU,
        )
        await message.answer("Примеры целей:", reply_markup=quick_targets())

    @router.message(Command("help"))
    @router.message(F.text == "Помощь")
    async def handle_help(message: Message) -> None:
        await message.answer(HELP_TEXT)

    @router.message(Command("check"))
    async def handle_check_command(message: Message, state: FSMContext) -> None:
        parts = (message.text or "").split(maxsplit=1)
        if len(parts) < 2 or not parts[1].strip():
            await state.set_state(ProbeFlow.waiting_target)
            await message.answer("Отправьте цель: домен, IP, подсеть или диапазон.")
            return
        await _start_probe(message, parts[1].strip(), db, settings, state, registry)

    @router.message(F.text == "Проверить")
    async def handle_check_button(message: Message, state: FSMContext) -> None:
        await state.set_state(ProbeFlow.waiting_target)
        await message.answer("Отправьте цель: домен, IP, подсеть или диапазон.")

    @router.callback_query(F.data.startswith("quick:"))
    async def handle_quick(callback: CallbackQuery, state: FSMContext) -> None:
        target = (callback.data or "").split(":", 1)[1]
        if callback.message is not None:
            await _start_probe(callback.message, target, db, settings, state, registry)
        await callback.answer()

    @router.callback_query(F.data.startswith('report:'))
    async def handle_report(callback: CallbackQuery, state: FSMContext) -> None:
        message = callback.message
        unavailable = 'Отчёт недоступен'
        if not settings.new_card or not isinstance(message, Message):
            await callback.answer(unavailable)
            return
        private = message.chat.type == 'private'
        try:
            _, action, key, page = callback.data.split(':')
            key, page = int(key), int(page)
        except ValueError:
            await callback.answer(unavailable)
            return
        check = await bound_check(db, key, message.chat.id, message.message_id)
        if not check or not check.results or page < 0 or (action == 'history' and not private):
            await callback.answer(unavailable)
            return
        if action == 'repeat' and page == 0:
            await callback.answer()
            await _start_probe(message, check.target.value, db, settings, state, registry)
            return
        if action == 'home' and len(check.results) == 1:
            row = check.results[0]
            rich, text = compact_report(row.target_value, row.raw, check.observation_point.label(), row.created_at)
            await callback.answer()
            markup = keyboard(key, private)
            try:
                await message.edit_text(rich_message=rich, reply_markup=markup)
            except Exception:
                await message.edit_text(text, parse_mode=None, reply_markup=markup)
            return
        elif action == 'home':
            text = f'Цель: {check.target.value}\nТочка: {check.observation_point.label()}\nРезультатов: {len(check.results)}'
        elif action == 'history':
            text = await history(db, check)
        elif action in ('dns', 'details'):
            text = details(check, dns=action == 'dns')
        else:
            await callback.answer(unavailable)
            return
        pages = max(1, (len(text) + 3599) // 3600)
        if page >= pages:
            await callback.answer(unavailable)
            return
        await callback.answer()
        await message.edit_text(text[page*3600:(page+1)*3600], parse_mode=None,
                                reply_markup=keyboard(key, private, action, page, pages))

    @router.message(ProbeFlow.waiting_target)
    async def handle_target(message: Message, state: FSMContext) -> None:
        target = (message.text or "").strip()
        if not target:
            await message.answer("Пустая цель. Отправьте домен, IP, подсеть или диапазон.")
            return
        await _start_probe(message, target, db, settings, state, registry)

    @router.message()
    async def handle_fallback(message: Message, state: FSMContext) -> None:
        target = (message.text or "").strip()
        if not target:
            await message.answer("Не понял сообщение. Используйте /help.")
            return
        await _start_probe(message, target, db, settings, state, registry)

    return router


async def _start_probe(
    message: Message,
    target: str,
    db: Database,
    settings: Settings,
    state: FSMContext,
    registry: BlockRegistry | None,
) -> None:
    """Создаёт проверку и запускает фоновую задачу."""
    await state.clear()
    bot = message.bot
    if bot is None or message.chat is None:
        return

    limits = _limits.setdefault(db, {})
    chat_id = message.chat.id
    now = monotonic()
    if limits.get(chat_id, 0) > now:
        await message.answer('Проверка уже запущена или интервал ещё не истёк.')
        return
    limits[chat_id] = float('inf')
    try:
        task = await _schedule(message, target, db, settings, registry, bot)
    except (Exception, asyncio.CancelledError):
        limits.pop(chat_id, None)
        raise

    def release(done):
        until = now + settings.check_interval_s
        if done.cancelled() or done.exception() or not done.result() or until <= monotonic():
            limits.pop(chat_id, None)
        else:
            limits[chat_id] = until
            def expire():
                if limits.get(chat_id) == until:
                    limits.pop(chat_id)
            done.get_loop().call_later(max(0, until - monotonic()), expire)

    task.add_done_callback(release)


async def _schedule(message, target, db, settings, registry, bot):
    point = await db.ensure_observation_point()
    kind = _target_kind(target)
    check_id = await create_check(
        db,
        target_value=target,
        target_kind=kind,
        observation_point_id=point.id,
        chat_id=message.chat.id,
    )

    status_text = f"Проверяю {target}…"
    try:
        status_message = await message.answer(status_text)
    except (Exception, asyncio.CancelledError):
        try:
            await fail_check(db, check_id, 'Не удалось отправить начальное сообщение')
        except Exception:
            log.error('check_id=%s: не удалось записать FAILED', check_id)
        raise
    observation = point.label()

    task = asyncio.create_task(
        _run_and_report(
            bot=bot,
            db=db,
            settings=settings,
            check_id=check_id,
            target=target,
            observation=observation,
            chat_id=message.chat.id,
            status_message_id=status_message.message_id,
            registry=registry,
        )
    )
    # Без этого исключение фоновой задачи теряется в логе asyncio без контекста
    # проверки, и связать падение с конкретным check_id будет нечем.
    task.add_done_callback(_log_task_failure)
    return task


def _log_task_failure(task: asyncio.Task) -> None:
    if task.cancelled():
        return
    exc = task.exception()
    if exc is not None:
        log.error("background probe task failed", exc_info=exc)


async def _run_and_report(
    *,
    bot: Bot,
    db: Database,
    settings: Settings,
    check_id: int,
    target: str,
    observation: str,
    chat_id: int,
    status_message_id: int,
    registry=None,
) -> bool:
    """Прогоняет проверку, обновляя прогресс черновиком и завершая отчётом."""
    last_draft = 0.0
    loop = asyncio.get_running_loop()

    async def on_progress(snapshot: JobSnapshot) -> None:
        nonlocal last_draft
        now = loop.time()
        if now - last_draft < settings.draft_interval_s:
            return
        last_draft = now
        text = _draft_text(target, snapshot)
        try:
            await bot.send_rich_message_draft(
                chat_id=chat_id,
                draft_id=status_message_id,
                rich_message=_draft_message(text),
            )
        except Exception:  # noqa: BLE001 — черновик необязателен, падать нельзя
            log.debug("draft update failed", exc_info=True)

    try:
        async with AgentClient(
            settings.agent_url,
            default_timeout_ms=settings.agent_timeout_ms,
            throughput_bytes=settings.throughput_bytes,
        ) as agent:
            report = await run_check(
                db,
                agent,
                settings,
                targets=[target],
                observation_point_id=0,
                check_id=check_id,
                probes=_probes_for(target),
                registry=registry,
                on_progress=on_progress,
            )
    except (Exception, asyncio.CancelledError) as exc:
        reason = 'Измерение отменено' if isinstance(exc, asyncio.CancelledError) else 'Ошибка фоновой проверки'
        try:
            await fail_check(db, check_id, reason)
        except Exception:
            log.error('check_id=%s: не удалось записать FAILED', check_id)
        raise

    sent = await _deliver_report(
        bot=bot,
        report=report,
        observation=observation,
        chat_id=chat_id,
        status_message_id=status_message_id,
        compact=settings.new_card and _target_kind(target) in (TargetKind.DOMAIN, TargetKind.NET),
        markup=keyboard(check_id, chat_id > 0) if settings.new_card and report.reports else None,
    )
    if sent and report.reports and (settings.new_card or settings.ru_file):
        async with db.session() as session:
            check = await session.get(Check, check_id)
            if not check or check.chat_id != chat_id:
                return False
            check.message_id = sent.message_id
            await session.commit()
        if settings.ru_file:
            try:
                await supplement(bot, db, check_id, chat_id, sent.message_id, settings.ru_file,
                                 reply_id=sent.message_id)
            except Exception:
                log.warning('check_id=%s: дополнение РФ недоступно', check_id, exc_info=True)
    return report.status.value == 'done'


async def _deliver_report(
    *,
    bot: Bot,
    report: CheckReport,
    observation: str,
    chat_id: int,
    status_message_id: int,
    compact: bool = False,
    markup=None,
) -> Message | None:
    """Отправляет результат: короткий — обычным сообщением, подробный — rich."""
    try:
        await bot.delete_message(chat_id=chat_id, message_id=status_message_id)
    except Exception:  # noqa: BLE001
        log.debug("could not delete status message", exc_info=True)

    short = None
    if report.status.value != "done" or len(report.reports) != 1:
        short = await bot.send_message(chat_id=chat_id, text=build_short_report(report, observation=observation))

    if report.status.value != "done":
        return

    text = None
    if compact and len(report.reports) == 1:
        item = report.reports[0]
        message, text = compact_report(item.target, item.raw, observation, item.observed_at or report.finished_at)
    else:
        message = build_rich_message(report, observation=observation)
    message = enforce_limits(message)
    try:
        return await bot.send_rich_message(chat_id=chat_id, rich_message=message, reply_markup=markup)
    except Exception:  # noqa: BLE001
        # Rich-сообщение может быть недоступно конкретному клиенту API или
        # отклонено по лимитам — тогда отдаём текстовую сводку.
        log.warning("rich message failed, falling back to text", exc_info=True)
        if len(report.reports) == 1:
            return await bot.send_message(chat_id=chat_id, text=text or build_short_report(report, observation=observation), reply_markup=markup)
        return short


def _draft_message(text: str):
    from .rendering import InputRichBlockParagraph, InputRichMessage

    return InputRichMessage(blocks=[InputRichBlockParagraph(text=text)])


def _draft_text(target: str, snapshot: JobSnapshot) -> str:
    progress = snapshot.progress
    if snapshot.current_probe:
        return f"Проверяю {target}: {snapshot.current_probe}…"
    if progress.total:
        return f"Проверяю {target}: {progress.completed} из {progress.total} ({progress.percent}%)"
    return f"Проверяю {target}…"


def _target_kind(raw: str) -> TargetKind:
    """Вид цели для записи в БД. Агент определит его точнее сам."""
    return target_kind_for(raw)


def _probes_for(target: str) -> list[str]:
    """Набор зондов зависит от вида цели; единый источник — service.probes_for."""
    return probes_for(_target_kind(target))
