"""Клиент Go-агента: создать задание, опрашивать статус с backoff.

Контракт описан в разделе 3 плана. Клиент намеренно не делает ретраев самой
пробы: повтор — это новое измерение, и решать о нём должен вызывающий код.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable

import httpx


class AgentError(RuntimeError):
    """Агент недоступен или ответил ошибкой."""


class AgentJobLost(AgentError):
    """Агент не знает такое задание.

    Отдельный тип, потому что исход принципиально отличается от сетевой ошибки:
    агент перезапустился, in-flight задание потеряно, и проверку нужно помечать
    упавшей, а не «ещё идёт». Иначе прогресс-сообщение в Telegram повиснет навсегда.
    """


@dataclass(slots=True)
class JobProgress:
    completed: int = 0
    total: int = 0

    @property
    def percent(self) -> int:
        if self.total <= 0:
            return 0
        return min(100, int(self.completed * 100 / self.total))


@dataclass(slots=True)
class JobSnapshot:
    job_id: str
    status: str
    progress: JobProgress = field(default_factory=JobProgress)
    results: list[dict[str, Any]] = field(default_factory=list)
    error: str | None = None
    current_probe: str | None = None

    @property
    def is_done(self) -> bool:
        return self.status in {"done", "failed"}


class AgentClient:
    """Тонкая обёртка над HTTP-контрактом агента."""

    def __init__(
        self,
        base_url: str,
        *,
        default_timeout_ms: int = 5000,
        throughput_bytes: int = 1 << 20,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._default_timeout_ms = default_timeout_ms
        self._throughput_bytes = throughput_bytes
        self._client = client
        self._owns_client = client is None

    async def __aenter__(self) -> "AgentClient":
        if self._client is None:
            self._client = self._new_client()
        return self

    def _new_client(self) -> httpx.AsyncClient:
        # Системный прокси Windows может перехватывать даже запросы к localhost.
        local = httpx.URL(self._base_url).host in {"localhost", "127.0.0.1", "::1"}
        return httpx.AsyncClient(base_url=self._base_url, timeout=30.0, trust_env=not local)

    async def __aexit__(self, *exc_info: object) -> None:
        if self._owns_client and self._client is not None:
            await self._client.aclose()
            self._client = None

    @property
    def client(self) -> httpx.AsyncClient:
        if self._client is None:
            # Ленивая инициализация: клиент можно использовать и без контекста.
            self._client = self._new_client()
        return self._client

    async def health(self) -> dict[str, Any]:
        try:
            response = await self.client.get("/health")
            response.raise_for_status()
            return response.json()
        except httpx.HTTPError as exc:
            raise AgentError(f"agent health failed: {exc}") from exc

    async def submit_batch(self, targets: list[str], **options: Any) -> str:
        job_id, _ = await self._submit_batch(targets, **options)
        return job_id

    async def _submit_batch(
        self,
        targets: list[str],
        *,
        probes: list[str] | None = None,
        timeout_ms: int | None = None,
        port: int | None = None,
        throughput_bytes: int | None = None,
        neighbor_limit: int | None = None,
        neighbor_scope: str | None = None,
        expand_limit: int | None = None,
    ) -> tuple[str, int]:
        """Возвращает ID и число целей после раскрытия агентом."""
        payload: dict[str, Any] = {
            "targets": targets,
            "timeout_ms": timeout_ms or self._default_timeout_ms,
            "throughput_bytes": throughput_bytes or self._throughput_bytes,
        }
        if probes:
            payload["probes"] = probes
        if port:
            payload["port"] = port
        if neighbor_limit:
            payload["neighbor_limit"] = neighbor_limit
        if neighbor_scope:
            payload["neighbor_scope"] = neighbor_scope
        if expand_limit:
            payload["expand_limit"] = expand_limit

        try:
            response = await self.client.post("/probe/batch", json=payload)
        except httpx.HTTPError as exc:
            raise AgentError(f"agent unreachable: {exc}") from exc

        if response.status_code == 404:
            raise AgentJobLost("agent does not expose /probe/batch")
        if response.status_code >= 400:
            raise AgentError(f"agent rejected batch: {response.status_code} {response.text[:200]}")
        data = self._object(response, 202)
        job_id, total = data.get('job_id'), data.get('total')
        if not isinstance(job_id, str) or not job_id.strip() or type(total) is not int or total < 1:
            raise AgentError('Некорректное подтверждение задания')
        return job_id, total

    @staticmethod
    def _object(response: httpx.Response, expected: int) -> dict[str, Any]:
        try:
            data = response.json()
        except ValueError as exc:
            raise AgentError('Некорректный JSON агента') from exc
        if response.status_code != expected or not isinstance(data, dict):
            raise AgentError('Некорректный ответ агента')
        return data

    async def job(self, job_id: str) -> JobSnapshot:
        """Читает состояние задания. 404 превращается в AgentJobLost."""
        try:
            response = await self.client.get(f"/jobs/{job_id}")
        except httpx.HTTPError as exc:
            raise AgentError(f"agent unreachable: {exc}") from exc

        if response.status_code == 404:
            raise AgentJobLost(f"job {job_id} lost by agent")
        if response.status_code >= 400:
            raise AgentError(f"agent error: {response.status_code} {response.text[:200]}")

        data = self._object(response, 200)
        progress = data.get('progress')
        if (data.get('job_id') != job_id or data.get('status') not in ('queued', 'running', 'done', 'failed')
                or not isinstance(progress, dict)):
            raise AgentError('Некорректное состояние задания')
        completed, total = progress.get('completed'), progress.get('total')
        if type(completed) is not int or type(total) is not int or not 0 <= completed <= total:
            raise AgentError('Некорректный прогресс задания')
        if data.get('error') is not None and not isinstance(data['error'], str):
            raise AgentError('Некорректное описание ошибки')
        return JobSnapshot(
            job_id=job_id,
            status=data['status'],
            progress=JobProgress(completed, total),
            results=data.get("results") or [],
            error=data.get("error"),
            current_probe=data.get("current_probe"),
        )

    async def run_job(
        self,
        targets: list[str],
        *,
        probes: list[str] | None = None,
        timeout_ms: int | None = None,
        port: int | None = None,
        neighbor_limit: int | None = None,
        neighbor_scope: str | None = None,
        poll_interval: float = 1.5,
        poll_timeout: float = 600.0,
        on_progress: Any = None,
        on_accepted: Callable[[str], Awaitable[None]] | None = None,
    ) -> tuple[str, JobSnapshot]:
        """Создаёт задание и ждёт его завершения.

        Опрос с линейным backoff до потолка: короткий первый интервал даёт
        отзывчивый прогресс на маленьких целях, рост интервала не молотит
        агент на длинных диапазонах.
        """
        job_id, expected = await self._submit_batch(
            targets,
            probes=probes,
            timeout_ms=timeout_ms,
            port=port,
            neighbor_limit=neighbor_limit,
            neighbor_scope=neighbor_scope,
        )

        if on_accepted is not None:
            await on_accepted(job_id)
        try:
            return await asyncio.wait_for(
                self._poll(job_id, expected, poll_interval, on_progress), timeout=poll_timeout
            )
        except asyncio.TimeoutError as exc:
            raise AgentError(f"job {job_id} did not finish within {poll_timeout:g}s") from exc

    async def _poll(self, job_id: str, expected: int, interval: float, on_progress: Any) -> tuple[str, JobSnapshot]:
        while True:
            snapshot = await self.job(job_id)
            if snapshot.progress.total != expected:
                raise AgentError('Изменилось число целей задания')
            if on_progress is not None:
                result = on_progress(snapshot)
                if asyncio.iscoroutine(result):
                    await result
            if snapshot.is_done:
                return job_id, snapshot
            await asyncio.sleep(interval)
            interval = min(interval * 1.25, 4.0)
