"""Локальные IPv4-списки — аннотация, а не сигнал классификатора."""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import logging
import tempfile
import time
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

import httpx

log = logging.getLogger(__name__)


@dataclass(slots=True)
class RegistryHit:
    listed: bool
    source: str | None = None
    prefix: str | None = None
    known: bool = False
    checked_at: datetime | None = None
    list_age_s: int | None = None
    applicable: bool = True
    complete: bool = False
    sources: tuple[str, ...] = ()
    legacy: bool = False

    def snapshot(self) -> dict:
        return {
            **asdict(self), 'sources': list(self.sources),
            'checked_at': self.checked_at.isoformat() if self.checked_at else None,
            'stale': self.list_age_s is not None and self.list_age_s > 86400,
            'note': registry_note_for(self),
        }


def _parse_list(text: str) -> list[ipaddress.IPv4Network]:
    networks = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        if '/' in line and not line.partition('/')[2].isdigit():
            raise ValueError('invalid prefix length')
        networks.append(ipaddress.IPv4Network(line))
    if not networks:
        raise ValueError('empty registry list')
    return networks


@dataclass
class _Snapshot:
    lists: dict[str, list[ipaddress.IPv4Network]]
    loaded_at: float | None
    legacy: bool = False

    @property
    def complete(self) -> bool:
        return not self.legacy and len(self.lists) == 2

    def encode(self) -> bytes:
        payload = json.dumps({
            'loaded_at': self.loaded_at,
            'lists': {name: '\n'.join(map(str, nets)) for name, nets in self.lists.items()},
        }).encode()
        return b'RuProbe-v2 ' + hashlib.sha256(payload).hexdigest().encode() + b'\n' + payload


def _decode(data: bytes, expected: list[str]) -> _Snapshot:
    header, _, payload = data.partition(b'\n')
    if not header.startswith(b'RuProbe-v2 '):
        text = data.decode()
        loaded = None
        for line in text.splitlines():
            if line.startswith('# loaded_at:'):
                try:
                    stamp = float(line.partition(':')[2])
                    loaded = stamp if 0 < stamp <= time.time() else None
                except ValueError:
                    loaded = None
        return _Snapshot({'': _parse_list(text)}, loaded, legacy=True)
    if header != b'RuProbe-v2 ' + hashlib.sha256(payload).hexdigest().encode():
        raise ValueError('registry checksum mismatch')
    obj = json.loads(payload)
    stamp = obj['loaded_at']
    lists = obj['lists']
    if not isinstance(stamp, (int, float)) or not 0 < stamp <= time.time():
        raise ValueError('invalid registry timestamp')
    if not isinstance(lists, dict) or not lists or (expected and list(lists) != expected):
        raise ValueError('registry sources mismatch')
    return _Snapshot({name: _parse_list(text) for name, text in lists.items()}, stamp)


def _stage(path: Path, snapshot: _Snapshot) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        temp = Path(stream.name)
    try:
        data = snapshot.encode()
        temp.write_bytes(data)
        if temp.read_bytes() != data:
            raise OSError('registry cache verification failed')
        return temp
    except BaseException:
        temp.unlink(missing_ok=True)
        raise


class BlockRegistry:
    def __init__(self, *, urls: list[str], cache_path: Path | None = None,
                 refresh_s: int = 3600, timeout_s: float = 30.0) -> None:
        self._urls = [u for u in urls if u]
        names = [urlsplit(u).path.rsplit('/', 1)[-1] for u in self._urls]
        self._names = [name if name and names.count(name) == 1 else f'{urlsplit(u).hostname}/{name} [{i}]'
                       for i, (name, u) in enumerate(zip(names, self._urls), 1)]
        self._cache_path = cache_path
        self._refresh_s = max(refresh_s, 60)
        self._timeout_s = timeout_s
        self._snapshot = _Snapshot({}, None)
        self._task: asyncio.Task | None = None
        self._stop = asyncio.Event()

    async def refresh(self) -> bool:
        if not self._urls:
            return False
        lists = {}
        try:
            async with httpx.AsyncClient(timeout=self._timeout_s, follow_redirects=True) as client:
                for name, url in zip(self._names, self._urls):
                    try:
                        response = await client.get(url)
                        if response.status_code != 200:
                            raise ValueError(f'HTTP {response.status_code}')
                        lists[name] = _parse_list(response.content.decode('utf-8-sig'))
                    except (httpx.HTTPError, httpx.InvalidURL, ValueError, OSError) as exc:
                        log.warning('registry source %s failed: %s', name, exc)
            snapshot = _Snapshot(lists, time.time())
            if not snapshot.complete:
                if lists and not self._snapshot.complete:
                    self._snapshot = snapshot
                return False
            if self._cache_path is not None:
                await self._save_cache(snapshot)
            self._snapshot = snapshot
            return True
        except (httpx.HTTPError, ValueError, OSError) as exc:
            log.warning('registry refresh failed: %s', exc)
            return False

    async def _save_cache(self, snapshot: _Snapshot) -> None:
        path = self._cache_path
        assert path is not None
        # Рабочий поток готовит только временный файл. Публикация — без await.
        task = asyncio.create_task(asyncio.to_thread(_stage, path, snapshot))
        try:
            temp = await asyncio.shield(task)
        except asyncio.CancelledError:
            try:
                (await task).unlink(missing_ok=True)
            except OSError as exc:
                log.warning('registry staging cancelled: %s', exc)
            raise
        try:
            temp.replace(path)
        except OSError:
            temp.unlink(missing_ok=True)
            raise

    async def load_cache(self) -> bool:
        if self._cache_path is None:
            return False
        try:
            data = await asyncio.to_thread(self._cache_path.read_bytes)
            self._snapshot = _decode(data, self._names)
            return True
        except FileNotFoundError:
            log.info('registry cache not yet created')
            return False
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
            log.warning('registry cache rejected: %s', exc)
            return False

    @property
    def known(self) -> bool:
        return bool(self._snapshot.lists)

    def list_age_s(self) -> int | None:
        stamp = self._snapshot.loaded_at
        return int(time.time() - stamp) if stamp is not None else None

    def lookup_ip(self, ip: str) -> RegistryHit:
        hit = RegistryHit(False, checked_at=datetime.now(timezone.utc))
        try:
            addr = ipaddress.IPv4Address(ip)
        except ValueError:
            hit.applicable = False
            return hit
        snapshot = self._snapshot
        hit.legacy = snapshot.legacy
        hit.complete = snapshot.complete
        hit.sources = tuple(snapshot.lists) if not snapshot.legacy else ()
        hit.list_age_s = self.list_age_s()
        best = -1
        for name, networks in snapshot.lists.items():
            for network in networks:
                if network.prefixlen > best and addr in network:
                    best = network.prefixlen
                    hit.listed = True
                    hit.source = name or None
                    hit.prefix = str(network)
        hit.known = hit.complete or hit.listed
        return hit

    def lookup(self, target: str) -> RegistryHit:
        return self.lookup_ip(target.strip())

    def start(self) -> None:
        if self._task is None:
            self._task = asyncio.create_task(self._loop())

    async def stop(self) -> None:
        self._stop.set()
        if self._task is not None:
            self._task.cancel()
            try:
                await self._task
            except (asyncio.CancelledError, Exception):
                pass
            self._task = None

    async def _loop(self) -> None:
        if not self.known:
            await self.load_cache()
        while not self._stop.is_set():
            try:
                await self.refresh()
            except Exception:
                log.exception('registry refresh failed')
            try:
                await asyncio.wait_for(self._stop.wait(), timeout=self._refresh_s)
            except asyncio.TimeoutError:
                pass


def registry_note_for(hit: RegistryHit | None, klass_value: str | None = None) -> str:
    if hit is None:
        return ''
    if not hit.applicable:
        return 'Реестр IPv4: неприменимо к этой цели'
    if not hit.listed and not hit.known and not hit.sources and not hit.legacy:
        return 'Реестр блокировок недоступен — пометка о реестре отсутствует'
    age = 'дата неизвестна'
    if hit.list_age_s is not None:
        hours = hit.list_age_s // 3600
        age = f'возраст {hours} ч' if hours else 'возраст <1 ч'
        if hit.list_age_s > 86400:
            age += ', список устарел'
    if hit.legacy:
        age += ', старый кэш: полнота и целостность не подтверждены'
    elif not hit.complete:
        age += ', неполные данные'
    if hit.listed:
        source = hit.source or 'источник неизвестен'
        if hit.prefix and not hit.prefix.endswith('/32'):
            return (f'Адрес входит в сеть {hit.prefix} из {source} ({age}). '
                    'Это не точная запись об адресе и не доказательство блокировки.')
        return f'Совпадение в реестре блокировок: {source}, {hit.prefix} ({age}). Это не доказательство блокировки.'
    if not hit.complete:
        return f'Реестр проверен не полностью, результат неизвестен ({age})'
    return f'В проверенных списках ({", ".join(hit.sources)}) совпадений нет; {age}'
