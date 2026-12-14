import asyncio
from pathlib import Path

import httpx
import pytest

from ruprobe_bot.registry import BlockRegistry, registry_note_for
from ruprobe_bot.settings import Settings

URLS = ['https://registry.invalid/a.lst', 'https://registry.invalid/b.lst']


@pytest.fixture
def lists(monkeypatch):
    responses = [httpx.Response(200, text='# comment\n\n192.0.2.0/24'),
                 httpx.Response(200, text='198.51.100.5')]

    def handler(request):
        result = responses[URLS.index(str(request.url))]
        if isinstance(result, BaseException):
            raise result
        return result

    client = httpx.AsyncClient
    monkeypatch.setattr(httpx, 'AsyncClient', lambda **kw: client(transport=httpx.MockTransport(handler), **kw))
    return responses


async def test_roundtrip(tmp_path, lists):
    path = tmp_path / 'cache'
    reg = BlockRegistry(urls=URLS, cache_path=path)
    assert await reg.refresh()
    restored = BlockRegistry(urls=URLS, cache_path=path)
    assert await restored.load_cache()
    for obj in (reg, restored):
        hit = obj.lookup('192.0.2.55')
        assert hit.listed and hit.source == 'a.lst' and hit.prefix == '192.0.2.0/24'
        assert hit.complete and hit.list_age_s is not None
        assert obj.lookup('198.51.100.5').source == 'b.lst'
        miss = obj.lookup('203.0.113.1')
        assert miss.known and not miss.listed
        note = registry_note_for(miss, 'block_l3l4')
        assert 'проверенных списках' in note and 'РКН' not in note
        assert all(name in note for name in ('a.lst', 'b.lst'))
    path.write_bytes(path.read_bytes().replace(b'192.0.2', b'192.0.3'))
    assert not await restored.load_cache()
    assert restored.lookup('192.0.2.55').listed


@pytest.mark.parametrize('failure', ['404', 'offline', 'empty', 'broken', 'cancel', 'write', 'partial', 'mask'])
async def test_preserve(tmp_path, lists, monkeypatch, failure):
    path = tmp_path / 'cache'
    reg = BlockRegistry(urls=URLS, cache_path=path)
    assert await reg.refresh()
    old = path.read_bytes()
    lists[0] = httpx.Response(200, text='203.0.113.1')
    if failure == 'offline':
        lists[:] = [httpx.ConnectError('offline')] * 2
    elif failure == 'write':
        def fail(temp, target):
            assert temp.parent == path.parent and temp != path and target == path
            raise OSError('disk')
        monkeypatch.setattr(Path, 'replace', fail)
    else:
        lists[1] = {'404': httpx.Response(404), 'empty': httpx.Response(200, text='# empty\n'),
                    'broken': httpx.Response(200, text='192.0.2.1\ngarbage'),
                    'partial': httpx.Response(206, text='192.0.2.1'),
                    'mask': httpx.Response(200, text='192.0.2.1/24'),
                    'cancel': asyncio.CancelledError()}[failure]
    if failure == 'cancel':
        with pytest.raises(asyncio.CancelledError):
            await reg.refresh()
    else:
        assert not await reg.refresh()
    assert list(tmp_path.iterdir()) == [path] and path.read_bytes() == old
    restored = BlockRegistry(urls=URLS, cache_path=path)
    assert await restored.load_cache()
    for obj in (reg, restored):
        assert obj.lookup('192.0.2.55').listed and not obj.lookup('203.0.113.1').listed


@pytest.mark.parametrize('date', ['', '# loaded_at: nan\n', '# loaded_at: 100\n'])
async def test_legacy(tmp_path, date):
    path = tmp_path / 'cache'
    path.write_text('# source: a.lst+b.lst\n' + date + '192.0.2.1\n')
    reg = BlockRegistry(urls=URLS, cache_path=path)
    assert await reg.load_cache()
    hit = reg.lookup('192.0.2.1')
    assert hit.listed and not hit.complete and not hit.source
    note = registry_note_for(hit)
    assert 'старый кэш' in note and 'полнота' in note
    if '100' in date:
        assert 'устарел' in note
    else:
        assert hit.list_age_s is None and 'дата неизвестна' in note
    path.write_text('192.0.2.1\nbroken')
    assert not await reg.load_cache()


async def test_cancel_during_staging(tmp_path, lists, monkeypatch):
    import ruprobe_bot.registry as registry

    path = tmp_path / 'cache'
    reg = BlockRegistry(urls=URLS, cache_path=path)
    assert await reg.refresh()
    old = path.read_bytes()
    lists[0] = httpx.Response(200, text='203.0.113.1')
    stage = registry._stage
    loop = asyncio.get_running_loop()

    def cancel(*args):
        temp = stage(*args)
        loop.call_soon_threadsafe(refresh.cancel)
        return temp

    monkeypatch.setattr(registry, '_stage', cancel)
    refresh = asyncio.create_task(reg.refresh())
    with pytest.raises(asyncio.CancelledError):
        await refresh
    assert path.read_bytes() == old and list(tmp_path.iterdir()) == [path]
    assert reg.lookup('192.0.2.55').listed
    assert await BlockRegistry(urls=URLS, cache_path=path).load_cache()


def test_registry_settings(monkeypatch):
    for name in ('ipsum', 'ipsmart'):
        key = 'REGISTRY_URL_' + name.upper()
        field = 'registry_url_' + name
        monkeypatch.delenv(key, raising=False)
        assert getattr(Settings(_env_file=None), field) == f'https://antifilter.network/download/{name}.lst'
        monkeypatch.setenv(key, URLS[0])
        assert getattr(Settings(_env_file=None), field) == URLS[0]


async def test_missing_vs_corrupt(tmp_path, caplog):
    path = tmp_path / 'cache'
    reg = BlockRegistry(urls=URLS, cache_path=path)
    assert not await reg.load_cache()
    assert 'cache rejected' not in caplog.text
    path.write_bytes(b'broken')
    assert not await reg.load_cache()
    assert 'cache rejected' in caplog.text


@pytest.mark.parametrize('failed', [0, 1])
async def test_partial_and_recovery(tmp_path, lists, failed):
    path = tmp_path / 'cache'
    reg = BlockRegistry(urls=URLS, cache_path=path)
    lists[failed] = httpx.Response(404) if failed else httpx.Response(200, text='192.0.2.1\nbroken')
    assert not await reg.refresh() and not path.exists()
    hit = reg.lookup('192.0.2.55' if failed else '198.51.100.5')
    assert hit.listed and hit.known and not hit.complete
    if failed:
        assert 'не точная запись' in registry_note_for(hit)
    miss = reg.lookup('192.0.2.1' if not failed else '203.0.113.1')
    assert not miss.known and not miss.complete and 'неизвестен' in registry_note_for(miss)
    lists[:] = [httpx.Response(200, text='192.0.2.0/24'), httpx.Response(200, text='192.0.2.55/32')]
    assert await reg.refresh() and path.exists()
    exact = reg.lookup('192.0.2.55')
    assert exact.complete and exact.prefix == '192.0.2.55/32' and exact.source == 'b.lst'


async def test_fallback_age(tmp_path, lists, monkeypatch):
    monkeypatch.setattr('ruprobe_bot.registry.time.time', lambda: 100000)
    path = tmp_path / 'cache'
    assert await BlockRegistry(urls=URLS, cache_path=path).refresh()
    reg = BlockRegistry(urls=URLS, cache_path=path)
    monkeypatch.setattr('ruprobe_bot.registry.time.time', lambda: 190000)
    assert await reg.load_cache()
    lists[0] = httpx.Response(404)
    assert not await reg.refresh()
    hit = reg.lookup('192.0.2.55')
    assert hit.complete and hit.list_age_s == 90000 and 'устарел' in registry_note_for(hit)


def test_scope():
    reg = BlockRegistry(urls=URLS)
    for target in ('example.com', '2001:db8::1'):
        hit = reg.lookup(target)
        assert not hit.known and not hit.applicable and 'неприменимо' in registry_note_for(hit)
    assert 'недоступен' in registry_note_for(reg.lookup('192.0.2.1'))
