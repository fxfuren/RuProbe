from types import SimpleNamespace

import pytest

from ruprobe_bot import main
from ruprobe_bot.settings import Settings


class FakeSession:
    def __init__(self, proxy=None):
        self.proxy = proxy


class FakeBot:
    def __init__(self, token, session, default):
        self.token = token
        self.session = session
        self.default = default


@pytest.fixture(autouse=True)
def fake_aiogram(monkeypatch):
    monkeypatch.setattr(main, "AiohttpSession", FakeSession)
    monkeypatch.setattr(main, "Bot", FakeBot)


def test_telegram_proxy_setting_from_env(monkeypatch):
    monkeypatch.setenv("TELEGRAM_PROXY", "socks5://127.0.0.1:1080")
    settings = Settings(_env_file=None)
    assert settings.telegram_proxy == "socks5://127.0.0.1:1080"


def test_create_bot_without_proxy_uses_direct_session():
    settings = SimpleNamespace(bot_token="123456:test", telegram_proxy="  ")
    bot = main.create_bot(settings)
    assert bot.session.proxy is None


@pytest.mark.parametrize(
    "proxy",
    [
        "socks5://127.0.0.1:1080",
        "socks5://user:pass@proxy.example:1080",
        "http://proxy.example:3128",
    ],
)
def test_create_bot_passes_proxy_to_telegram_session(proxy):
    settings = SimpleNamespace(bot_token="123456:test", telegram_proxy=proxy)
    bot = main.create_bot(settings)
    assert bot.session.proxy == proxy


def test_create_bot_rejects_proxy_without_scheme():
    settings = SimpleNamespace(bot_token="123456:test", telegram_proxy="127.0.0.1:1080")
    with pytest.raises(ValueError, match="TELEGRAM_PROXY"):
        main.create_bot(settings)
