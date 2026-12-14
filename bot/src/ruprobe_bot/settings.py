"""Настройки бота: читаются из окружения через pydantic-settings."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


BOT_DIR = Path(__file__).resolve().parents[2]
ROOT = BOT_DIR.parent if BOT_DIR.name == 'bot' else BOT_DIR


class Settings(BaseSettings):
    """Конфигурация процесса бота.

    Локальные пути отсчитываются от корня проекта, не от текущего каталога.
    """

    model_config = SettingsConfigDict(
        env_file=ROOT / '.env',
        env_file_encoding="utf-8",
        extra="ignore",
        populate_by_name=True,
    )

    bot_token: str = Field(default="", alias="BOT_TOKEN")
    # Прокси только для Telegram Bot API, например socks5://127.0.0.1:1080
    # или http://user:pass@proxy.example:3128. Пустое значение — прямое соединение.
    telegram_proxy: str = Field(default="", alias="TELEGRAM_PROXY")
    agent_url: str = Field(default="http://127.0.0.1:8080", alias="AGENT_URL")
    db_path: Path = Field(default=Path(".tmp/ruprobe.sqlite3"), alias="DB_PATH")

    # Точка наблюдения. По docs/tspu-model.md это первичный ключ измерения,
    # а не метаданные, поэтому значения обязательны и хранятся отдельной строкой.
    region: str = Field(default="default", alias="REGION")
    operator: str = Field(default="default", alias="OPERATOR")
    observation_name: str = Field(default="local agent", alias="OBSERVATION_NAME")
    new_card: bool = Field(default=True, alias='NEW_CARD')
    district: str = Field(default='', alias='DISTRICT')
    ru_file: str = Field(default='', alias='RU_FILE')
    check_interval_s: float = Field(default=10, ge=0, allow_inf_nan=False, alias='CHECK_INTERVAL_S')
    mmdb_asn: str = Field(default='', alias='MMDB_ASN')
    mmdb_city: str = Field(default='', alias='MMDB_CITY')

    @field_validator('ru_file', 'mmdb_asn', 'mmdb_city')
    @classmethod
    def optional_path(cls, value: str) -> str:
        return str(ROOT / value.strip()) if value.strip() else ''

    # Сколько ждать готовности задания и как часто опрашивать агент.
    poll_interval_s: float = Field(default=1.5, alias="POLL_INTERVAL_S")
    poll_timeout_s: float = Field(default=600.0, alias="POLL_TIMEOUT_S")
    agent_timeout_ms: int = Field(default=5000, alias="AGENT_TIMEOUT_MS")
    throughput_bytes: int = Field(default=1 << 20, alias="THROUGHPUT_BYTES")
    neighbor_limit: int = Field(default=16, alias="NEIGHBOR_LIMIT")
    neighbor_scope: str = Field(default="/24", alias="NEIGHBOR_SCOPE")

    # Локальная аннотация после измерения, не сигнал классификатора.
    registry_enabled: bool = Field(default=True, alias="REGISTRY_ENABLED")
    registry_refresh_s: int = Field(default=3600, alias="REGISTRY_REFRESH_S")
    registry_url_ipsum: str = Field(
        default="https://antifilter.network/download/ipsum.lst", alias="REGISTRY_URL_IPSUM"
    )
    registry_url_ipsmart: str = Field(
        default="https://antifilter.network/download/ipsmart.lst", alias="REGISTRY_URL_IPSMART"
    )
    registry_cache_path: Path = Field(
        default=Path(".tmp/registry_cache.txt"), alias="REGISTRY_CACHE_PATH"
    )

    @field_validator('db_path', 'registry_cache_path')
    @classmethod
    def absolute_path(cls, path: Path) -> Path:
        if path.drive and not path.root:
            raise ValueError('Use an absolute drive path')
        return (ROOT / path).resolve()

    # Прогресс через черновик: черновик живёт 30 секунд, поэтому обновляем чаще.
    draft_interval_s: float = Field(default=4.0, alias="DRAFT_INTERVAL_S")

    # Ограничения rich-сообщений из docs/stack.md: 32768 символов, 500 блоков.
    max_rich_chars: int = 32768
    max_rich_blocks: int = 500
    max_table_rows: int = 40

    @property
    def database_url(self) -> str:
        return f"sqlite+aiosqlite:///{self.db_path}"


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
