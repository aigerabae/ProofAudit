from pathlib import Path
from typing import Literal

from pydantic_settings import BaseSettings, SettingsConfigDict

ROOT = Path(__file__).resolve().parents[2]  # корень проекта (рядом docker-compose.yml)


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    database_url: str = "postgresql+asyncpg://proofaudit:proofaudit@127.0.0.1:5432/proofaudit"
    redis_url: str = "redis://127.0.0.1:6379/0"
    anthropic_api_key: str | None = None
    claude_model: str = "claude-opus-5-5"
    # Второй отчёт (аналитика Claude): глубина рассуждений, лимит ответа, таймаут запроса
    claude_effort: Literal["low", "medium", "high", "xhigh", "max"] = "medium"
    claude_max_tokens: int = 16000
    claude_timeout_s: float = 300.0
    # "default" — при отказе модели сервер Anthropic повторит запрос на запасной модели; "off" — нет
    claude_fallbacks: Literal["default", "off"] = "default"

    # Ограничения ввода (input-spec.md, разделы 1 и 12)
    max_upload_bytes: int = 2 * 1024 * 1024
    max_policies: int = 50
    max_workloads: int = 300
    # Сколько POST /api/audit ждёт воркер, прежде чем ответить 202 + audit_id
    audit_sync_timeout_s: float = 60.0
    # Воркер: зависшие задачи перезапускаются, после N попыток помечаются failed
    job_stale_after_s: int = 300
    job_max_attempts: int = 3
    auto_report: bool = True
    # Аналитика Claude строится в фоне после детерминированного отчёта
    auto_analysis: bool = True
    analysis_concurrency: int = 2
    analysis_stale_after_s: int = 900

    demo_dir: Path = ROOT / "demo" / "shopdemo"
    frontend_dir: Path = ROOT.parent / "frontend"  # Breakthrough/frontend, статический, без сборки


settings = Settings()

DEFAULT_ZONES: dict[str, list[str]] = {"internal": ["10.0.0.0/8"], "admin": ["10.0.99.0/24"]}
