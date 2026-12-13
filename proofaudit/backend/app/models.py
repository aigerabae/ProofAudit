"""История аудитов в PostgreSQL.

Храним только модель сети (результат парсера), зоны, политики, вердикты и отчёт.
Исходные YAML-файлы и Secret не сохраняем (input-spec.md, раздел 1).
"""

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import CheckConstraint, DateTime, Index, String, Text, func
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db import Base

STATUSES = ("queued", "running", "done", "failed")
REPORT_STATUSES = ("pending", "done", "failed", "skipped")


class Audit(Base):
    __tablename__ = "audits"
    __table_args__ = (
        CheckConstraint(f"status IN {STATUSES}", name="audits_status_check"),
        Index("audits_created_at_idx", "created_at"),
        Index("audits_status_idx", "status"),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )
    status: Mapped[str] = mapped_column(String(16), default="queued")
    attempts: Mapped[int] = mapped_column(default=0)
    source: Mapped[str | None] = mapped_column(String(64))

    model: Mapped[dict[str, Any]] = mapped_column(JSONB)
    zones: Mapped[dict[str, Any]] = mapped_column(JSONB)
    policies: Mapped[list[dict[str, Any]]] = mapped_column(JSONB)

    result: Mapped[dict[str, Any] | None] = mapped_column(JSONB)  # verdicts, summary, graph
    summary: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    duration_ms: Mapped[int | None]
    error: Mapped[str | None] = mapped_column(Text)
    error_code: Mapped[str | None] = mapped_column(String(32))

    report_status: Mapped[str] = mapped_column(String(16), default="pending")
    report: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    report_error: Mapped[str | None] = mapped_column(Text)

    # Второй отчёт: выводы и аналитика Claude поверх данных ядра (pending/done/failed/skipped)
    analysis_status: Mapped[str] = mapped_column(String(16), default="pending")
    analysis: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    analysis_error: Mapped[str | None] = mapped_column(Text)

    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
