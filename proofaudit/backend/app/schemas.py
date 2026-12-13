"""Входные JSON-контракты и их валидация (input-spec.md, разделы 5, 6.2, 7, 12)."""

from __future__ import annotations

import ipaddress
import re
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .config import DEFAULT_ZONES, settings

CIDR_RE = re.compile(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/\d{1,2}$")


def check_cidr(value: str) -> str:
    if not isinstance(value, str) or not CIDR_RE.match(value.strip()):
        raise ValueError(f"«{value}»: неверный CIDR. Формат: 10.0.0.0/8")
    try:
        ipaddress.IPv4Network(value.strip(), strict=False)
    except ValueError:
        raise ValueError(f"«{value}»: неверный CIDR. Формат: 10.0.0.0/8") from None
    return value.strip()


class Zones(BaseModel):
    internal: list[str] = Field(default_factory=lambda: list(DEFAULT_ZONES["internal"]))
    admin: list[str] = Field(default_factory=lambda: list(DEFAULT_ZONES["admin"]))

    @field_validator("internal", "admin")
    @classmethod
    def _cidrs(cls, v: list[str]) -> list[str]:
        return [check_cidr(x) for x in v]

    def warnings(self) -> list[str]:
        nets = [ipaddress.IPv4Network(c, strict=False) for c in self.internal]
        return [
            f"Подсеть администраторов {a} не входит во внутреннюю сеть"
            for a in self.admin
            if not any(ipaddress.IPv4Network(a, strict=False).subnet_of(n) for n in nets)
        ]


class Target(BaseModel):
    namespace: str = Field(min_length=1)
    podSelector: dict[str, str] = Field(default_factory=dict)


class Source(BaseModel):
    model_config = ConfigDict(extra="forbid")
    cidr: str | None = None
    namespace: str | None = None
    podSelector: dict[str, str] | None = None

    @model_validator(mode="after")
    def _one_kind(self) -> Source:
        if self.cidr is not None:
            check_cidr(self.cidr)
            if self.namespace or self.podSelector:
                raise ValueError("источник — это либо {cidr}, либо {namespace, podSelector}")
        elif not self.namespace:
            raise ValueError("у источника-пода нужен namespace")
        return self

    def dump(self) -> dict[str, Any]:
        return self.model_dump(exclude_none=True)


class Policy(BaseModel):
    model_config = ConfigDict(extra="allow")
    id: str = Field(min_length=1, max_length=32)
    kind: Literal["not_reachable_from_internet", "only_reachable_from", "all_pods_isolated"]
    target: Target | None = None
    namespace: str | None = None  # для all_pods_isolated
    allowed_sources: list[Source] | None = None
    port: int | None = Field(default=None, ge=1, le=65535)
    origin: Literal["template", "custom"] = "template"
    text: str = ""

    @model_validator(mode="after")
    def _shape(self) -> Policy:
        if self.kind == "all_pods_isolated":
            if not (self.namespace or self.target):
                raise ValueError(f"{self.id}: для all_pods_isolated нужен namespace")
        elif self.target is None:
            raise ValueError(f"{self.id}: не указана цель (target)")
        # [] — «никто»: ядро считает запрещённым любой источник; без поля — ошибка
        if self.kind == "only_reachable_from" and self.allowed_sources is None:
            raise ValueError(f"{self.id}: для only_reachable_from нужен список источников allowed_sources")
        return self

    def dump(self) -> dict[str, Any]:
        """Policy JSON строго по разделу 6.2: ядро отвергает поля, лишние для вида политики."""
        d: dict[str, Any] = {"id": self.id, "kind": self.kind, "origin": self.origin}
        if self.text:
            d["text"] = self.text
        if self.kind == "all_pods_isolated":
            d["namespace"] = self.namespace or (self.target.namespace if self.target else "")
            return d
        assert self.target is not None
        d["target"] = self.target.model_dump()
        d["port"] = self.port  # null = любой порт
        if self.kind == "only_reachable_from":
            d["allowed_sources"] = [s.dump() for s in self.allowed_sources or []]
        return d


class Workload(BaseModel):
    model_config = ConfigDict(extra="allow")
    id: str
    namespace: str
    name: str
    labels: dict[str, str] = Field(default_factory=dict)
    ports: list[int] = Field(default_factory=list)


class Model(BaseModel):
    """Внутренняя модель (раздел 7). Лишние поля пропускаем как есть."""

    model_config = ConfigDict(extra="allow")
    namespaces: list[dict[str, Any]] = Field(default_factory=list)
    workloads: list[Workload]
    services: list[dict[str, Any]] = Field(default_factory=list)
    networkPolicies: list[dict[str, Any]] = Field(default_factory=list)

    @field_validator("workloads")
    @classmethod
    def _non_empty(cls, v: list[Workload]) -> list[Workload]:
        if not v:
            raise ValueError("Не нашли ни одного сервиса. Загрузите файлы с Deployment или Pod")
        if len(v) > settings.max_workloads:
            raise ValueError(f"Слишком много сервисов (> {settings.max_workloads})")
        return v


class AuditRequest(BaseModel):
    model: Model
    zones: Zones = Field(default_factory=Zones)
    policies: list[Policy]
    wait: bool = True
    source: str | None = Field(default=None, max_length=64)

    @field_validator("policies")
    @classmethod
    def _policies(cls, v: list[Policy]) -> list[Policy]:
        if not v:
            raise ValueError("Выберите хотя бы одну проверку")
        if len(v) > settings.max_policies:
            raise ValueError(f"Слишком много проверок (> {settings.max_policies})")
        ids = [p.id for p in v]
        dup = {i for i in ids if ids.count(i) > 1}
        if dup:
            raise ValueError(f"Повторяются ID политик: {', '.join(sorted(dup))}")
        return v

    @model_validator(mode="after")
    def _targets_exist(self) -> AuditRequest:
        namespaces = {w.namespace for w in self.model.workloads}
        for p in self.policies:
            ns = p.target.namespace if p.target else p.namespace
            if ns not in namespaces:
                raise ValueError(f"{p.id}: namespace «{ns}» не найден среди загруженных сервисов")
        return self

    def payload(self) -> dict[str, Any]:
        model = self.model.model_dump()
        zones = self.zones.model_dump()
        model["zones"] = zones
        return {"model": model, "zones": zones, "policies": [p.dump() for p in self.policies]}


class TranslateRequest(BaseModel):
    text: str = Field(min_length=3, max_length=1000)
    model: Model


class CompanyLookupRequest(BaseModel):
    url: str = Field(min_length=1, max_length=2048)


class SpecificationExtractionRequest(BaseModel):
    text: str = Field(min_length=1, max_length=6000)
    model: Model


class ReportRequest(BaseModel):
    model_config = ConfigDict(extra="allow")
    audit_id: str | None = None
    verdicts: list[dict[str, Any]] | None = None
    summary: dict[str, Any] | None = None
    graph: dict[str, Any] | None = None
    model: dict[str, Any] | None = None
    policies: list[dict[str, Any]] | None = None

    @model_validator(mode="after")
    def _either(self) -> ReportRequest:
        if not self.audit_id and (
            self.verdicts is None or self.model is None or self.policies is None
        ):
            raise ValueError("Передайте audit_id или verdicts + model + policies")
        return self
