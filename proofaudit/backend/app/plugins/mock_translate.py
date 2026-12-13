"""МОК перевода своих правил (input-spec.md, раздел 6.3).

Настоящая реализация: Claude -> Policy JSON, пересказ генерирует код.
Контракт: translate(text: str, model: dict[str, Any]) -> {"policy": {...}, "readback": str} | {"error": str}.
Мок понимает одну фразу для демо и честно отказывает на остальном.
"""

from __future__ import annotations

from typing import Any


def translate(text: str, model: dict[str, Any]) -> dict[str, Any]:
    t = text.lower()
    admin = next((w for w in model.get("workloads", []) if "admin" in w["name"]), None)
    if admin and "админ" in t and ("офис" in t or "vpn" in t):
        cidrs = (model.get("zones") or {}).get("admin") or ["10.0.99.0/24"]
        policy = {
            "id": "C1",
            "kind": "only_reachable_from",
            "target": {"namespace": admin["namespace"], "podSelector": admin["labels"]},
            "allowed_sources": [{"cidr": c} for c in cidrs],
            "port": None,
            "origin": "custom",
            "text": text,
        }
        return {"policy": policy}
    return {
        "error": "Не удалось понять правило, переформулируйте (перевод через Claude ещё не подключён)"
    }
