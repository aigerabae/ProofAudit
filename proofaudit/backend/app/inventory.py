"""inventory и suggested_policies для ответа /api/parse (input-spec.md, разделы 6.1 и 8).

Используется, только если подключённый парсер не вернул их сам.
"""

from __future__ import annotations

from typing import Any

DB_IMAGES = ("postgres", "mysql", "mariadb", "mongo", "redis")
DB_PORTS = {5432, 3306, 27017, 6379}
BACKEND_NAMES = ("api", "backend", "server")


def selector_matches(selector: dict[str, Any], labels: dict[str, Any]) -> bool:
    """Плоский селектор или {matchLabels, matchExpressions} (так его нормализует ядро)."""
    if isinstance(selector.get("matchLabels"), dict):
        match_labels = selector["matchLabels"]
        expressions = selector.get("matchExpressions") or []
    else:
        match_labels, expressions = selector, []
    if any(labels.get(k) != v for k, v in match_labels.items()):
        return False
    for e in expressions:
        actual, values = labels.get(e["key"]), e.get("values") or []
        ok = {
            "In": actual in values,
            "NotIn": actual not in values,
            "Exists": e["key"] in labels,
            "DoesNotExist": e["key"] not in labels,
        }.get(e["operator"], False)
        if not ok:
            return False
    return True


def _match(selector: dict[str, Any], labels: dict[str, Any]) -> bool:
    return bool(selector) and all(labels.get(k) == v for k, v in selector.items())


def guess(w: dict[str, Any]) -> str:
    image = (w.get("image") or "").lower()
    if any(x in image for x in DB_IMAGES) or DB_PORTS & set(w.get("ports") or []):
        return "database"
    if "admin" in w["name"].lower():
        return "admin"
    if any(x in w["name"].lower() for x in BACKEND_NAMES):
        return "backend"
    return "service"


def build_inventory(model: dict[str, Any]) -> list[dict[str, Any]]:
    out = []
    for w in model.get("workloads", []):
        exposed = any(
            s["namespace"] == w["namespace"]
            and s.get("type") in ("LoadBalancer", "NodePort")
            and _match(s.get("selector") or {}, w["labels"])
            for s in model.get("services", [])
        )
        has_policy = any(
            p["namespace"] == w["namespace"]
            and "Ingress" in p.get("policyTypes", ["Ingress"])
            and selector_matches(p.get("podSelector") or {}, w["labels"])
            for p in model.get("networkPolicies", [])
        )
        out.append(
            {
                "id": w["id"],
                "ports": w.get("ports", []),
                "exposed": exposed,
                "has_policy": has_policy,
                "guess": guess(w),
            }
        )
    return out


def _target(w: dict[str, Any]) -> dict[str, Any]:
    return {"namespace": w["namespace"], "podSelector": w["labels"]}


def suggest_policies(model: dict[str, Any], zones: dict[str, Any]) -> list[dict[str, Any]]:
    """Предвыбор шаблонов по найденным сервисам (раздел 6.1)."""
    ws = model.get("workloads", [])
    out: list[dict[str, Any]] = []

    def add(kind: str, w: dict[str, Any], text: str, **extra: Any) -> None:
        out.append(
            {
                "id": f"P{len(out) + 1}",
                "kind": kind,
                "target": _target(w),
                "port": None,
                "origin": "template",
                "text": text,
                **extra,
            }
        )

    for w in ws:
        g = guess(w)
        if g == "database":
            add("not_reachable_from_internet", w, f"{w['id']} недоступен из интернета")
            backends = [b for b in ws if b["namespace"] == w["namespace"] and guess(b) == "backend"]
            if backends:
                add(
                    "only_reachable_from",
                    w,
                    f"{w['id']} доступен только от {', '.join(b['id'] for b in backends)}",
                    allowed_sources=[_target(b) for b in backends],
                )
        elif g == "admin":
            add("not_reachable_from_internet", w, f"{w['id']} недоступна из интернета")
            if zones.get("admin"):
                add(
                    "only_reachable_from",
                    w,
                    f"{w['id']} доступна только из {', '.join(zones['admin'])}",
                    allowed_sources=[{"cidr": c} for c in zones["admin"]],
                )
    return out
