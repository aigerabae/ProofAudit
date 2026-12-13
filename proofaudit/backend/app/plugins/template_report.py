"""МОК генератора отчёта (input-spec.md, раздел 11) — только код, без Claude.

Настоящая реализация (Айгерим) добавляет пояснения от Claude. Контракт:
build_report(audit_result: dict[str, Any], model: dict[str, Any], policies: list[dict[str, Any]]) -> dict[str, Any].
Все цифры и вердикты здесь вставляет код; блоки для Claude помечены ai=False.
"""

from __future__ import annotations

from typing import Any

ICON = {"proved": "✓", "violated": "✗", "unknown": "?"}
LABEL = {
    "proved": "Доказано для всех возможных запросов",
    "violated": "Нарушено",
    "unknown": "Не удалось проверить",
}

OUT_OF_SCOPE = [
    "Загруженные манифесты совпадают с тем, что реально развёрнуто.",
    "В кластере установлен сетевой плагин, который применяет NetworkPolicy.",
    "Для LoadBalancer/NodePort сохраняется исходный IP клиента (externalTrafficPolicy: Local).",
    "Не проверяются: исходящий трафик, Ingress-контроллеры, уязвимости в самом ПО, украденные учётные данные.",
]
METHOD = (
    "Детерминированный парсер превращает манифесты в модель сети; политики формулируются шаблонами "
    "или своими словами и подтверждаются человеком; Z3 проверяет каждую политику для всех 2^32 адресов "
    "и всех портов и либо доказывает её, либо выдаёт конкретный пример атаки."
)


def build_report(
    audit_result: dict[str, Any], model: dict[str, Any], policies: list[dict[str, Any]]
) -> dict[str, Any]:
    s = audit_result["summary"]
    by_id = {p["id"]: p for p in policies}
    findings = []
    for v in audit_result["verdicts"]:
        p = by_id.get(v["policy"], {})
        ce = v.get("counterexample")
        findings.append(
            {
                "policy": v["policy"],
                "text": p.get("text", v["policy"]),
                "verdict": v["verdict"],
                "verdict_label": f"{ICON.get(v['verdict'], '?')} {LABEL.get(v['verdict'], v['verdict'])}",
                "attack": (f"{ce['source']} → {ce['target']}:{ce['port']}" if ce else None),
                "because": v.get("because", []),
                "detail": v.get("detail") or v.get("reason"),
                "explanation": None,  # пояснения Claude — в отчёте 2 (GET /api/audits/{id}/analysis)
                "recommendation": None,
            }
        )
    headline = (
        f"Доказано {s['proved']} из {s['total']}, нарушено {s['violated']}, "
        f"не удалось проверить {s['unknown']}"
    )
    coverage = {
        "workloads": [w["id"] for w in model.get("workloads", [])],
        "network_policies": [
            f"{p['namespace']}/{p['name']}" for p in model.get("networkPolicies", [])
        ],
        "policies": [{"id": p["id"], "text": p.get("text", "")} for p in policies],
    }
    md = [
        f"# Отчёт ProofAudit\n\n**{headline}.**\n",
        "## Находки\n",
        "| Политика | Вердикт | Пример атаки | Через что |",
        "| --- | --- | --- | --- |",
    ]
    for f in findings:
        md.append(
            f"| {f['policy']}: {f['text']} | {f['verdict_label']} | {f['attack'] or '—'} | "
            f"{'; '.join(f['because']) or (f['detail'] or '—')} |"
        )
    md.append("\n## Схема доступа (рёбра, найденные Z3)\n")
    for e in audit_result.get("graph", {}).get("edges", []):
        md.append(f"- {e['from']} → {e['to']}:{e['example_port']}")
    md.append("\n## Что не входит в аудит\n")
    md += [f"- {x}" for x in OUT_OF_SCOPE]
    md.append(f"\n## Метод\n\n{METHOD}\n")
    return {
        "headline": headline,
        "summary": s,
        "executive_summary": None,  # пояснения Claude — в отчёте 2 (GET /api/audits/{id}/analysis)
        "coverage": coverage,
        "findings": findings,
        "graph": audit_result.get("graph"),
        "out_of_scope": OUT_OF_SCOPE,
        "method": METHOD,
        "markdown": "\n".join(md),
        "generator": "template (без Claude)",
    }
