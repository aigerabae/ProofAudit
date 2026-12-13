"""Заглушка отчёта 2 без Claude: те же поля, текст собран из данных ядра.

Нужна для тестов и показа без ключа: PROOFAUDIT_ANALYZE=app.plugins.mock_analysis:analyze
"""

from typing import Any

JSON = dict[str, Any]


def analyze(audit_result: JSON, report: JSON | None, model: JSON, policies: list[JSON]) -> JSON:
    by_id = {p["id"]: p for p in policies}
    findings, proved = [], []
    for v in audit_result["verdicts"]:
        text = by_id.get(v["policy"], {}).get("text", v["policy"])
        if v["verdict"] == "proved":
            proved.append({"policy": v["policy"], "meaning": f"Гарантировано: {text}"})
            continue
        ce = v.get("counterexample")
        findings.append(
            {
                "policy": v["policy"],
                "severity": "high" if v["verdict"] == "violated" else "medium",
                "title": text,
                "what_happens": (
                    f"Трафик {ce['source']} → {ce['target']}:{ce['port']} проходит."
                    if ce
                    else v.get("detail") or "Проверить не удалось."
                ),
                "why": "; ".join(v.get("because") or []),
                "business_impact": "",
                "fix": "",
                "fix_yaml": "",
            }
        )
    violated = [f["policy"] for f in findings]
    return {
        "headline": "Есть нарушения" if violated else "Нарушений не найдено",
        "risk_level": "high" if violated else "none",
        "executive_summary": "Заглушка без Claude: выводы собраны из данных ядра.",
        "findings": findings,
        "proved": proved,
        "patterns": [],
        "priorities": [{"action": "Исправить нарушения", "closes": violated, "effort": "hours"}]
        if violated
        else [],
        "generator": "mock (без Claude)",
    }
