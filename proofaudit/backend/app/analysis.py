"""Отчёт 2 (аналитика Claude): сверка с данными ядра и сборка итогового JSON для сайта.

Claude пишет выводы, но факты остаются за ядром:
* вердикты, примеры атак и итоги (summary) код берёт из результата ядра, а не из ответа модели;
* находки по политикам, которых нет среди нарушений, отбрасываются; пропущенные нарушения
  добавляются из данных ядра, чтобы отчёт покрывал всё;
* каждый IP, CIDR, порт и «N из M» в тексте Claude сверяется с входными данными; расхождения
  попадают в consistency.issues, и сайт может показать предупреждение.
"""

import re
from typing import Any

JSON = dict[str, Any]

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
RISK_LABEL = {
    "critical": "критический",
    "high": "высокий",
    "medium": "средний",
    "low": "низкий",
    "none": "нет",
}
IP_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?(?![\d.])")
PORT_RE = re.compile(r"(?:\bпорт\w*|\bport\w*)\s*:?\s*(\d{1,5})\b|[\w\-/]:(\d{2,5})\b", re.I)
OF_RE = re.compile(r"\b(\d+)\s+из\s+(\d+)\b")
GENERIC_IPS = {"0.0.0.0/0", "0.0.0.0"}  # «весь интернет» можно называть всегда


def _walk(value: Any, strings: set[str], ints: set[int]) -> None:
    if isinstance(value, dict):
        for k, v in value.items():
            strings.add(str(k))
            _walk(v, strings, ints)
    elif isinstance(value, list):
        for v in value:
            _walk(v, strings, ints)
    elif isinstance(value, bool):
        return
    elif isinstance(value, int):
        ints.add(value)
    elif isinstance(value, str):
        strings.add(value)
        ints.update(int(n) for n in re.findall(r"\d{1,5}", value))


def _facts(audit_result: JSON, model: JSON, policies: list[JSON]) -> tuple[set[str], set[int]]:
    strings: set[str] = set()
    ints: set[int] = set()
    _walk({"r": audit_result, "m": model, "p": policies}, strings, ints)
    ips: set[str] = set(GENERIC_IPS)
    for s in strings:
        for ip in IP_RE.findall(s):
            ips.add(ip)
            ips.add(ip.split("/")[0])
    return ips, ints


def _texts(a: JSON) -> list[tuple[str, str]]:
    out = [
        ("headline", a.get("headline", "")),
        ("executive_summary", a.get("executive_summary", "")),
    ]
    for f in a.get("findings", []):
        for k in ("title", "what_happens", "why", "business_impact", "fix"):
            out.append((f"{f.get('policy')}.{k}", str(f.get(k) or "")))
    for p in a.get("proved", []):
        out.append((f"{p.get('policy')}.meaning", str(p.get("meaning") or "")))
    out += [("patterns", str(x)) for x in a.get("patterns", [])]
    out += [("priorities", str(p.get("action") or "")) for p in a.get("priorities", [])]
    return out


def _check_numbers(a: JSON, audit_result: JSON, model: JSON, policies: list[JSON]) -> list[str]:
    ips, ints = _facts(audit_result, model, policies)
    s = audit_result["summary"]
    pairs = {(s[k], s["total"]) for k in ("proved", "violated", "unknown")}
    issues: list[str] = []
    for where, text in _texts(a):
        for ip in IP_RE.findall(text):
            if ip not in ips:
                issues.append(f"{where}: адрес {ip} не встречается в данных аудита")
        for m in PORT_RE.finditer(text):
            port = int(m.group(1) or m.group(2))
            if port not in ints:
                issues.append(f"{where}: порт {port} не встречается в данных аудита")
        for m in OF_RE.finditer(text):
            if (int(m.group(1)), int(m.group(2))) not in pairs:
                issues.append(f"{where}: «{m.group(0)}» не совпадает с итогами ядра {s}")
    return list(dict.fromkeys(issues))


def _core_finding(v: JSON, policy: JSON) -> JSON:
    """Запись из данных ядра для нарушения, которое Claude не разобрал."""
    ce = v.get("counterexample")
    what = (
        f"Z3 нашёл трафик {ce['source']} → {ce['target']}, порт {ce['port']}."
        if ce
        else (v.get("detail") or "")
    )
    return {
        "policy": v["policy"],
        "severity": "high" if v["verdict"] == "violated" else "medium",
        "title": policy.get("text") or v["policy"],
        "what_happens": what,
        "why": "; ".join(v.get("because") or []),
        "business_impact": "",
        "fix": "",
        "fix_yaml": "",
        "source": "core",
    }


def ground(raw: JSON, audit_result: JSON, model: JSON, policies: list[JSON]) -> JSON:
    """Сверить ответ Claude с ядром и собрать отчёт 2."""
    verdicts = {v["policy"]: v for v in audit_result["verdicts"]}
    by_id = {p["id"]: p for p in policies}
    issues: list[str] = []

    findings: list[JSON] = []
    seen: set[str] = set()
    for f in raw.get("findings") or []:
        pid = str(f.get("policy", ""))
        v = verdicts.get(pid)
        if v is None or v["verdict"] == "proved" or pid in seen:
            why = (
                "такой политики нет"
                if v is None
                else "она доказана"
                if v["verdict"] == "proved"
                else "повтор"
            )
            issues.append(f"Находка по {pid or '?'} убрана: {why}")
            continue
        seen.add(pid)
        findings.append({**f, "source": "claude"})
    for pid, v in verdicts.items():
        if v["verdict"] != "proved" and pid not in seen:
            issues.append(f"Claude не разобрал {pid} ({v['verdict']}): добавлено из данных ядра")
            findings.append(_core_finding(v, by_id.get(pid, {})))
    for f in findings:  # факты — только из ядра
        v = verdicts[f["policy"]]
        f["verdict"] = v["verdict"]
        f["text"] = by_id.get(f["policy"], {}).get("text", f["policy"])
        f["counterexample"] = v.get("counterexample")
        f["because"] = v.get("because", [])
        f["detail"] = v.get("detail")
    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.get("severity", ""), 9), f["policy"]))

    proved = [
        {**p, "text": by_id.get(p["policy"], {}).get("text", p["policy"])}
        for p in raw.get("proved") or []
        if verdicts.get(p.get("policy", ""), {}).get("verdict") == "proved"
    ]
    priorities = []
    for i, p in enumerate(raw.get("priorities") or [], 1):
        closes = [c for c in p.get("closes") or [] if c in verdicts]
        priorities.append({**p, "order": i, "closes": closes})

    analysis: JSON = {
        "generator": raw.get("generator", "claude"),
        "model": raw.get("model_used"),
        "summary": audit_result["summary"],  # итоги — всегда из ядра
        "headline": raw.get("headline", ""),
        "risk_level": raw.get("risk_level", "medium"),
        "executive_summary": raw.get("executive_summary", ""),
        "findings": findings,
        "proved": proved,
        "patterns": list(raw.get("patterns") or []),
        "priorities": priorities,
        "usage": raw.get("usage"),
    }
    issues += _check_numbers(analysis, audit_result, model, policies)
    analysis["consistency"] = {
        "ok": not issues,
        "checked": "вердикты, id политик, итоги, IP/CIDR и порты в тексте сверены с ядром",
        "issues": issues,
    }
    analysis["markdown"] = to_markdown(analysis)
    return analysis


def to_markdown(a: JSON) -> str:
    s = a["summary"]
    md = [
        "# Аналитика ProofAudit (Claude)\n",
        f"**{a['headline']}**\n",
        f"Уровень риска: **{RISK_LABEL.get(a['risk_level'], a['risk_level'])}**. "
        f"Итоги ядра: доказано {s['proved']} из {s['total']}, нарушено {s['violated']}, "
        f"не удалось проверить {s['unknown']}.\n",
        a["executive_summary"] + "\n",
    ]
    if a["findings"]:
        md.append("## Что нарушено и как исправить\n")
    for f in a["findings"]:
        ce = f.get("counterexample")
        md.append(f"### {f['policy']}: {f['title']} ({f.get('severity', '')})\n")
        if ce:
            md.append(f"Пример атаки от Z3: `{ce['source']} → {ce['target']}:{ce['port']}`\n")
        for label, key in (
            ("Что происходит", "what_happens"),
            ("Почему", "why"),
            ("Чем грозит", "business_impact"),
            ("Что сделать", "fix"),
        ):
            if f.get(key):
                md.append(f"**{label}.** {f[key]}\n")
        if f.get("fix_yaml"):
            md.append(f"```yaml\n{f['fix_yaml'].strip()}\n```\n")
    if a["patterns"]:
        md.append("## Общие причины\n")
        md += [f"- {p}" for p in a["patterns"]]
        md.append("")
    if a["priorities"]:
        md.append("## План исправлений\n")
        md += [
            f"{p['order']}. {p.get('action', '')}"
            + (f" (закрывает {', '.join(p['closes'])})" if p["closes"] else "")
            for p in a["priorities"]
        ]
        md.append("")
    if a["proved"]:
        md.append("## Что доказано\n")
        md += [f"- **{p['policy']}**: {p.get('meaning', '')}" for p in a["proved"]]
        md.append("")
    c = a["consistency"]
    md.append("## Сверка с ядром\n")
    md.append("Расхождений нет." if c["ok"] else "\n".join(f"- {i}" for i in c["issues"]))
    return "\n".join(md) + "\n"
