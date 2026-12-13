"""Smoke-тест happy path против запущенного стека. Только стандартная библиотека Python.

    docker compose exec api python tests/smoke.py          # внутри контейнера
    python backend/tests/smoke.py http://localhost:8000    # с хоста

Проверяет: здоровье -> демо -> аудит через очередь (ожидаемые вердикты ShopDemo из
input-spec.md, раздел 14) -> отчёт -> история в PostgreSQL -> типичные ошибки ввода.
"""

import json
import sys
import time
import urllib.error
import urllib.request
import uuid
from typing import Any

BASE = (sys.argv[1] if len(sys.argv) > 1 else "http://localhost:8000").rstrip("/")


def call(
    method: str,
    path: str,
    body: Any = None,
    raw: bytes | None = None,
    ctype: str = "application/json",
) -> tuple[int, Any]:
    data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
    req = urllib.request.Request(
        BASE + path,
        data=data,
        method=method,
        headers={"Content-Type": ctype} if data is not None else {},
    )
    try:
        with urllib.request.urlopen(req, timeout=120) as r:
            return r.status, json.loads(r.read() or b"null")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"null")


def check(cond: bool, what: str) -> None:
    print(("  OK   " if cond else "  FAIL ") + what)
    if not cond:
        sys.exit(1)


def multipart(files: dict[str, str]) -> tuple[bytes, str]:
    boundary = uuid.uuid4().hex
    parts = []
    for name, content in files.items():
        parts.append(
            f'--{boundary}\r\nContent-Disposition: form-data; name="files"; filename="{name}"\r\n'
            f"Content-Type: application/x-yaml\r\n\r\n{content}\r\n"
        )
    parts.append(f"--{boundary}--\r\n")
    return "".join(parts).encode(), f"multipart/form-data; boundary={boundary}"


def main() -> None:
    print(f"ProofAudit smoke-тест: {BASE}")

    for _ in range(60):  # ждём, пока стек поднимется
        try:
            status, health = call("GET", "/api/health")
            if status == 200:
                break
        except OSError:
            pass
        time.sleep(1)
    check(
        status == 200 and health["postgres"] == "ok" and health["redis"] == "ok",
        f"health: postgres={health.get('postgres')} redis={health.get('redis')}",
    )

    status, demo = call("GET", "/api/demo")
    check(status == 200, "GET /api/demo -> 200")
    check(len(demo["model"]["workloads"]) == 4, "демо: найдено 4 сервиса (web, api, db, admin)")
    policies = demo["suggested_policies"]
    check([p["id"] for p in policies] == ["P1", "P2", "P3", "P4", "P5"], "демо: политики P1–P5")

    status, res = call(
        "POST",
        "/api/audit",
        {
            "model": demo["model"],
            "zones": demo["model"]["zones"],
            "policies": policies,
            "source": "smoke",
        },
    )
    check(status == 200 and res["status"] == "done", f"POST /api/audit -> 200 done ({status})")
    verdicts = {v["policy"]: v["verdict"] for v in res["verdicts"]}
    expected = {
        "P1": "proved",
        "P2": "violated",
        "P3": "violated",
        "P4": "proved",
        "P5": "violated",
    }
    check(verdicts == expected, f"вердикты как в спецификации: {verdicts}")
    check(
        res["summary"] == {"total": 5, "proved": 2, "violated": 3, "unknown": 0},
        f"summary {res['summary']}",
    )
    p3 = next(v for v in res["verdicts"] if v["policy"] == "P3")
    check(
        p3["counterexample"]["target"] == "shop/admin" and p3["counterexample"]["port"] == 9000,
        f"P3: пример атаки {p3['counterexample']['source']} -> shop/admin:9000",
    )
    edges = {(e["from"], e["to"]) for e in res["graph"]["edges"]}
    check(
        ("internet", "shop/admin") in edges and ("internet", "shop/db") not in edges,
        "граф: internet -> admin есть, internet -> db нет (доказательство P1)",
    )
    audit_id = res["audit_id"]

    report = None
    for _ in range(60):
        status, rep = call("GET", f"/api/audits/{audit_id}/report")
        if status == 200:
            report = rep["report"]
            break
        check(rep["report_status"] in ("pending", "done"), f"report_status={rep['report_status']}")
        time.sleep(1)
    check(report is not None, "отчёт построен воркером")
    status, rep2 = call("POST", "/api/report", {"audit_id": audit_id})
    check(status == 200 and rep2["report"] == report, "POST /api/report {audit_id} -> тот же отчёт")

    # Отчёт 2: аналитика Claude. Без ANTHROPIC_API_KEY — skipped с понятной причиной.
    both: Any = None
    for _ in range(180):
        status, both = call("GET", f"/api/audits/{audit_id}/reports")
        if status == 200:
            break
        time.sleep(1)
    check(status == 200 and both["deterministic"]["status"] == "done", "оба отчёта: отчёт 1 готов")
    claude = both["claude"]
    check(
        claude["status"] in ("done", "skipped"),
        f"отчёт 2 (Claude): {claude['status']} {claude.get('error') or ''}".strip(),
    )
    if claude["status"] == "done":
        a = claude["analysis"]
        check(a["summary"] == res["summary"], "отчёт 2: итоги совпадают с ядром")
        check(
            {f["policy"] for f in a["findings"]} == {"P2", "P3", "P5"},
            "отчёт 2: разобраны все нарушения P2, P3, P5",
        )
        issues = a["consistency"]["issues"]
        print(f"    сверка с ядром: {issues or 'расхождений нет'}")
        print(f"    вывод Claude: {a['headline']}")

    status, hist = call("GET", "/api/audits?limit=5")
    check(
        status == 200 and any(a["audit_id"] == audit_id for a in hist["items"]),
        f"история в PostgreSQL: всего аудитов {hist['total']}",
    )
    status, full = call("GET", f"/api/audits/{audit_id}")
    check(
        status == 200 and full["summary"]["violated"] == 3, "GET /api/audits/{id} -> полный аудит"
    )

    status, res = call(
        "POST", "/api/audit", {"model": demo["model"], "policies": policies, "wait": False}
    )
    check(status == 202 and res["status"] == "queued", "асинхронный режим: 202 + audit_id")
    for _ in range(60):
        _, a = call("GET", f"/api/audits/{res['audit_id']}")
        if a["status"] in ("done", "failed"):
            break
        time.sleep(0.5)
    check(a["status"] == "done", "асинхронный аудит завершён воркером")

    body, ctype = multipart({"fixed.yaml": open_fixed()})
    status, parsed = call("POST", "/api/parse", raw=body, ctype=ctype)
    check(status == 200, "POST /api/parse (multipart, исправленный ShopDemo) -> 200")
    status, res = call("POST", "/api/audit", {"model": parsed["model"], "policies": policies})
    check(status == 200 and res["summary"]["proved"] == 5, "после исправления: доказано 5 из 5")

    print("Типичные ошибки ввода:")
    status, e = call("POST", "/api/parse", {"text": "kind: [oops"})
    check(
        status == 422 and "строка" in e["error"]["message"],
        f"битый YAML -> 422: {e['error']['message']}",
    )
    status, e = call("POST", "/api/parse", {"text": "kind: ConfigMap\nmetadata: {name: x}"})
    check(
        status == 422 and "сервис" in e["error"]["message"],
        f"нет сервисов -> 422: {e['error']['message']}",
    )
    status, e = call("POST", "/api/parse", {"text": ""})
    check(status == 422, f"пустой ввод -> 422: {e['error']['message']}")
    status, e = call("POST", "/api/audit", {"model": demo["model"], "policies": []})
    check(
        status == 422 and "хотя бы одну" in e["error"]["message"],
        f"нет политик -> 422: {e['error']['message']}",
    )
    status, e = call(
        "POST",
        "/api/audit",
        {
            "model": demo["model"],
            "policies": policies,
            "zones": {"internal": ["10.0.0/8"], "admin": []},
        },
    )
    check(
        status == 422 and "10.0.0.0/8" in e["error"]["message"],
        f"неверный CIDR -> 422: {e['error']['message']}",
    )
    status, e = call("POST", "/api/audit", raw=b"{not json", ctype="application/json")
    check(status == 422, f"не JSON -> 422: {e['error']['message']}")
    status, e = call("GET", "/api/audits/00000000-0000-0000-0000-000000000000")
    check(status == 404, "несуществующий аудит -> 404")
    status, e = call(
        "POST", "/api/parse", {"text": "kind: Secret\nmetadata: {name: s}\n---\n" + open_fixed()}
    )
    check(
        status == 200 and any("Secret" in w for w in e["warnings"]),
        "Secret пропущен с предупреждением",
    )

    print("SMOKE OK")


def open_fixed() -> str:
    for path in (
        "demo/shopdemo-fixed/shopdemo-fixed.yaml",
        "../demo/shopdemo-fixed/shopdemo-fixed.yaml",
        "/app/demo/shopdemo-fixed/shopdemo-fixed.yaml",
    ):
        try:
            with open(path, encoding="utf-8") as f:
                return f.read()
        except OSError:
            continue
    raise SystemExit("не найден demo/shopdemo-fixed/shopdemo-fixed.yaml")


if __name__ == "__main__":
    main()
