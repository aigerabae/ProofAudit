"""Быстрые тесты без инфраструктуры: парсер, Z3-ядро, валидация, пересказ правил."""

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from app.config import DEFAULT_ZONES
from app.pipeline import readback, run_audit, run_parse
from app.schemas import AuditRequest, Zones

DEMO = Path(__file__).resolve().parents[2] / "demo"


def _parse(name: str) -> dict[str, Any]:
    files = [{"name": p.name, "content": p.read_text()} for p in (DEMO / name).glob("*.yaml")]
    return asyncio.run(run_parse(files, DEFAULT_ZONES))


def _policies() -> list[dict[str, Any]]:
    data: list[dict[str, Any]] = json.loads((DEMO / "shopdemo" / "policies.json").read_text())
    return data


def test_demo_verdicts_match_spec() -> None:
    parsed = _parse("shopdemo")
    assert parsed["errors"] == []
    res = asyncio.run(run_audit(parsed["model"], DEFAULT_ZONES, _policies()))
    got = {v["policy"]: v["verdict"] for v in res["verdicts"]}
    assert got == {
        "P1": "proved",
        "P2": "violated",
        "P3": "violated",
        "P4": "proved",
        "P5": "violated",
    }
    assert res["summary"] == {"total": 5, "proved": 2, "violated": 3, "unknown": 0}


def test_fixed_demo_all_proved() -> None:
    parsed = _parse("shopdemo-fixed")
    res = asyncio.run(run_audit(parsed["model"], DEFAULT_ZONES, _policies()))
    assert res["summary"]["proved"] == 5


def test_bad_yaml_reports_line() -> None:
    out = asyncio.run(run_parse([{"name": "a.yaml", "content": "a: 1\nb: [oops"}], DEFAULT_ZONES))
    assert out["errors"] and "a.yaml" in out["errors"][0] and "строка" in out["errors"][0]


def test_secret_skipped_and_not_in_model() -> None:
    demo = (DEMO / "shopdemo" / "shopdemo.yaml").read_text()
    text = "kind: Secret\nmetadata: {name: s}\ndata: {password: aGVsbG8=}\n---\n" + demo
    out = asyncio.run(run_parse([{"name": "s.yaml", "content": text}], DEFAULT_ZONES))
    assert any("Secret" in w for w in out["warnings"])
    assert "aGVsbG8" not in json.dumps(out["model"])


def test_bad_cidr_rejected() -> None:
    with pytest.raises(ValidationError, match="10.0.0.0/8"):
        Zones(internal=["10.0.0/8"])


def test_audit_request_validation() -> None:
    model = _parse("shopdemo")["model"]
    with pytest.raises(ValidationError, match="хотя бы одну"):
        AuditRequest.model_validate({"model": model, "policies": []})
    bad = [{**_policies()[0], "target": {"namespace": "nope", "podSelector": {}}}]
    with pytest.raises(ValidationError, match="nope"):
        AuditRequest.model_validate({"model": model, "policies": bad})


def test_readback_generated_by_code() -> None:
    text = readback(_policies()[4])
    assert "10.0.99.0/24" in text and "9000" in text and text.endswith("Верно?")


def test_inventory_understands_match_expressions() -> None:
    from app.inventory import selector_matches

    sel = {
        "matchLabels": {},
        "matchExpressions": [{"key": "app", "operator": "In", "values": ["db"]}],
    }
    assert selector_matches(sel, {"app": "db"})
    assert not selector_matches(sel, {"app": "web"})
    assert selector_matches({"app": "db"}, {"app": "db", "tier": "x"})


# ---------------------------------------------------------------- отчёт 2 (аналитика Claude)
def _demo_result() -> tuple[dict[str, Any], dict[str, Any], list[dict[str, Any]]]:
    model = _parse("shopdemo")["model"]
    res = asyncio.run(run_audit(model, DEFAULT_ZONES, _policies()))
    return res, model, _policies()


def _finding(policy: str, **kw: str) -> dict[str, str]:
    base = {
        "policy": policy,
        "severity": "high",
        "title": "t",
        "what_happens": "",
        "why": "",
        "business_impact": "",
        "fix": "",
        "fix_yaml": "",
    }
    return {**base, **kw}


def test_analysis_grounded_in_core() -> None:
    from app.analysis import ground

    res, model, policies = _demo_result()
    raw = {
        "headline": "Админка открыта в интернет, доказано 2 из 5",
        "risk_level": "critical",
        "executive_summary": "Нарушено 4 из 5 политик.",  # неверно: у ядра 3 из 5
        "findings": [
            _finding("P3", severity="critical", what_happens="1.0.0.0 → shop/admin:9000"),
            _finding("P2", what_happens="shop/web ходит в базу на порт 6379 с 8.8.8.8"),
            _finding("P1"),  # доказана: должна быть убрана
            _finding("P9"),  # такой нет
        ],
        "proved": [{"policy": "P1", "meaning": "база закрыта"}, {"policy": "P3", "meaning": "x"}],
        "patterns": [],
        "priorities": [
            {"action": "Убрать 0.0.0.0/0", "closes": ["P3", "P5", "P42"], "effort": "minutes"}
        ],
    }
    a = ground(raw, res, model, policies)
    assert a["summary"] == res["summary"]  # итоги из ядра
    assert {f["policy"] for f in a["findings"]} == {"P2", "P3", "P5"}  # P5 добавлен из ядра
    p3 = next(f for f in a["findings"] if f["policy"] == "P3")
    assert p3["verdict"] == "violated" and p3["counterexample"]["port"] == 9000
    assert next(f for f in a["findings"] if f["policy"] == "P5")["source"] == "core"
    assert [p["policy"] for p in a["proved"]] == ["P1"]
    assert a["priorities"][0]["closes"] == ["P3", "P5"]
    issues = " ".join(a["consistency"]["issues"])
    assert not a["consistency"]["ok"]
    for needle in ("P1", "P9", "P5", "6379", "8.8.8.8", "4 из 5"):
        assert needle in issues, needle
    assert "2 из 5" not in issues and "9000" not in issues and "1.0.0.0" not in issues
    assert "Сверка с ядром" in a["markdown"]


def test_mock_analysis_is_consistent() -> None:
    from app.analysis import ground
    from app.plugins.mock_analysis import analyze

    res, model, policies = _demo_result()
    a = ground(analyze(res, None, model, policies), res, model, policies)
    assert a["consistency"]["ok"], a["consistency"]["issues"]
    assert [f["policy"] for f in a["findings"]] == ["P2", "P3", "P5"]


def test_claude_analysis_request_and_skip(monkeypatch: pytest.MonkeyPatch) -> None:
    import anthropic
    import httpx2 as httpx

    from app.integration import Skip
    from app.plugins import claude_analysis as ca

    res, model, policies = _demo_result()
    monkeypatch.setattr(ca.settings, "anthropic_api_key", None)
    with pytest.raises(Skip):
        asyncio.run(ca.analyze(res, None, model, policies))

    seen: dict[str, Any] = {}
    answer = {
        "headline": "h",
        "risk_level": "high",
        "executive_summary": "e",
        "findings": [_finding("P2")],
        "proved": [],
        "patterns": [],
        "priorities": [],
    }

    def handler(request: httpx.Request) -> httpx.Response:
        seen["body"] = json.loads(request.content)
        seen["beta"] = request.headers.get("anthropic-beta", "")
        msg = {
            "id": "msg_test",
            "type": "message",
            "role": "assistant",
            "model": "claude-opus-5-5",
            "content": [{"type": "text", "text": json.dumps(answer)}],
            "stop_reason": "end_turn",
            "stop_sequence": None,
            "usage": {"input_tokens": 100, "output_tokens": 50},
        }
        return httpx.Response(200, json=msg)

    def client() -> anthropic.AsyncAnthropic:
        transport = httpx.MockTransport(handler)
        return anthropic.AsyncAnthropic(
            api_key="test", http_client=httpx.AsyncClient(transport=transport)
        )

    monkeypatch.setattr(ca.settings, "anthropic_api_key", "test")
    monkeypatch.setattr(ca, "_client", client)
    out = asyncio.run(ca.analyze(res, {"headline": "x"}, model, policies))
    body = seen["body"]
    assert body["model"] == ca.settings.claude_model
    assert body["output_config"]["format"]["type"] == "json_schema"
    assert body["fallbacks"] == "default" and "server-side-fallback" in seen["beta"]
    assert "shop/admin" in body["messages"][0]["content"]
    assert out["generator"] == "claude" and out["usage"]["output_tokens"] == 50
