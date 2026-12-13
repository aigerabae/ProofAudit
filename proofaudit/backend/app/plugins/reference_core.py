"""Эталонная реализация Z3-ядра из input-spec.md, раздел 9.

Используется по умолчанию, пока в app/integration.py не подключён модуль
Никиты Борсова. Функции check_policy / reachability_graph / summarize
скопированы из спецификации без изменений; ниже добавлена обёртка audit()
с контрактом раздела 15.1: audit(model, zones, policies) -> {verdicts, summary, graph}.
"""
# ruff: noqa
from z3 import (And, BitVec, BitVecVal, Bool, BoolVal, Int, Not, Or, Solver,
                is_true, sat, unsat)


RESERVED = ["0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/3"]


def ip2int(s: str) -> int:
    a, b, c, d = (int(x) for x in s.split("."))
    return (a << 24) | (b << 16) | (c << 8) | d


def int2ip(n: int) -> str:
    return ".".join(str((n >> k) & 255) for k in (24, 16, 8, 0))


def in_cidr(ip, cidr: str):
    net, bits = cidr.split("/")
    mask = ((1 << 32) - 1) ^ ((1 << (32 - int(bits))) - 1)
    return (ip & BitVecVal(mask, 32)) == BitVecVal(ip2int(net) & mask, 32)


def labels_match(selector: dict, labels: dict) -> bool:
    return all(labels.get(k) == v for k, v in selector.items())


def pods_matching(model, namespace, pod_sel=None, ns_sel=None) -> list[int]:
    """Индексы workloads: ns_sel=None -> только namespace; pod_sel=None -> любые поды."""
    ns_labels = {n["name"]: n.get("labels", {}) for n in model["namespaces"]}
    out = []
    for i, w in enumerate(model["workloads"]):
        if ns_sel is None and w["namespace"] != namespace:
            continue
        if ns_sel is not None and not labels_match(ns_sel, ns_labels.get(w["namespace"], {})):
            continue
        if pod_sel is not None and not labels_match(pod_sel, w["labels"]):
            continue
        out.append(i)
    return out


def peer_expr(model, policy, peer, src):
    if "ipBlock" in peer:
        b = peer["ipBlock"]
        excepts = [in_cidr(src["ip"], c) for c in b.get("except", [])]
        return And(src["ext"], in_cidr(src["ip"], b["cidr"]), Not(Or(excepts)) if excepts else BoolVal(True))
    idx = pods_matching(model, policy["namespace"], peer.get("podSelector"), peer.get("namespaceSelector"))
    return And(Not(src["ext"]), Or([src["pod"] == i for i in idx])) if idx else BoolVal(False)


def reach_expr(model, t, src):
    """Может ли источник src достучаться до пода t. Возвращает (выражение, причины, экспозиция)."""
    w = model["workloads"][t]
    pols = [p for p in model["networkPolicies"]
            if p["namespace"] == w["namespace"] and labels_match(p["podSelector"], w["labels"])
            and "Ingress" in p.get("policyTypes", ["Ingress"])]
    if not pols:  # под не изолирован: разрешено всё
        reasons = [("под не выбран ни одной NetworkPolicy (по умолчанию всё разрешено)", BoolVal(True))]
    else:  # изолирован: разрешено, если разрешает хотя бы одно правило (объединение)
        reasons = []
        for p in pols:
            for k, r in enumerate(p.get("ingress") or []):
                peers, ports = r.get("from") or [], r.get("ports") or []
                src_ok = Or([peer_expr(model, p, pe, src) for pe in peers]) if peers else BoolVal(True)
                port_ok = Or([src["port"] == q for q in ports]) if ports else BoolVal(True)
                reasons.append((f"networkpolicy {p['namespace']}/{p['name']} ingress[{k}]", And(src_ok, port_ok)))
    netpol = Or([e for _, e in reasons]) if reasons else BoolVal(False)
    exposures = [(f"service {s['namespace']}/{s['name']} ({s['type']})", pt["targetPort"])
                 for s in model["services"]
                 if s["namespace"] == w["namespace"] and s["type"] in ("LoadBalancer", "NodePort")
                 and s.get("selector") and labels_match(s["selector"], w["labels"])
                 for pt in s["ports"]]
    exposed = Or([src["port"] == q for _, q in exposures]) if exposures else BoolVal(False)
    # Извне — только через экспонированный Service; изнутри кластера — напрямую.
    return And(netpol, Or(And(src["ext"], exposed), Not(src["ext"]))), reasons, exposures


def allowed_sources_expr(model, sources, src):
    parts = []
    for s in sources:
        if "cidr" in s:
            parts.append(And(src["ext"], in_cidr(src["ip"], s["cidr"])))
        else:
            idx = pods_matching(model, s["namespace"], s.get("podSelector"))
            parts.append(And(Not(src["ext"]), Or([src["pod"] == i for i in idx])) if idx else BoolVal(False))
    return Or(parts) if parts else BoolVal(False)


def check_policy(model, policy, timeout_ms=5000) -> dict:
    tgt = policy["target"]
    targets = pods_matching(model, tgt["namespace"], tgt.get("podSelector"))
    if not targets:
        return {"policy": policy["id"], "verdict": "unknown", "detail": "цель политики не найдена"}
    for t in targets:
        src = {"ext": Bool("ext"), "ip": BitVec("ip", 32), "pod": Int("pod"), "port": Int("port")}
        reach, reasons, exposures = reach_expr(model, t, src)
        s = Solver()
        s.set("timeout", timeout_ms)
        s.add(src["port"] >= 1, src["port"] <= 65535,
              src["pod"] >= 0, src["pod"] < len(model["workloads"]), src["pod"] != t, reach)
        # Служебные диапазоны не считаем реальными источниками (0.0.0.0/8, loopback, link-local, multicast).
        s.add(Or(Not(src["ext"]), Not(Or([in_cidr(src["ip"], c) for c in RESERVED]))))
        if policy.get("port"):
            s.add(src["port"] == policy["port"])
        internal = Or([in_cidr(src["ip"], c) for c in model["zones"]["internal"]])
        if policy["kind"] == "not_reachable_from_internet":
            s.add(src["ext"], Not(internal))
        elif policy["kind"] == "only_reachable_from":
            s.add(Not(allowed_sources_expr(model, policy["allowed_sources"], src)))
        else:
            raise ValueError(f"неизвестный вид политики: {policy['kind']}")
        # Сначала ищем контрпример на «настоящих» портах контейнера, чтобы он был понятнее.
        s.push()
        s.add(Or([src["port"] == p for p in model["workloads"][t]["ports"]] or [BoolVal(True)]))
        res = s.check()
        if res != sat:
            s.pop()
            res = s.check()
        if res == sat:
            m = s.model()
            ext = is_true(m.eval(src["ext"], model_completion=True))
            port = m.eval(src["port"], model_completion=True).as_long()
            source = (int2ip(m.eval(src["ip"], model_completion=True).as_long()) if ext
                      else model["workloads"][m.eval(src["pod"], model_completion=True).as_long()]["id"])
            why = [name for name, e in reasons if is_true(m.eval(e, model_completion=True))]
            if ext:
                why += [name for name, q in exposures if q == port]
            return {"policy": policy["id"], "verdict": "violated",
                    "counterexample": {"source": source, "external": ext,
                                       "target": model["workloads"][t]["id"], "port": port},
                    "because": why}
        if res != unsat:
            return {"policy": policy["id"], "verdict": "unknown", "detail": "таймаут или unknown от Z3"}
    return {"policy": policy["id"], "verdict": "proved"}


def reachability_graph(model, timeout_ms=2000) -> dict:
    """Граф достижимости для отчёта и UI: узлы = internet + поды, ребро = доказанно возможный доступ."""
    nodes = [{"id": "internet", "kind": "internet"}] + [{"id": w["id"], "kind": "workload"} for w in model["workloads"]]
    edges = []
    n = len(model["workloads"])
    for t in range(n):
        for s_idx in [None] + [i for i in range(n) if i != t]:
            src = {"ext": Bool("ext"), "ip": BitVec("ip", 32), "pod": Int("pod"), "port": Int("port")}
            reach, reasons, exposures = reach_expr(model, t, src)
            s = Solver()
            s.set("timeout", timeout_ms)
            s.add(reach, src["port"] >= 1, src["port"] <= 65535)
            if s_idx is None:
                internal = Or([in_cidr(src["ip"], c) for c in model["zones"]["internal"]])
                s.add(src["ext"], Not(internal), Not(Or([in_cidr(src["ip"], c) for c in RESERVED])))
            else:
                s.add(Not(src["ext"]), src["pod"] == s_idx)
            s.push()
            s.add(Or([src["port"] == q for q in model["workloads"][t]["ports"]] or [BoolVal(True)]))
            res = s.check()
            if res != sat:
                s.pop()
                res = s.check()
            if res == sat:
                p = s.model().eval(src["port"], model_completion=True).as_long()
                edges.append({"from": "internet" if s_idx is None else model["workloads"][s_idx]["id"],
                              "to": model["workloads"][t]["id"], "example_port": p})
    return {"nodes": nodes, "edges": edges}


def summarize(verdicts: list[dict]) -> dict:
    """Цифры для отчёта. Только эти числа попадают в отчёт — Claude их не считает."""
    count = {k: sum(v["verdict"] == k for v in verdicts) for k in ("proved", "violated", "unknown")}
    return {"total": len(verdicts), **count}


def _unsupported_reason(model, policy) -> str | None:
    """Если цель политики зависит от правил, которые парсер не смог смоделировать
    (matchExpressions, именованные порты, не-TCP), честно возвращаем «не удалось проверить»."""
    ns = (policy.get("target") or {}).get("namespace")
    for p in model.get("networkPolicies", []):
        if p.get("unsupported") and p.get("namespace") == ns:
            return f"networkpolicy {p['namespace']}/{p['name']}: не поддерживается ({', '.join(p['unsupported'])})"
    return None


def audit(model: dict, zones: dict, policies: list[dict]) -> dict:
    model = {**model, "zones": zones or model.get("zones") or {"internal": ["10.0.0.0/8"], "admin": []}}
    verdicts = []
    for policy in policies:
        if policy.get("kind") == "all_pods_isolated":
            ns = policy.get("namespace") or (policy.get("target") or {}).get("namespace")
            bare = [w["id"] for w in model["workloads"] if w["namespace"] == ns and not any(
                p["namespace"] == ns and labels_match(p["podSelector"], w["labels"])
                and "Ingress" in p.get("policyTypes", ["Ingress"]) for p in model["networkPolicies"])]
            verdicts.append({"policy": policy["id"], "verdict": "violated" if bare else "proved",
                             **({"detail": "поды без NetworkPolicy: " + ", ".join(bare)} if bare else {})})
            continue
        reason = _unsupported_reason(model, policy)
        if reason:
            verdicts.append({"policy": policy["id"], "verdict": "unknown", "detail": reason})
            continue
        verdicts.append(check_policy(model, policy))
    return {"verdicts": verdicts, "summary": summarize(verdicts), "graph": reachability_graph(model)}
