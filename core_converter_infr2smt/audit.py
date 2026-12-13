"""Encode possible IPv4/TCP ingress and look for policy violations with Z3."""

from dataclasses import dataclass
from ipaddress import IPv4Address, ip_network
from math import ceil
from time import monotonic

import z3

from .model import (
    InputError, as_list, as_object, as_port, as_text, cidr, label_selector,
    normalize_zones, selector_match, zone_warnings,
)

RESERVED = ("0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/3")
NAMESPACE_NAME = "kubernetes.io/metadata.name"
REACHABILITY_KINDS = ("not_reachable_from_internet", "only_reachable_from")


def normalize_pod_group(value, field):
    value = as_object(value, field)
    if value.keys() != {"namespace", "podSelector"}:
        raise InputError(f"{field} requires namespace and podSelector")
    return {
        "namespace": as_text(value["namespace"], f"{field}.namespace"),
        "podSelector": label_selector(value["podSelector"], f"{field}.podSelector", flattened=True),
    }


def validate_policy(policy):
    """Validate and normalize a Policy JSON object for use by audit()."""
    policy = as_object(policy, "policy")
    kind = policy.get("kind")
    normalized = {"id": as_text(policy.get("id"), "policy.id"), "kind": kind}
    fields = {"id", "kind", "origin", "text"}
    if "origin" in policy:
        if policy["origin"] not in ("template", "custom"):
            raise InputError("policy.origin must be template or custom")
        normalized["origin"] = policy["origin"]
    if "text" in policy:
        normalized["text"] = as_text(policy["text"], "policy.text")
    if kind == "all_pods_isolated":
        fields.add("namespace")
        normalized["namespace"] = as_text(policy.get("namespace"), "policy.namespace")
    elif kind in REACHABILITY_KINDS:
        fields.update(("target", "port"))
        normalized["target"] = normalize_pod_group(policy.get("target"), "policy.target")
        port = policy.get("port")
        normalized["port"] = None if port is None else as_port(port, "policy.port")
    else:
        raise InputError("unsupported policy.kind")
    if kind == "only_reachable_from":
        fields.add("allowed_sources")
        sources = []
        for source in as_list(policy.get("allowed_sources"), "policy.allowed_sources"):
            source = as_object(source, "policy.allowed_sources entry")
            if source.keys() == {"cidr"}:
                source = {"cidr": str(cidr(source["cidr"], "allowed source CIDR"))}
            else:
                source = normalize_pod_group(source, "allowed pod source")
            sources.append(source)
        normalized["allowed_sources"] = sources
    if policy.keys() - fields:
        raise InputError("policy has fields that are invalid for its kind")
    return normalized


@dataclass
class TargetIngress:
    # Each list stores human-readable evidence with its corresponding condition.
    confirmed: z3.BoolRef
    uncertain: list
    ingress_rules: list
    services: list


class Audit:
    def __init__(self, model, zones):
        self.workloads = model["workloads"]
        self.namespaces = {item["name"]: item["labels"] for item in model["namespaces"]}
        self.services = model["services"]
        self.policies = model["networkPolicies"]
        self.context = z3.Context()
        self.true = z3.BoolVal(True, ctx=self.context)
        self.false = z3.BoolVal(False, ctx=self.context)
        self.external = z3.Bool("ext", ctx=self.context)
        self.ip = z3.BitVec("ip", 32, ctx=self.context)
        self.pod = z3.Int("pod", ctx=self.context)
        self.port = z3.Int("port", ctx=self.context)
        self.host_network_indexes = [
            index for index, workload in enumerate(self.workloads) if workload.get("hostNetwork")
        ]
        self.internet = z3.And(self.external, z3.Not(self.any_cidr(zones["internal"])))
        self.domain = z3.And(
            self.port >= 1, self.port <= 65535,
            z3.If(self.external, z3.Not(self.any_cidr(RESERVED)),
                  z3.And(self.pod >= 0, self.pod < len(self.workloads))),
        )
        self.compiled = {}

    def disjunction(self, expressions):
        return z3.Or(expressions) if expressions else self.false

    def any_cidr(self, cidrs):
        expressions = []
        for value in cidrs:
            network = ip_network(value)
            if network.version == 4:
                mask = z3.BitVecVal(int(network.netmask), 32, ctx=self.context)
                prefix = z3.BitVecVal(int(network.network_address), 32, ctx=self.context)
                expressions.append(
                    (self.ip & mask) == prefix
                )
        return self.disjunction(expressions)

    def targets(self, namespace, selector):
        return [
            index for index, workload in enumerate(self.workloads)
            if workload["namespace"] == namespace and selector_match(selector, workload["labels"])
        ]

    def pod_sources(self, indexes):
        return z3.And(z3.Not(self.external), self.disjunction([self.pod == index for index in indexes]))

    def peer(self, peer, namespace):
        if "ipBlock" in peer:
            block = peer["ipBlock"]
            permitted = z3.And(
                self.external, self.any_cidr([block["cidr"]]),
                z3.Not(self.any_cidr(block.get("except", []))),
            )
            return permitted, None
        pod_selector = peer.get("podSelector", {})
        if "namespaceSelector" not in peer:
            return self.pod_sources(self.targets(namespace, pod_selector)), None
        confirmed, uncertain = [], []
        for index, workload in enumerate(self.workloads):
            if not selector_match(pod_selector, workload["labels"]):
                continue
            name = workload["namespace"]
            namespace_labels = {**self.namespaces.get(name, {}), NAMESPACE_NAME: name}
            match = selector_match(peer["namespaceSelector"], namespace_labels, complete=name in self.namespaces)
            if match is True:
                confirmed.append(index)
            elif match is None:
                uncertain.append(index)
        return self.pod_sources(confirmed), self.pod_sources(uncertain) if uncertain else None

    def matching_policies(self, workload):
        return [
            policy for policy in self.policies
            if policy["namespace"] == workload["namespace"]
            and "Ingress" in (policy.get("policyTypes") or ["Ingress"])
            and selector_match(policy["podSelector"], workload["labels"])
        ]

    def port_filter(self, ports, workload):
        if not ports or None in ports:
            return self.true
        expressions = []
        for port in ports:
            if isinstance(port, str):
                number = workload.get("namedPorts", {}).get(port)
            else:
                number = port["port"] if isinstance(port, dict) else port
            if number is not None:
                expressions.append(self.port == number)
        return self.disjunction(expressions)

    def ingress_rules(self, workload):
        confirmed, uncertain = [], []
        policies = self.matching_policies(workload)
        if not policies:
            confirmed.append(("No ingress NetworkPolicy selects the workload", self.true))
        for policy in policies:
            for index, rule in enumerate(policy.get("ingress") or []):
                if rule.get("tcpExcluded"):
                    continue
                label = f"networkpolicy {policy['namespace']}/{policy['name']} ingress[{index}]"
                confirmed_peers, uncertain_peers = [], []
                for peer in rule.get("from") or []:
                    known, possible = self.peer(peer, policy["namespace"])
                    confirmed_peers.append(known)
                    if possible is not None:
                        uncertain_peers.append(possible)
                entries = rule.get("ports") or []
                ports = self.port_filter(entries, workload)
                range_extensions = [
                    z3.And(self.port > entry["port"], self.port <= entry["endPort"])
                    for entry in entries if isinstance(entry, dict)
                ]
                sources = self.disjunction(confirmed_peers) if confirmed_peers else self.true
                confirmed.append((label, z3.And(sources, ports)))
                if uncertain_peers:
                    uncertain.append((
                        f"{label}: namespace labels unavailable",
                        z3.And(z3.Or(uncertain_peers), z3.Or(ports, *range_extensions)),
                    ))
                if range_extensions:
                    uncertain.append((
                        f"{label}: endPort support depends on the network plugin",
                        z3.And(sources, z3.Or(range_extensions)),
                    ))
        return confirmed, uncertain

    def exposure(self, workload):
        confirmed, uncertain = [], []
        for service in self.services:
            if (
                service["namespace"] != workload["namespace"]
                or service["type"] not in ("LoadBalancer", "NodePort")
                or not service.get("selector")
                or not selector_match(service["selector"], workload["labels"])
            ):
                continue
            label = f"service {service['namespace']}/{service['name']} ({service['type']})"
            ports = self.port_filter(
                [entry["targetPort"] for entry in service["ports"]], workload
            ) if service["ports"] else self.false
            path = z3.And(self.external, ports)
            if service.get("externalTrafficPolicy") == "Local":
                confirmed.append((label, path))
            else:
                uncertain.append((f"{label}: external source IP is uncertain", path))
        return confirmed, uncertain

    def target_ingress(self, target):
        if target in self.compiled:
            return self.compiled[target]
        workload = self.workloads[target]
        ingress_rules, uncertain_rules = self.ingress_rules(workload)
        services, uncertain = self.exposure(workload)
        internal = z3.Not(self.external)
        path = z3.Or(internal, *[condition for _, condition in services])
        confirmed = z3.And(path, self.disjunction([condition for _, condition in ingress_rules]))
        uncertain.extend((label, z3.And(path, condition)) for label, condition in uncertain_rules)
        if workload.get("hostNetwork"):
            confirmed = self.false
            uncertain = [(f"{workload['id']}: host-network reachability is uncertain", self.true)]
        elif self.host_network_indexes:
            host_sources = self.pod_sources(self.host_network_indexes)
            confirmed = z3.And(confirmed, z3.Not(host_sources))
            uncertain.append(("Ingress from a host-network workload is uncertain", host_sources))
        # One record identifies a pod or a class of pods with the same template.
        same_workload = z3.And(internal, self.pod == target)
        if workload["kind"] == "Pod":
            confirmed = z3.And(confirmed, z3.Not(same_workload))
            uncertain = [(label, z3.And(condition, z3.Not(same_workload))) for label, condition in uncertain]
        elif workload.get("replicas", 1) < 2:
            uncertain.append((
                f"{workload['id']}: a second replica could be a source",
                z3.And(same_workload, confirmed),
            ))
            confirmed = z3.And(confirmed, z3.Not(same_workload))
        compiled = TargetIngress(confirmed, uncertain, ingress_rules, services)
        self.compiled[target] = compiled
        return compiled

    def forbidden_source(self, policy):
        if policy["kind"] == "not_reachable_from_internet":
            return self.internet
        allowed = []
        for source in policy["allowed_sources"]:
            if "cidr" in source:
                allowed.append(z3.And(self.external, self.any_cidr([source["cidr"]])))
            else:
                allowed.append(self.pod_sources(self.targets(source["namespace"], source["podSelector"])))
        return z3.Not(self.disjunction(allowed))

    @staticmethod
    def model_reasons(model, reasons):
        return [label for label, expr in reasons if z3.is_true(model.eval(expr, model_completion=True))]

    def solve(self, target, query, deadline):
        compiled = self.target_ingress(target)
        solver = z3.Solver(ctx=self.context)
        solver.add(self.domain, query)

        def check():
            remaining = deadline - monotonic()
            if remaining <= 0:
                return z3.unknown
            solver.set(timeout=ceil(remaining * 1000))
            return solver.check()

        solver.push()
        solver.add(compiled.confirmed)
        status = check()
        if status == z3.sat:
            found = solver.model()
            preferred_ports = self.workloads[target]["ports"]
            if preferred_ports and found.eval(self.port).as_long() not in preferred_ports:
                solver.add(z3.Or([self.port == port for port in preferred_ports]))
                if check() == z3.sat:
                    found = solver.model()
            return "violated", found, self.model_reasons(found, compiled.ingress_rules + compiled.services)
        solver.pop()
        if status != z3.unsat:
            return "unknown", None, ["Z3 timed out or returned unknown"]
        if compiled.uncertain:
            solver.add(z3.Or([expr for _, expr in compiled.uncertain]))
            status = check()
            if status == z3.sat:
                return "unknown", None, self.model_reasons(solver.model(), compiled.uncertain)
            if status != z3.unsat:
                return "unknown", None, ["Z3 timed out or returned unknown"]
        return "proved", None, []

    def check_policy(self, policy, timeout_ms):
        if policy["kind"] == "all_pods_isolated":
            return self.check_isolation(policy)
        result = {"policy": policy["id"]}
        target = policy["target"]
        targets = self.targets(target["namespace"], target["podSelector"])
        if not targets:
            return {**result, "verdict": "unknown", "detail": "Policy target matches no workloads"}
        query = self.forbidden_source(policy)
        if policy["port"] is not None:
            query = z3.And(query, self.port == policy["port"])
        deadline = monotonic() + timeout_ms / 1000
        unclear = []
        for index in targets:
            verdict, witness, reasons = self.solve(index, query, deadline)
            if verdict == "unknown":
                unclear.extend(reasons)
            if verdict == "violated":
                external = z3.is_true(witness.eval(self.external, model_completion=True))
                source = (
                    str(IPv4Address(witness.eval(self.ip, model_completion=True).as_long()))
                    if external else self.workloads[witness.eval(self.pod).as_long()]["id"]
                )
                return {
                    **result, "verdict": verdict, "because": reasons,
                    "counterexample": {
                        "source": source, "external": external, "target": self.workloads[index]["id"],
                        "port": witness.eval(self.port).as_long(),
                    },
                }
        if unclear:
            return {**result, "verdict": "unknown", "detail": "; ".join(dict.fromkeys(unclear))}
        return {**result, "verdict": "proved"}

    def check_isolation(self, policy):
        result = {"policy": policy["id"]}
        targets = self.targets(policy["namespace"], {})
        if not targets:
            return {**result, "verdict": "unknown", "detail": "Namespace has no workloads in the model"}
        unisolated = [
            self.workloads[index]["id"] for index in targets
            if not self.matching_policies(self.workloads[index])
        ]
        if unisolated:
            return {
                **result, "verdict": "violated",
                "detail": "No ingress NetworkPolicy selects " + ", ".join(unisolated),
            }
        return {**result, "verdict": "proved"}

    def graph(self, timeout_ms):
        nodes = [{"id": "internet", "kind": "internet"}] + [
            {"id": workload["id"], "kind": "workload"} for workload in self.workloads
        ]
        edges, uncertain = [], []
        sources = [("internet", self.internet)] + [
            (workload["id"], self.pod_sources([index])) for index, workload in enumerate(self.workloads)
        ]
        for target, workload in enumerate(self.workloads):
            for source, query in sources:
                if source == workload["id"] and workload["kind"] == "Pod":
                    continue
                state, witness, reasons = self.solve(target, query, monotonic() + timeout_ms / 1000)
                edge = {"from": source, "to": workload["id"]}
                if state == "violated":
                    edges.append({**edge, "example_port": witness.eval(self.port).as_long()})
                elif state == "unknown":
                    uncertain.append({**edge, "detail": "; ".join(reasons)})
        graph = {"nodes": nodes, "edges": edges}
        if uncertain:
            graph["unknown_edges"] = uncertain
        return graph


def audit(model, zones=None, policies=None, *, timeout_ms=5000, graph_timeout_ms=2000):
    """Run policy checks and build a reachability graph from the output of parse()."""
    start = monotonic()
    model = as_object(model, "model")
    normalized = [validate_policy(policy) for policy in as_list(policies, "policies")]
    if not normalized or len({policy["id"] for policy in normalized}) != len(normalized):
        raise InputError("provide at least one policy and give each policy a unique id")
    if any(type(value) is not int or value < 1 for value in (timeout_ms, graph_timeout_ms)):
        raise InputError("solver timeouts must be positive integers in milliseconds")
    zones = normalize_zones(model.get("zones") if zones is None else zones)
    engine = Audit(model, zones)
    verdicts = [engine.check_policy(policy, timeout_ms) for policy in normalized]
    summary = {"total": len(verdicts), "proved": 0, "violated": 0, "unknown": 0}
    for verdict in verdicts:
        summary[verdict["verdict"]] += 1
    graph = engine.graph(graph_timeout_ms)
    result = {
        "verdicts": verdicts, "summary": summary, "graph": graph,
        "duration_ms": round((monotonic() - start) * 1000),
    }
    warnings = zone_warnings(zones)
    if warnings:
        result["warnings"] = warnings
    return result
