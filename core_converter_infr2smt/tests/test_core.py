import json
import unittest
from pathlib import Path

import yaml

from core_converter_infr2smt import InputError, audit, parse, validate_policy

DEMO = Path(__file__).resolve().parents[1] / "demo"


def pod(name="app", namespace="default", port=8080):
    return {
        "kind": "Pod", "metadata": {"name": name, "namespace": namespace, "labels": {"app": name}},
        "spec": {"containers": [{"image": "example", "ports": [{"name": "http", "containerPort": port}]}]},
    }


def policy(name, namespace="default", selector=None, *, sources=None, port=None):
    result = {
        "id": name, "kind": "not_reachable_from_internet",
        "target": {"namespace": namespace, "podSelector": selector or {}}, "port": port,
    }
    if sources is not None:
        result.update(kind="only_reachable_from", allowed_sources=sources)
    return result


def network_policy(name, ingress, **spec):
    return {
        "kind": "NetworkPolicy", "metadata": {"name": name},
        "spec": {"podSelector": {"matchLabels": {"app": "app"}}, "ingress": ingress, **spec},
    }


def node_port(traffic=None):
    spec = {"type": "NodePort", "selector": {"app": "app"}, "ports": [{"port": 80, "targetPort": "http"}]}
    if traffic is not None:
        spec["externalTrafficPolicy"] = traffic
    return {"kind": "Service", "metadata": {"name": "app"}, "spec": spec}


def manifests(*items):
    return yaml.safe_dump_all(items)


class CoreTests(unittest.TestCase):
    def test_shopdemo_and_repairs(self):
        text = (DEMO / "shopdemo.yaml").read_text()
        policies = json.loads((DEMO / "policies.json").read_text())
        model = json.loads(json.dumps(parse(text)))
        result = audit(model, policies=policies)
        self.assertEqual(result["summary"], {"total": 5, "proved": 2, "violated": 3, "unknown": 0})
        self.assertIn("networkpolicy shop/admin-ingress ingress[1]", result["verdicts"][2]["because"])
        self.assertEqual(result["verdicts"][1]["counterexample"]["port"], 5432)
        self.assertIn({"from": "internet", "to": "shop/admin", "example_port": 9000}, result["graph"]["edges"])

        repaired = list(yaml.safe_load_all(text))
        for resource in repaired:
            if resource["metadata"]["name"] == "admin-ingress":
                resource["spec"]["ingress"].pop()
        db_ingress = network_policy(
            "db-ingress", [{"from": [{"podSelector": {"matchLabels": {"app": "api"}}}], "ports": [{"port": 5432}]}],
            podSelector={"matchLabels": {"app": "db"}},
        )
        db_ingress["metadata"]["namespace"] = "shop"
        repaired.append(db_ingress)
        self.assertEqual(audit(parse(manifests(*repaired)), policies=policies)["summary"]["proved"], 5)

    def test_single_workload_external_named_ports_and_cidr_exceptions(self):
        allow = network_policy("allow", [{
            "from": [{"ipBlock": {"cidr": "198.18.0.0/24", "except": ["198.18.0.0/25"]}}],
            "ports": [{"port": "http"}],
        }])
        model = parse(manifests(pod(), node_port("Local"), allow))
        result = audit(model, {"internal": ["198.18.0.128/26"], "admin": []}, [
            policy("internet", port=8080), policy("service-port", port=80),
        ])
        first, second = result["verdicts"]
        self.assertEqual(first["verdict"], "violated")
        self.assertTrue(first["counterexample"]["external"])
        self.assertTrue(first["counterexample"]["source"].startswith("198.18.0."))
        self.assertGreaterEqual(int(first["counterexample"]["source"].split(".")[-1]), 192)
        self.assertEqual(second["verdict"], "proved")

    def test_cluster_requires_unknown_only_where_exposed(self):
        for mode in (None, "Cluster"):
            with self.subTest(mode=mode):
                model = parse(manifests(pod(), node_port(mode), network_policy("deny", [])))
                result = audit(model, policies=[policy("target", port=8080), policy("other-port", port=80)])
                self.assertEqual([item["verdict"] for item in result["verdicts"]], ["unknown", "proved"])
                self.assertEqual(result["graph"]["edges"], [])
                self.assertEqual(result["graph"]["unknown_edges"][0]["from"], "internet")

    def test_confirmed_path_takes_precedence_over_uncertain_path(self):
        known = node_port("Local")
        known["metadata"]["name"] = "second"
        known["spec"]["selector"] = {"app": "second"}
        result = audit(
            parse(manifests(pod(), pod("second"), node_port(), known)),
            policies=[policy("internet")],
        )
        self.assertEqual(result["verdicts"][0]["counterexample"]["target"], "default/second")

    def test_host_network_source_does_not_prove_pod_ingress_isolation(self):
        host = pod("host")
        host["spec"]["hostNetwork"] = True
        result = audit(
            parse(manifests(pod(), host, network_policy("deny", []))),
            policies=[policy("internal", selector={"app": "app"}, sources=[])],
        )
        self.assertEqual(result["verdicts"][0]["verdict"], "unknown")

    def test_selectors_are_conjunctive_and_missing_namespace_labels_are_uncertain(self):
        selection = {"matchExpressions": [
            {"key": "app", "operator": "In", "values": ["app"]},
            {"key": "app", "operator": "Exists"},
            {"key": "stage", "operator": "NotIn", "values": ["test"]},
            {"key": "quarantine", "operator": "DoesNotExist"},
        ]}
        namespace = {"kind": "Namespace", "metadata": {"name": "client", "labels": {"access": "true"}}}
        allow = network_policy("allow", [{"from": [{
            "namespaceSelector": {"matchLabels": {"access": "true"}},
            "podSelector": {"matchLabels": {"app": "client"}},
        }]}], podSelector=selection)
        workloads = [pod(), pod("client", "client"), pod("other", "client")]
        policies = [
            policy("denied", sources=[]),
            policy("correct", sources=[{"namespace": "client", "podSelector": {"app": "client"}}]),
        ]
        result = audit(parse(manifests(*workloads, allow, namespace)), policies=policies)
        self.assertEqual([item["verdict"] for item in result["verdicts"]], ["violated", "proved"])
        self.assertEqual(result["verdicts"][0]["counterexample"]["source"], "client/client")
        result = audit(parse(manifests(*workloads, allow)), policies=policies)
        self.assertEqual([item["verdict"] for item in result["verdicts"]], ["unknown", "proved"])

    def test_policy_union_and_udp_only_rule(self):
        deny = network_policy("deny", [])
        udp = network_policy("udp", [{"ports": [{"protocol": "UDP", "port": 8080}]}])
        allow = network_policy("allow", [{"from": [{"podSelector": {"matchLabels": {"app": "client"}}}]}])
        other = policy("only", selector={"app": "app"}, sources=[], port=12345)
        model = parse(manifests(pod(), pod("client"), deny, udp))
        self.assertEqual(audit(model, policies=[other])["verdicts"][0]["verdict"], "proved")
        model = parse(manifests(pod(), pod("client"), deny, udp, allow))
        violation = audit(model, policies=[other])["verdicts"][0]
        self.assertEqual(violation["verdict"], "violated")
        self.assertEqual(violation["counterexample"]["port"], 12345)

    def test_end_port_without_cni_information(self):
        allow = network_policy("range", [{"ports": [{"port": 8080, "endPort": 8082}]}])
        result = audit(parse(manifests(pod(), pod("client"), allow)), policies=[
            policy(str(port), selector={"app": "app"}, sources=[], port=port) for port in range(8080, 8084)
        ])
        self.assertEqual(
            [item["verdict"] for item in result["verdicts"]],
            ["violated", "unknown", "unknown", "proved"],
        )

    def test_replicas_cannot_be_silently_excluded(self):
        original = pod()
        deployment = {
            "kind": "Deployment", "metadata": {"name": "app"},
            "spec": {"template": {"metadata": original["metadata"], "spec": original["spec"]}},
        }
        check = policy("isolation", sources=[])
        self.assertEqual(audit(parse(manifests(original)), policies=[check])["summary"]["proved"], 1)
        self.assertEqual(audit(parse(manifests(deployment)), policies=[check])["summary"]["unknown"], 1)
        deployment["spec"]["replicas"] = 2
        result = audit(parse(manifests(deployment)), policies=[check])
        self.assertEqual(result["verdicts"][0]["counterexample"]["source"], "default/app")
        self.assertEqual(result["verdicts"][0]["counterexample"]["target"], "default/app")

    def test_structural_check_requires_ingress_selection(self):
        check = {"id": "S", "kind": "all_pods_isolated", "namespace": "default"}
        egress = network_policy("egress", [], policyTypes=["Egress"])
        model = parse(manifests(pod(), egress))
        self.assertEqual(audit(model, policies=[check])["summary"]["violated"], 1)
        model = parse(manifests(pod(), network_policy("deny", None)))
        self.assertEqual(audit(model, policies=[check])["summary"]["proved"], 1)

    def test_manifest_filtering_and_validation(self):
        secret = {"kind": "Secret", "metadata": {"name": "SECRET_NAME"}, "data": {"value": "SECRET_VALUE"}}
        workload = pod()
        workload["spec"]["containers"][0]["env"] = [{"name": "NAME", "value": "SECRET_ENV"}]
        model = parse({
            "workloads.yaml": manifests({"kind": "List", "items": [secret, workload]}),
            ".env.local": "SECRET_FILE=VALUE",
        })
        self.assertNotIn("SECRET_", json.dumps(model))
        self.assertTrue(any("environment" in warning for warning in model["warnings"]))
        with self.assertRaisesRegex(InputError, "bad.yaml, line 2"):
            parse({"bad.yaml": "kind: Pod\nkind: Secret\n"})
        with self.assertRaisesRegex(InputError, "2 MiB"):
            parse(" " * (2 * 1024 * 1024 + 1))
        with self.assertRaises(InputError):
            parse(manifests(pod()), {"internal": ["not a CIDR"]})
        with self.assertRaises(InputError):
            validate_policy(policy("bad port", port=True))


if __name__ == "__main__":
    unittest.main()
