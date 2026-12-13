# ProofAudit core

The core converts Kubernetes YAML into a JSON-serializable inventory model and uses Z3 to check IPv4/TCP ingress policies. Run it from the repository root with Python 3.10 or later.

```sh
python3 -m pip install -r core_converter_infr2smt/requirements.txt
python3 -m unittest discover -s core_converter_infr2smt/tests -v
```

## Integration

```python
import json
from pathlib import Path

from core_converter_infr2smt import audit, parse

demo = Path("core_converter_infr2smt/demo")
model = parse({"shopdemo.yaml": (demo / "shopdemo.yaml").read_bytes()})
policies = json.loads((demo / "policies.json").read_text())
result = audit(model, policies=policies)
print(result["summary"])
# {'total': 5, 'proved': 2, 'violated': 3, 'unknown': 0}
```

- `parse(files, zones=None)` accepts YAML text, bytes, or a mapping from a filename to its contents. It accepts multiple YAML documents and Kubernetes `List` exports. It returns `namespaces`, `workloads`, `services`, `networkPolicies`, `zones`, and `warnings`. Secret and environment data is left out of the returned model. The input limit is 2 MiB in total. Use unique YAML keys and expand YAML merge keys before passing manifests to the parser.
- `validate_policy(policy)` returns a normalized policy object and raises `InputError` for invalid input. Validate custom policies before presenting them for user confirmation and pass confirmed policies to `audit`. Reachability policies take an `id`, a `kind`, a `target` with `namespace` and `podSelector`, and an optional destination `port`. `only_reachable_from` also requires `allowed_sources`, which accepts pod selectors and IPv4 CIDRs. `all_pods_isolated` takes an `id` and a `namespace` and checks whether every workload in that namespace is selected by an ingress NetworkPolicy.
- `audit(model, zones=None, policies=None)` expects a model produced by `parse` and at least one policy with a unique ID. Keep the parsed model on the server when accepting audits from a browser. Pass a zones object to override the model's zones. The result includes `verdicts`, `summary`, `graph`, and `duration_ms`. Reachability violations include a counterexample and the matching ingress and Service rules. Structural violations name the workloads without ingress selection.

## How to read the results

- `proved` means Z3 ruled out a violation across the modeled possibilities. `violated` means there is a confirmed violation under the model's assumptions. `unknown` includes a reason, such as uncertain routing or a solver timeout.
- `graph.edges` lists confirmed paths and example destination ports. When present, `graph.unknown_edges` lists source-target pairs whose reachability could affect the result and is unresolved. Check both lists when interpreting a missing edge.
- A `LoadBalancer` or `NodePort` with `externalTrafficPolicy: Local` is modeled under the spec's preserved-client-IP assumption. With `Cluster` or an omitted setting, an affected external path can yield `unknown`. This is scoped to matching workloads and Service target ports. [Kubernetes source IP behavior](https://kubernetes.io/docs/tutorials/services/source-ip/)
- Named TCP ports resolve against each destination workload. Label selections support `matchExpressions` and include the built-in namespace-name label. A missing Namespace manifest can make checks that depend on custom namespace labels uncertain. Additional ports allowed through `endPort` are uncertain without information about the network plugin. [Kubernetes label selectors](https://kubernetes.io/docs/concepts/overview/working-with-objects/labels/) · [Kubernetes NetworkPolicy](https://kubernetes.io/docs/concepts/services-networking/network-policies/)
- A workload record represents a Pod or a controller's pod template. Traffic between replicas is confirmed if at least two replicas are declared and a rule allows it. If the manifests leave the presence of a second replica uncertain, the path can yield `unknown` when it matters to a check. Loopback within one Pod is outside the graph.

The audit assumes the provided manifests describe the workload templates that run and a network plugin enforces Kubernetes NetworkPolicy. An exposed Service is treated as an external routing path. Live listener state, deployment placement and readiness, egress, IPv6, provider firewalls and load balancer rules, selectorless Services with manual endpoints, and ingress controllers are outside this model.
