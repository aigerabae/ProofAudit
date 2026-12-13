"""Convert Kubernetes manifests into the JSON model consumed by the audit."""

import re
from ipaddress import collapse_addresses, ip_network
from pathlib import PurePath
from typing import Mapping

import yaml

DEFAULT_ZONES = {"internal": ("10.0.0.0/8",), "admin": ("10.0.99.0/24",)}
WORKLOAD_KINDS = {"Deployment", "StatefulSet", "DaemonSet", "Pod"}
RESOURCE_KINDS = WORKLOAD_KINDS | {"Namespace", "Service", "NetworkPolicy"}
LIST_KINDS = {"List"} | {f"{kind}List" for kind in RESOURCE_KINDS}
MAX_INPUT_BYTES = 2 * 1024 * 1024
NAMED_PORT = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")


class InputError(ValueError):
    """An invalid manifest, zone, or audit policy."""


class ManifestLoader(yaml.SafeLoader):
    def construct_mapping(self, node, deep=False):
        keys = set()
        for key, _ in node.value:
            if key.tag != "tag:yaml.org,2002:str" or key.value in keys:
                raise yaml.constructor.ConstructorError(
                    None, None, "mapping keys must be unique strings", key.start_mark
                )
            keys.add(key.value)
        return super().construct_mapping(node, deep=deep)


def as_object(value, field):
    if not isinstance(value, dict):
        raise InputError(f"{field} must be an object")
    return value


def as_list(value, field):
    if not isinstance(value, list):
        raise InputError(f"{field} must be an array")
    return value


def optional_list(obj, key):
    value = obj.get(key)
    return [] if value is None else as_list(value, key)


def as_text(value, field):
    if not isinstance(value, str) or not value.strip():
        raise InputError(f"{field} must be a non-empty string")
    return value


def as_port(value, field):
    if type(value) is not int or not 1 <= value <= 65535:
        raise InputError(f"{field} must be an integer from 1 to 65535")
    return value


def as_named_port(value, field):
    if (
        not isinstance(value, str) or len(value) > 15
        or not NAMED_PORT.fullmatch(value) or not any(letter.isalpha() for letter in value)
    ):
        raise InputError(f"{field} must be a valid Kubernetes port name")
    return value


def labels(value, field):
    value = as_object(value, field)
    if any(not isinstance(key, str) or not isinstance(item, str) for key, item in value.items()):
        raise InputError(f"{field} must contain string keys and values")
    return dict(value)


def label_selector(value, field, *, flattened=False):
    value = as_object(value, field)
    # A flat v7 selector can itself have a label called matchLabels or matchExpressions.
    if flattened and all(isinstance(item, str) for item in value.values()):
        return labels(value, field)
    if value.keys() - {"matchLabels", "matchExpressions"}:
        raise InputError(f"{field} contains an unsupported selector field")
    match_labels = labels(value.get("matchLabels", {}), f"{field}.matchLabels")
    expressions = []
    for item in optional_list(value, "matchExpressions"):
        item = as_object(item, f"{field}.matchExpressions entry")
        key = as_text(item.get("key"), f"{field}.matchExpressions.key")
        operator = item.get("operator")
        values = optional_list(item, "values")
        if operator in ("In", "NotIn"):
            valid = values and all(isinstance(label, str) for label in values)
        else:
            valid = operator in ("Exists", "DoesNotExist") and not values
        if not valid:
            raise InputError(f"{field} has an invalid matchExpressions requirement")
        expressions.append({"key": key, "operator": operator, "values": list(values)})
    if expressions:
        return {"matchLabels": match_labels, "matchExpressions": expressions}
    return match_labels


def selector_match(selector, label_values, *, complete=True):
    """Return True, False, or None if a missing namespace label could decide the match."""
    if isinstance(selector.get("matchLabels"), dict):
        match_labels = selector["matchLabels"]
        expressions = selector["matchExpressions"]
    else:
        match_labels, expressions = selector, []
    uncertain = False
    for key, expected in match_labels.items():
        if key not in label_values and not complete:
            uncertain = True
        elif label_values.get(key) != expected:
            return False
    for item in expressions:
        key, operator, values = item["key"], item["operator"], item["values"]
        if key not in label_values and not complete:
            uncertain = True
            continue
        actual = label_values.get(key)
        matches = {
            "In": actual in values,
            "NotIn": actual not in values,
            "Exists": key in label_values,
            "DoesNotExist": key not in label_values,
        }
        if not matches[operator]:
            return False
    return None if uncertain else True


def cidr(value, field, *, ipv4_only=True):
    if not isinstance(value, str) or "/" not in value or not value.rsplit("/", 1)[1].isdigit():
        raise InputError(f"{field} must be a CIDR such as 10.0.0.0/8")
    try:
        network = ip_network(value, strict=False)
    except ValueError:
        raise InputError(f"{field} must be a valid CIDR") from None
    if ipv4_only and network.version != 4:
        raise InputError(f"{field} must be an IPv4 CIDR")
    return network


def normalize_zones(zones=None):
    zones = {} if zones is None else as_object(zones, "zones")
    if zones.keys() - DEFAULT_ZONES.keys():
        raise InputError("zones supports internal and admin")
    return {
        key: [
            str(cidr(item, f"zones.{key}"))
            for item in as_list(zones.get(key, list(default)), f"zones.{key}")
        ]
        for key, default in DEFAULT_ZONES.items()
    }


def zone_warnings(zones):
    internal = list(collapse_addresses(map(ip_network, zones["internal"])))
    if any(not any(ip_network(admin).subnet_of(net) for net in internal) for admin in zones["admin"]):
        return ["The admin zone contains addresses outside the internal zone"]
    return []


def tcp_only(entry, resource, warnings):
    protocol = entry.get("protocol", "TCP")
    if protocol not in ("TCP", "UDP", "SCTP"):
        raise InputError("invalid port protocol")
    if protocol != "TCP":
        warning = f"{resource}: {protocol} ports are outside the TCP audit"
        if warning not in warnings:
            warnings.append(warning)
    return protocol == "TCP"


def workload(kind, name, namespace, metadata, spec, warnings):
    if kind != "Pod":
        template = as_object(spec.get("template"), "spec.template")
        pod_metadata = as_object(template.get("metadata", {}), "spec.template.metadata")
        pod_spec = as_object(template.get("spec"), "spec.template.spec")
    else:
        pod_metadata, pod_spec = metadata, spec
    resource = f"{namespace}/{name}"
    result = {
        "id": resource, "namespace": namespace, "name": name, "kind": kind,
        "labels": labels(pod_metadata.get("labels", {}), "pod labels"), "ports": [],
    }
    named = {}
    for group in ("containers", "initContainers", "ephemeralContainers"):
        for container in optional_list(pod_spec, group):
            container = as_object(container, group)
            if "env" in container or "envFrom" in container:
                warning = f"{resource}: environment settings skipped"
                if warning not in warnings:
                    warnings.append(warning)
            if group == "containers" and "image" in container:
                result.setdefault("image", as_text(container["image"], "container image"))
            if group != "containers" and container.get("restartPolicy") != "Always":
                continue
            for entry in optional_list(container, "ports"):
                entry = as_object(entry, "container port")
                number = as_port(entry.get("containerPort"), "containerPort")
                if tcp_only(entry, resource, warnings):
                    result["ports"].append(number)
                    if "name" in entry:
                        port_name = as_named_port(entry["name"], "container port name")
                        if port_name in named and named[port_name] != number:
                            raise InputError("conflicting TCP container port name")
                        named[port_name] = number
    result["ports"] = sorted(set(result["ports"]))
    if named:
        result["namedPorts"] = named
    if kind in ("Deployment", "StatefulSet") and "replicas" in spec:
        replicas = spec["replicas"]
        if type(replicas) is not int or replicas < 0:
            raise InputError("replicas must be a non-negative integer")
        result["replicas"] = replicas
    if pod_spec.get("hostNetwork"):
        if pod_spec["hostNetwork"] is not True:
            raise InputError("hostNetwork must be a boolean")
        result["hostNetwork"] = True
        warnings.append(f"{resource}: hostNetwork is outside the pod-network audit")
    return result


def service(name, namespace, spec, warnings):
    kind = as_text(spec.get("type", "ClusterIP"), "service type")
    result = {
        "name": name, "namespace": namespace, "type": kind,
        "selector": labels(spec.get("selector") or {}, "service selector"), "ports": [],
    }
    for entry in optional_list(spec, "ports"):
        entry = as_object(entry, "service port")
        if not tcp_only(entry, f"{namespace}/{name}", warnings):
            continue
        port = as_port(entry.get("port"), "service port")
        target = entry.get("targetPort", port)
        target = as_named_port(target, "targetPort") if isinstance(target, str) else as_port(target, "targetPort")
        result["ports"].append({"port": port, "targetPort": target})
        if "nodePort" in entry:
            result["ports"][-1]["nodePort"] = as_port(entry["nodePort"], "nodePort")
    if kind in ("NodePort", "LoadBalancer"):
        traffic = spec.get("externalTrafficPolicy", "Cluster")
        if traffic not in ("Local", "Cluster"):
            raise InputError("externalTrafficPolicy must be Cluster or Local")
        result["externalTrafficPolicy"] = traffic
        if traffic == "Cluster" and result["ports"]:
            warnings.append(f"{namespace}/{name}: externalTrafficPolicy is Cluster, external source IP is uncertain")
    return result


def network_peer(value):
    value = as_object(value, "ingress peer")
    if "ipBlock" in value:
        if value.keys() != {"ipBlock"}:
            raise InputError("ipBlock must appear alone in an ingress peer")
        block = as_object(value["ipBlock"], "ipBlock")
        base = cidr(block.get("cidr"), "ipBlock.cidr", ipv4_only=False)
        exceptions = [
            cidr(item, "ipBlock.except", ipv4_only=False)
            for item in optional_list(block, "except")
        ]
        if any(item.version != base.version or not item.subnet_of(base) or item == base for item in exceptions):
            raise InputError("each ipBlock exception must be a smaller subnet of ipBlock.cidr")
        return {"ipBlock": {"cidr": str(base), "except": list(map(str, exceptions))}}
    if not value or value.keys() - {"podSelector", "namespaceSelector"}:
        raise InputError("ingress peer requires a podSelector, namespaceSelector, or ipBlock")
    return {key: label_selector(selector, key) for key, selector in value.items()}


def network_policy(name, namespace, spec, warnings):
    resource = f"{namespace}/{name}"
    types = optional_list(spec, "policyTypes") or ["Ingress"]
    if not spec.get("policyTypes") and spec.get("egress"):
        types.append("Egress")
    if any(item not in ("Ingress", "Egress") for item in types):
        raise InputError("invalid policyTypes entry")
    if "Egress" in types or "egress" in spec:
        warnings.append(f"{resource}: egress is outside the audit")
    ingress = []
    for rule in optional_list(spec, "ingress"):
        rule = as_object(rule, "ingress rule")
        peers = [network_peer(peer) for peer in optional_list(rule, "from")]
        ports = []
        entries = optional_list(rule, "ports")
        for entry in entries:
            entry = as_object(entry, "ingress port")
            if not tcp_only(entry, resource, warnings):
                continue
            port = entry.get("port")
            if port is not None:
                port = as_named_port(port, "port name") if isinstance(port, str) else as_port(port, "port")
            if "endPort" in entry:
                low = as_port(port, "port with endPort")
                high = as_port(entry["endPort"], "endPort")
                if high < low:
                    raise InputError("endPort must be greater than or equal to port")
                port = {"port": low, "endPort": high}
            ports.append(port)
        normalized = {"from": peers, "ports": ports}
        if entries and not ports:
            normalized["tcpExcluded"] = True
        ingress.append(normalized)
    return {
        "name": name, "namespace": namespace,
        "podSelector": label_selector(spec.get("podSelector"), "spec.podSelector"),
        "policyTypes": list(types), "ingress": ingress,
    }


def documents(document, visited_lists, depth=0, default_kind=None):
    document = as_object(document, "manifest document")
    kind = as_text(document.get("kind", default_kind), "kind")
    if kind in LIST_KINDS:
        if id(document) in visited_lists or depth >= 50:
            raise InputError("invalid nesting in Kubernetes List")
        visited_lists.add(id(document))
        for item in optional_list(document, "items"):
            yield from documents(item, visited_lists, depth + 1, kind[:-4] or None)
    else:
        yield kind, document


def parse(files, zones=None):
    """Accept YAML text/bytes or a mapping of filenames to YAML text/bytes."""
    if isinstance(files, (str, bytes)):
        files = {"<text>": files}
    if not isinstance(files, Mapping) or not files:
        raise InputError("provide YAML text or a mapping of filenames to contents")
    model = {
        "namespaces": [], "workloads": [], "services": [], "networkPolicies": [],
        "zones": normalize_zones(zones), "warnings": [],
    }
    warnings = model["warnings"]
    warnings.extend(zone_warnings(model["zones"]))
    total = 0
    seen = set()
    workload_ids = set()
    for filename, content in files.items():
        filename = as_text(filename, "filename")
        if not isinstance(content, (str, bytes)):
            raise InputError("file contents must be text or bytes")
        try:
            total += len(content.encode("utf-8") if isinstance(content, str) else content)
        except UnicodeError:
            raise InputError(f"{filename}: expected Unicode text") from None
        if total > MAX_INPUT_BYTES:
            raise InputError("the combined manifest input exceeds 2 MiB")
        basename = PurePath(filename).name.lower()
        if basename == "kubeconfig" or basename == ".env" or basename.startswith(".env.") or basename.endswith(".env"):
            warnings.append("Environment or kubeconfig file skipped")
            continue
        try:
            for document in yaml.load_all(content, Loader=ManifestLoader):
                if document is None:
                    continue
                for kind, resource in documents(document, set()):
                    if kind in ("Secret", "SecretList", "Config"):
                        warnings.append(f"{kind}: skipped sensitive resource")
                        continue
                    metadata = resource.get("metadata")
                    if kind not in RESOURCE_KINDS:
                        name = metadata.get("name") if isinstance(metadata, dict) else None
                        label = f"{kind} {name}" if isinstance(name, str) and name else kind
                        warnings.append(f"{label}: resource type skipped")
                        continue
                    metadata = as_object(metadata, "metadata")
                    name = as_text(metadata.get("name"), "metadata.name")
                    namespace = metadata.get("namespace")
                    namespace = "default" if namespace in (None, "") else as_text(namespace, "metadata.namespace")
                    identity = (kind, "" if kind == "Namespace" else namespace, name)
                    if identity in seen:
                        raise InputError(f"duplicate {kind} resource {name}")
                    seen.add(identity)
                    if kind == "Namespace":
                        model["namespaces"].append({
                            "name": name, "labels": labels(metadata.get("labels", {}), "namespace labels"),
                        })
                        continue
                    spec = as_object(resource.get("spec"), "spec")
                    if kind in WORKLOAD_KINDS:
                        record = workload(kind, name, namespace, metadata, spec, warnings)
                        if record["id"] in workload_ids:
                            raise InputError(f"multiple workloads have the ID {record['id']}")
                        workload_ids.add(record["id"])
                        model["workloads"].append(record)
                    elif kind == "Service":
                        model["services"].append(service(name, namespace, spec, warnings))
                    else:
                        model["networkPolicies"].append(network_policy(name, namespace, spec, warnings))
        except InputError as error:
            raise InputError(f"{filename}: {error}") from None
        except (yaml.YAMLError, RecursionError) as error:
            mark = getattr(error, "problem_mark", None)
            location = f", line {mark.line + 1}" if mark else ""
            raise InputError(f"{filename}{location}: could not read YAML") from None
    if not model["workloads"]:
        raise InputError("no Deployment, StatefulSet, DaemonSet, or Pod found")
    if not model["networkPolicies"]:
        warnings.append("No NetworkPolicies found; pod ingress is allowed by default")
    return model
