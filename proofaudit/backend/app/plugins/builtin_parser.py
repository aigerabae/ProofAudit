"""Встроенный парсер Kubernetes-манифестов -> внутренняя модель (input-spec.md, раздел 7).

Запасной вариант, пока в app/integration.py не подключён парсер Никиты Борсова.
Контракт: parse(files) -> {"model", "warnings", "errors"}; inventory и suggested_policies
API достроит само, если плагин их не вернул (см. app/inventory.py).

files: список {"name": str, "content": str}.
"""

from __future__ import annotations

from typing import Any

import yaml

WORKLOAD_KINDS = {"Deployment", "StatefulSet", "DaemonSet", "Pod"}
SKIPPED_SILENTLY = {"List"}


def _labels(
    selector: Any, where: str, unsupported: list[str], warnings: list[str]
) -> dict[str, str] | None:
    """Селектор Kubernetes -> простой словарь меток. None, если селектора нет."""
    if selector is None:
        return None
    if not isinstance(selector, dict):
        return {}
    if selector.get("matchExpressions"):
        unsupported.append("matchExpressions")
        warnings.append(
            f"{where}: matchExpressions не поддерживается, связанные проверки получат «не удалось проверить»"
        )
    ml = selector.get("matchLabels")
    if ml is None and "matchExpressions" not in selector:
        # podSelector может быть задан и как matchLabels, и (в Service.selector) просто словарём
        ml = {k: v for k, v in selector.items() if not isinstance(v, (dict, list))}
    return {str(k): str(v) for k, v in (ml or {}).items()}


def _iter_docs(files: list[dict], errors: list[str]):
    for f in files:
        name = f.get("name") or "text"
        try:
            docs = list(yaml.safe_load_all(f.get("content") or ""))
        except yaml.YAMLError as e:
            mark = getattr(e, "problem_mark", None)
            line = f", строка {mark.line + 1}" if mark else ""
            errors.append(f"Файл {name}{line}: не удалось прочитать YAML")
            continue
        for doc in docs:
            if doc is None:
                continue
            if isinstance(doc, dict) and doc.get("kind") == "List":
                for item in doc.get("items") or []:
                    yield name, item
            else:
                yield name, doc


def parse(files: list[dict]) -> dict:
    warnings: list[str] = []
    errors: list[str] = []
    namespaces: dict[str, dict] = {}
    workloads: list[dict] = []
    services: list[dict] = []
    netpols: list[dict] = []
    egress_warned = False

    for fname, doc in _iter_docs(files, errors):
        if not isinstance(doc, dict) or "kind" not in doc:
            warnings.append(f"Файл {fname}: документ без поля kind пропущен")
            continue
        kind = str(doc.get("kind"))
        meta = doc.get("metadata") or {}
        name = str(meta.get("name") or "?")
        ns = str(meta.get("namespace") or "default")
        spec = doc.get("spec") or {}

        if kind == "Secret":
            warnings.append(f"Secret {name}: секреты мы не используем и не сохраняем, пропущен")
            continue
        if kind == "Namespace":
            labels = {str(k): str(v) for k, v in (meta.get("labels") or {}).items()}
            labels.setdefault("kubernetes.io/metadata.name", name)
            namespaces[name] = {"name": name, "labels": labels}
            continue
        if kind in WORKLOAD_KINDS:
            if kind == "Pod":
                labels, pod_spec = meta.get("labels") or {}, spec
            else:
                tmpl = spec.get("template") or {}
                labels, pod_spec = (
                    (tmpl.get("metadata") or {}).get("labels") or {},
                    tmpl.get("spec") or {},
                )
            ports: list[int] = []
            images: list[str] = []
            for c in pod_spec.get("containers") or []:
                if c.get("image"):
                    images.append(str(c["image"]))
                for p in c.get("ports") or []:
                    if isinstance(p.get("containerPort"), int):
                        ports.append(p["containerPort"])
            workloads.append(
                {
                    "id": f"{ns}/{name}",
                    "namespace": ns,
                    "name": name,
                    "kind": kind,
                    "labels": {str(k): str(v) for k, v in labels.items()},
                    "ports": sorted(set(ports)),
                    "image": images[0] if images else "",
                }
            )
            continue
        if kind == "Service":
            sports = []
            for p in spec.get("ports") or []:
                port = p.get("port")
                target = p.get("targetPort", port)
                if not isinstance(target, int):
                    warnings.append(
                        f"Service {ns}/{name}: именованный targetPort «{target}» не поддерживается"
                    )
                    continue
                entry = {"port": port, "targetPort": target}
                if p.get("nodePort"):
                    entry["nodePort"] = p["nodePort"]
                sports.append(entry)
            services.append(
                {
                    "name": name,
                    "namespace": ns,
                    "type": spec.get("type") or "ClusterIP",
                    "selector": {str(k): str(v) for k, v in (spec.get("selector") or {}).items()},
                    "ports": sports,
                }
            )
            continue
        if kind == "NetworkPolicy":
            where = f"NetworkPolicy {ns}/{name}"
            unsupported: list[str] = []
            pol_types = spec.get("policyTypes") or (
                ["Ingress", "Egress"] if spec.get("egress") else ["Ingress"]
            )
            if spec.get("egress") and not egress_warned:
                warnings.append("Исходящий трафик (egress) не проверяется")
                egress_warned = True
            ingress = []
            for rule in spec.get("ingress") or []:
                rule = rule or {}
                peers = []
                for peer in rule.get("from") or []:
                    out: dict[str, Any] = {}
                    if "ipBlock" in peer:
                        b = peer["ipBlock"] or {}
                        out["ipBlock"] = {
                            "cidr": str(b.get("cidr")),
                            "except": [str(x) for x in b.get("except") or []],
                        }
                    else:
                        ps = _labels(peer.get("podSelector"), where, unsupported, warnings)
                        nss = _labels(peer.get("namespaceSelector"), where, unsupported, warnings)
                        if ps is not None:
                            out["podSelector"] = ps
                        if nss is not None:
                            out["namespaceSelector"] = nss
                    peers.append(out)
                ports = []
                for p in rule.get("ports") or []:
                    proto = (p or {}).get("protocol", "TCP")
                    if proto != "TCP":
                        unsupported.append(f"protocol {proto}")
                        warnings.append(
                            f"{where}: протокол {proto} не проверяется, учитываем только TCP"
                        )
                        continue
                    port = (p or {}).get("port")
                    if port is None:
                        continue
                    if not isinstance(port, int):
                        unsupported.append("named port")
                        warnings.append(f"{where}: именованный порт «{port}» не поддерживается")
                        continue
                    ports.append(port)
                ingress.append({"from": peers, "ports": ports})
            pol = {
                "name": name,
                "namespace": ns,
                "podSelector": _labels(spec.get("podSelector") or {}, where, unsupported, warnings)
                or {},
                "policyTypes": pol_types,
                "ingress": ingress,
            }
            if unsupported:
                pol["unsupported"] = sorted(set(unsupported))
            netpols.append(pol)
            continue
        if kind not in SKIPPED_SILENTLY:
            warnings.append(f"Пропущено (не анализируется): {kind} {name}")

    for w in workloads:
        if w["namespace"] not in namespaces:
            namespaces[w["namespace"]] = {
                "name": w["namespace"],
                "labels": {"kubernetes.io/metadata.name": w["namespace"]},
            }

    if not errors and not workloads:
        errors.append("Не нашли ни одного сервиса. Загрузите файлы с Deployment или Pod")
    if workloads and not netpols:
        warnings.append(
            "Сетевых политик нет: в Kubernetes это значит, что всё открыто для всех. "
            "Скорее всего, аудит найдёт проблемы"
        )

    model = {
        "namespaces": list(namespaces.values()),
        "workloads": workloads,
        "services": services,
        "networkPolicies": netpols,
        "warnings": warnings,
    }
    return {"model": model, "warnings": warnings, "errors": errors}
