"""Kubernetes objects, from a cluster or from manifests.

A workload is anything that owns a pod template, found by shape rather than
by a list of kinds, so an Argo `Rollout` or a Knative `Service` is drawn
like a Deployment. Services aren't drawn as nodes: they are folded into the
workloads they select, and named on the route that goes through them, which
keeps the picture to what runs and how traffic reaches it.

Reading a cluster uses `kubectl get` on a fixed list of kinds that never
includes Secrets or ConfigMaps.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from . import proxies
from .estate import NETWORK, Estate, Port, Route, Workload

KINDS = ("deployments,statefulsets,daemonsets,replicasets,jobs,cronjobs,pods,services,"
         "ingresses.networking.k8s.io")
OPTIONAL_KINDS = ("httproutes.gateway.networking.k8s.io",)
TIMEOUT = 120
_OWNED = ("ReplicaSet", "Job", "Pod")    # usually created by something else


def flatten(docs: Iterable[Any]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for doc in docs:
        if not isinstance(doc, dict):
            continue
        if str(doc.get("kind") or "").endswith("List") and isinstance(doc.get("items"), list):
            out.extend(flatten(doc["items"]))
        elif doc.get("kind") and doc.get("apiVersion"):
            out.append(doc)
    return out


def _kubectl(args: Sequence[str], text: Optional[str] = None) -> str:
    if not shutil.which(args[0]):
        raise RuntimeError(f"this needs {args[0]}, which is not installed")
    try:
        done = subprocess.run(list(args), input=text, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              universal_newlines=True, timeout=TIMEOUT)
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"{args[0]}: no answer within {TIMEOUT} seconds") from None
    if done.returncode:
        reason = done.stderr.strip().splitlines()
        raise RuntimeError(f"{' '.join(args[:2])}: {reason[-1] if reason else 'failed'}")
    return done.stdout


def read_cluster(context: str = "", namespaces: Sequence[str] = ()) -> Tuple[List[Dict[str, Any]], str]:
    """(objects, context name)."""
    base = ["kubectl", *(["--context", context] if context else [])]
    name = context or _kubectl(["kubectl", "config", "current-context"]).strip()
    objects: List[Dict[str, Any]] = []
    for scope in [["-n", n] for n in namespaces] or [["-A"]]:
        objects += flatten([json.loads(_kubectl([*base, "get", KINDS, *scope, "-o", "json"]))])
        for kind in OPTIONAL_KINDS:      # a cluster without Gateway API doesn't know it
            try:
                objects += flatten([json.loads(_kubectl([*base, "get", kind, *scope, "-o", "json"]))])
            except RuntimeError:
                pass
    return objects, name


def pod_template(obj: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    spec = obj.get("spec") if isinstance(obj.get("spec"), dict) else {}
    if obj.get("kind") == "Pod":
        return {"metadata": obj.get("metadata") or {}, "spec": spec}
    if isinstance(spec.get("jobTemplate"), dict):
        spec = spec["jobTemplate"].get("spec") or {}
    template = spec.get("template")
    if isinstance(template, dict) and isinstance((template.get("spec") or {}).get("containers"), list):
        return template
    return None


def _int(value: Any) -> Optional[int]:
    return int(value) if str(value).isdigit() else None


def _meta(obj: Dict[str, Any]) -> Tuple[str, str]:
    meta = obj.get("metadata") or {}
    return str(meta.get("namespace") or "default"), str(meta.get("name") or "")


def build(objects: Sequence[Dict[str, Any]], name: str, env_links: bool = False,
          namespaces: Sequence[str] = ()) -> Estate:
    estate = Estate(name, "cluster", attrs={"engine": "kubernetes"})
    labels: Dict[Tuple[str, str], Dict[str, str]] = {}
    objects = [o for o in objects if not namespaces or _meta(o)[0] in namespaces]
    for obj in objects:
        template = pod_template(obj)
        if template is None:
            continue
        kind, (namespace, title) = str(obj["kind"]), _meta(obj)
        spec = obj.get("spec") or {}
        if kind in _OWNED and (obj.get("metadata") or {}).get("ownerReferences"):
            continue
        w = _workload(kind, namespace, title, spec, template["spec"], obj.get("status") or {}, env_links)
        estate.add(w)
        labels[w.key] = {str(k): str(v) for k, v in
                         ((template.get("metadata") or {}).get("labels") or {}).items()}

    services: Dict[Tuple[str, str], List[Workload]] = {}
    for obj in objects:
        if obj.get("kind") == "Service" and str(obj.get("apiVersion")) == "v1":
            services[_meta(obj)] = _service(estate, obj, labels)
    for obj in objects:
        if obj.get("kind") == "Ingress":
            _ingress(estate, obj, _ingress_rules(obj), services)
        elif obj.get("kind") in ("HTTPRoute", "GRPCRoute"):
            _ingress(estate, obj, _httproute_rules(obj), services)
    return estate


def _workload(kind: str, namespace: str, title: str, spec: Dict[str, Any], pod: Dict[str, Any],
              status: Dict[str, Any], env_links: bool) -> Workload:
    containers = [c for c in pod.get("containers") or [] if isinstance(c, dict)]
    images = [str(c.get("image") or "") for c in containers]
    w = Workload(namespace, f"{kind.lower()}/{title}", label=title, type=kind,
                 image=images[0] if images else "",
                 replicas=_int(spec.get("replicas")) if _int(spec.get("replicas")) is not None else 1,
                 proxy=proxies.proxy_kind(images[0]) if images else "")
    if len(images) > 1:
        w.attrs["sidecar_images"] = images[1:]
    if str(pod.get("hostNetwork")).lower() == "true":
        w.network_mode = "host"
    w.privileged = any(str((c.get("securityContext") or {}).get("privileged")).lower() == "true"
                       for c in containers)
    ready, wanted = _int(status.get("readyReplicas")), _int(status.get("replicas"))
    if wanted:
        w.attrs["ready"] = f"{ready or 0}/{wanted}"
    if kind == "CronJob":
        w.attrs["schedule"] = str(spec.get("schedule") or "")
    for v in pod.get("volumes") or []:
        claim, host = v.get("persistentVolumeClaim") or {}, v.get("hostPath") or {}
        if claim.get("claimName"):
            w.mounts.append({"type": "claim", "volume": str(claim["claimName"])})
        elif host.get("path"):
            w.mounts.append({"type": "bind", "host_path": str(host["path"])})
    for t in spec.get("volumeClaimTemplates") or []:
        w.mounts.append({"type": "claim", "volume": _meta(t)[1]})
    if env_links:
        w.env_hosts = set(proxies.env_hosts([str(e["value"]) for c in containers
                                             for e in c.get("env") or [] if e.get("value")]))
    return w


def _service(estate: Estate, obj: Dict[str, Any], labels: Dict[Tuple[str, str], Dict[str, str]]
             ) -> List[Workload]:
    namespace, name = _meta(obj)
    spec = obj.get("spec") or {}
    selector = {str(k): str(v) for k, v in (spec.get("selector") or {}).items()}
    chosen = [w for key, w in estate.workloads.items()
              if selector and key[0] == namespace and selector.items() <= labels.get(key, {}).items()]
    kind = str(spec.get("type") or "ClusterIP")
    for w in chosen:
        w.aliases |= {name, f"{name}.{namespace}", f"{name}.{namespace}.svc",
                      f"{name}.{namespace}.svc.cluster.local"}
        w.attrs.setdefault("services", []).append(name if kind == "ClusterIP" else f"{name} ({kind})")
        for p in spec.get("ports") or []:
            outside = _int(p.get("port")) if kind == "LoadBalancer" else \
                _int(p.get("nodePort")) if kind == "NodePort" else None
            if outside:
                w.ports.append(Port(_int(p.get("targetPort")) or _int(p.get("port")), outside,
                                    str(p.get("protocol") or "TCP").lower(), "", NETWORK))
    return chosen


Rule = Tuple[List[str], str, str, Optional[int]]      # hosts, namespace, service, port


def _ingress_rules(obj: Dict[str, Any]) -> List[Rule]:
    namespace, _ = _meta(obj)
    spec = obj.get("spec") or {}
    out: List[Rule] = []

    def add(hosts: List[str], backend: Dict[str, Any]) -> None:
        service = backend.get("service") or {}
        name = service.get("name") or backend.get("serviceName")
        port = (service.get("port") or {}).get("number") or backend.get("servicePort")
        if name:
            out.append((hosts, namespace, str(name), _int(port)))

    for rule in spec.get("rules") or []:
        host = str(rule.get("host") or "*")
        for path in (rule.get("http") or {}).get("paths") or []:
            where = str(path.get("path") or "").rstrip("/")
            add([host + where], path.get("backend") or {})
    add(["*"], spec.get("defaultBackend") or spec.get("backend") or {})
    return out


def _httproute_rules(obj: Dict[str, Any]) -> List[Rule]:
    namespace, _ = _meta(obj)
    spec = obj.get("spec") or {}
    hosts = [str(h) for h in spec.get("hostnames") or ["*"]]
    return [(hosts, str(ref.get("namespace") or namespace), str(ref["name"]), _int(ref.get("port")))
            for rule in spec.get("rules") or [] for ref in rule.get("backendRefs") or [] if ref.get("name")]


def _ingress(estate: Estate, obj: Dict[str, Any], rules: List[Rule],
             services: Dict[Tuple[str, str], List[Workload]]) -> None:
    namespace, name = _meta(obj)
    spec = obj.get("spec") or {}
    notes = (obj.get("metadata") or {}).get("annotations") or {}
    parents = [str(p.get("name")) for p in spec.get("parentRefs") or [] if p.get("name")]
    w = Workload(namespace, name, type="ingress", ports=[] if parents else [Port(None, 80)])
    if spec.get("tls") or "443" in str(notes.get("alb.ingress.kubernetes.io/listen-ports")):
        w.ports = [Port(None, 443)]
    w.attrs["ingress_class"] = str(spec.get("ingressClassName") or ", ".join(parents)
                                   or notes.get("kubernetes.io/ingress.class") or "")
    if notes.get("alb.ingress.kubernetes.io/scheme"):
        w.attrs["scheme"] = str(notes["alb.ingress.kubernetes.io/scheme"])
    w.attrs = {k: v for k, v in w.attrs.items() if v}
    grouped: Dict[Tuple[str, str, Optional[int]], Route] = {}
    for hosts, ns, service, port in rules:
        # Through the service's full name, which only its workloads carry.
        known = services.get((ns, service))
        target = f"{service}.{ns}.svc" if known else service if ns == namespace else f"{service}.{ns}.svc"
        if known == []:
            estate.warnings.append(f"service {ns}/{service} selects no workload here")
            target = f"{service}.{ns}.svc"
        route = grouped.setdefault((ns, service, port), Route([], target, port, service))
        route.hosts.extend(h for h in hosts if h not in route.hosts)
    w.routes = list(grouped.values())
    estate.add(w)
