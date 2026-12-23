"""Compose files: the architecture as designed, with nothing running.

Implements the parts of the compose specification that change the picture:
several files merged, `include`, `extends`, variable interpolation, short
and long syntax, and networks that are named, external or the implicit
default. Anything else in the file is ignored.

A project's networks are resolved to their real names, so two projects that
join the same external network are drawn joined. Reverse proxy
configuration bind-mounted from beside the compose file is read too, which
gives a design its hostnames.
"""

from __future__ import annotations

import os
import re
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from . import proxies
from .estate import Estate, Port, Workload, audience_of
from .yamlish import load_all

FILE_NAMES = ("compose.yaml", "compose.yml", "docker-compose.yaml", "docker-compose.yml",
              "podman-compose.yaml", "podman-compose.yml", "container-compose.yaml",
              "container-compose.yml")
MAX_CONFIG = 512 * 1024
MAX_DEPTH = 10
_APPEND = ("ports", "expose", "volumes", "tmpfs", "external_links")
_AS_DICT = ("environment", "labels", "depends_on", "networks")


def override_of(path: str) -> str:
    """`compose.override.yaml` beside `compose.yaml`, when there is one."""
    stem, _ = os.path.splitext(path)
    return next((c for c in (stem + ".override.yaml", stem + ".override.yml") if os.path.isfile(c)), "")


# -- reading -------------------------------------------------------------------

def _env_file(path: str) -> Dict[str, str]:
    out = {}
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                m = re.match(r"\s*(?:export\s+)?([A-Za-z_]\w*)\s*=\s*(.*?)\s*$", line)
                if m:
                    value = m.group(2)
                    quoted = re.fullmatch(r"(['\"])(.*)\1.*", value)
                    out[m.group(1)] = quoted.group(2) if quoted else re.sub(r"\s+#.*$", "", value)
    except OSError:
        pass
    return out


def interpolate(value: Any, env: Dict[str, str]) -> Any:
    """`$VAR`, `${VAR}`, `${VAR:-default}` and the rest. A variable that
    isn't set stays visible as `${VAR}` instead of silently vanishing."""
    if isinstance(value, dict):
        return {k: interpolate(v, env) for k, v in value.items()}
    if isinstance(value, list):
        return [interpolate(v, env) for v in value]
    if not isinstance(value, str) or "$" not in value:
        return value
    out, i = [], 0
    while i < len(value):
        if value[i] != "$":
            out.append(value[i])
            i += 1
        elif value.startswith("$$", i):
            out.append("$")
            i += 2
        elif value.startswith("${", i):
            depth, j = 1, i + 2
            while j < len(value) and depth:
                depth += {"{": 1, "}": -1}.get(value[j], 0)
                j += 1
            out.append(_variable(value[i + 2:j - 1], env) if not depth else value[i:j])
            i = j
        else:
            m = re.compile(r"\$([A-Za-z_]\w*)").match(value, i)
            out.append(env.get(m.group(1), m.group(0)) if m else "$")
            i = m.end() if m else i + 1
    return "".join(out)


def _variable(body: str, env: Dict[str, str]) -> str:
    m = re.match(r"([A-Za-z_]\w*)(?:(:?[-?+])(.*))?$", body, re.S)
    if not m:
        return "${" + body + "}"
    name, op, rest = m.group(1), m.group(2) or "", m.group(3) or ""
    value = env.get(name)
    present = value is not None and (value != "" or not op.startswith(":"))
    if op.endswith("-") and not present:
        return interpolate(rest, env)
    if op.endswith("+"):
        return interpolate(rest, env) if present else ""
    return value if value is not None else "${" + name + "}"


def _listing(value: Any, sep: str = "=") -> Dict[str, Any]:
    """`["A=1", "B"]` or `{"A": 1}` as a dict."""
    if isinstance(value, dict):
        return dict(value)
    out: Dict[str, Any] = {}
    for item in value if isinstance(value, list) else [value] if value else []:
        key, _, rest = str(item).partition(sep)
        out[key] = rest or None
    return out


def _merge_service(base: Dict[str, Any], over: Dict[str, Any]) -> Dict[str, Any]:
    out = dict(base)
    for key, value in over.items():
        old = out.get(key)
        if old is None:
            out[key] = value
        elif key in _AS_DICT:
            out[key] = {**_listing(old), **_listing(value)}
        elif key in _APPEND and isinstance(old, list) and isinstance(value, list):
            out[key] = old + [v for v in value if v not in old]
        elif isinstance(old, dict) and isinstance(value, dict):
            out[key] = _merge_service(old, value)
        else:
            out[key] = value
    return out


def merge_documents(docs: Iterable[Dict[str, Any]]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for doc in docs:
        for key, value in doc.items():
            if key == "services" and isinstance(value, dict):
                services = out.setdefault("services", {})
                for name, service in value.items():
                    services[name] = _merge_service(services.get(name) or {}, service or {})
            elif key in ("networks", "volumes") and isinstance(value, dict):
                section = out.setdefault(key, {})
                for name, spec in value.items():
                    section[name] = {**(section.get(name) or {}), **(spec or {})}
            else:
                out[key] = value
    return out


def _read(path: str, env: Dict[str, str]) -> Dict[str, Any]:
    with open(path, encoding="utf-8") as f:
        docs = [d for d in load_all(f.read(), path) if isinstance(d, dict)]
    return interpolate(merge_documents(docs), env)


def _extended(service: Dict[str, Any], services: Dict[str, Any], folder: str, env: Dict[str, str],
              depth: int = 0) -> Dict[str, Any]:
    ref = service.get("extends")
    if not ref or depth > MAX_DEPTH:
        return service
    ref = {"service": ref} if isinstance(ref, str) else ref
    if ref.get("file"):
        path = os.path.join(folder, str(ref["file"]))
        services, folder = _read(path, env).get("services") or {}, os.path.dirname(path)
    base = _extended(services.get(ref.get("service")) or {}, services, folder, env, depth + 1)
    # The specification leaves these out of what is inherited.
    base = {k: v for k, v in base.items() if k not in ("depends_on", "links", "volumes_from")}
    return _merge_service(base, {k: v for k, v in service.items() if k != "extends"})


def load_project(paths: Sequence[str], depth: int = 0) -> Tuple[Dict[str, Any], str, Dict[str, str]]:
    """(merged document, project folder, variables) of one project's files."""
    folder = os.path.dirname(os.path.abspath(paths[0]))
    env = {**_env_file(os.path.join(folder, ".env")), **os.environ}
    docs = []
    for path in paths:
        doc = _read(path, env)
        for service in (doc.get("services") or {}).values():
            _absolute_binds(service, folder)
        for item in _aslist(doc.get("include")) if depth < MAX_DEPTH else []:
            included = _aslist(item.get("path") if isinstance(item, dict) else item)
            if included:
                sub, _, _ = load_project([os.path.join(folder, str(p)) for p in included], depth + 1)
                docs.append({k: v for k, v in sub.items() if k in ("services", "networks", "volumes")})
        docs.append(doc)
    merged = merge_documents(docs)
    services = merged.get("services") or {}
    merged["services"] = {n: _extended(s or {}, services, folder, env) for n, s in services.items()}
    return merged, folder, env


def _aslist(value: Any) -> List[Any]:
    return value if isinstance(value, list) else [value] if value else []


def _absolute_binds(service: Any, folder: str) -> None:
    """Resolve `./x:/y` against the file it is written in, before merging."""
    if not isinstance(service, dict) or not isinstance(service.get("volumes"), list):
        return
    service["volumes"] = [
        os.path.normpath(os.path.join(folder, v.split(":", 1)[0])) + ":" + v.split(":", 1)[1]
        if isinstance(v, str) and v.startswith(".") and ":" in v else v for v in service["volumes"]]


# -- to an estate --------------------------------------------------------------

def project_name(doc: Dict[str, Any], folder: str, env: Dict[str, str]) -> str:
    name = str(doc.get("name") or env.get("COMPOSE_PROJECT_NAME") or os.path.basename(folder))
    return re.sub(r"[^a-z0-9_-]", "", name.lower()).lstrip("_-") or "project"


def add_project(estate: Estate, doc: Dict[str, Any], folder: str = "", env: Optional[Dict[str, str]] = None,
                env_links: bool = False) -> None:
    project = project_name(doc, folder, env or {})
    if any(group == project for group, _ in estate.workloads):
        # Two folders called `deploy`: tell them apart by what holds them.
        parent = os.path.basename(os.path.dirname(folder)) if folder else ""
        base = project = f"{parent}-{project}" if parent else project
        n = 2
        while any(group == project for group, _ in estate.workloads):
            project, n = f"{base}-{n}", n + 1
    networks = doc.get("networks") if isinstance(doc.get("networks"), dict) else {}
    real: Dict[str, str] = {}

    def real_name(key: str) -> str:
        if key not in real:
            spec = networks.get(key) or {}
            external = spec.get("external")
            named = spec.get("name") or (external.get("name") if isinstance(external, dict) else None)
            is_external = external not in (None, "false", "False", False)
            real[key] = str(named or (key if is_external else f"{project}_{key}"))
            net = estate.network(real[key])
            pools = (spec.get("ipam") or {}).get("config") or []
            net.subnets = net.subnets or [str(p["subnet"]) for p in pools if isinstance(p, dict) and p.get("subnet")]
            net.driver = net.driver or str(spec.get("driver") or "")
            net.internal = net.internal or _true(spec.get("internal"))
        return real[key]

    for name, service in (doc.get("services") or {}).items():
        if isinstance(service, dict):
            estate.add(_service(project, str(name), service, real_name, folder, estate, env_links))
    for key in networks:
        real_name(str(key))
    services = {w.name: w for w in estate.workloads.values() if w.group == project}
    for w in services.values():
        owner = services.get(w.network_mode[10:]) if w.network_mode.startswith("container:") else None
        if owner is not None:
            w.networks = {net: [] for net in owner.networks}


def _true(value: Any) -> bool:
    return str(value).lower() in ("true", "yes", "on", "1")


def _number(value: Any, default: int) -> int:
    return int(value) if str(value).isdigit() else default


def _service(project: str, name: str, s: Dict[str, Any], real_name, folder: str, estate: Estate,
             env_links: bool) -> Workload:
    build = s.get("build")
    image = str(s.get("image") or "")
    container = str(s.get("container_name") or "")
    w = Workload(project, name, label=container or name, type="service", image=image,
                 containers=[container] if container else [f"{project}-{name}-1"],
                 replicas=_number((s.get("deploy") or {}).get("replicas", s.get("scale")), 1),
                 privileged=_true(s.get("privileged")), proxy=proxies.proxy_kind(image))
    w.aliases = {name}
    if build and not image:
        w.attrs["built_from"] = "Dockerfile"
    if s.get("profiles"):
        w.attrs["profiles"] = [str(p) for p in _aslist(s["profiles"])]

    mode = str(s.get("network_mode") or "")
    if mode.startswith("service:"):
        w.network_mode = "container:" + mode[8:]
    elif mode in ("host", "none") or mode.startswith("container:"):
        w.network_mode = mode
    elif mode:
        w.networks[mode] = []            # joins an existing network by its real name
    else:
        joined = _listing(s.get("networks")) or {"default": None}
        for key, spec in joined.items():
            spec = spec if isinstance(spec, dict) else {}
            w.networks[real_name(str(key))] = [str(a) for a in (spec.get("ipv4_address"),
                                                                spec.get("ipv6_address")) if a]
            w.aliases |= {str(a) for a in _aslist(spec.get("aliases"))}
    w.ports = [p for item in _aslist(s.get("ports")) for p in parse_port(item)]
    if w.network_mode == "host":
        w.ports = []
    w.mounts = [m for m in (_volume(v) for v in _aslist(s.get("volumes"))) if m]
    w.depends = [(str(d), "compose") for d in _listing(s.get("depends_on"))]
    w.depends += [(str(l).split(":")[0], "compose") for l in _aslist(s.get("links"))]
    labels = {str(k): str(v or "") for k, v in _listing(s.get("labels")).items()}
    labels.update({str(k): str(v or "") for k, v in
                   _listing((s.get("deploy") or {}).get("labels")).items()})
    w.exposed = proxies.label_routes(labels)
    if env_links:
        values = [str(v) for v in _listing(s.get("environment")).values() if v is not None]
        for item in _aslist(s.get("env_file")):
            path = item.get("path") if isinstance(item, dict) else item
            values += _env_file(os.path.join(folder, str(path))).values()
        w.env_hosts = set(proxies.env_hosts(values))
    if w.proxy:
        _proxy_routes(w, estate)
        command = " ".join(str(c) for c in _aslist(s.get("command")))
        if w.proxy == "caddy" and "reverse-proxy" in command:
            hosts = re.findall(r"--from[= ](\S+)", command)
            for to in re.findall(r"--to[= ](\S+)", command):
                target = proxies.split_target(to)
                if target:
                    w.routes.append(proxies.Route(hosts, *target))
    return w


def _proxy_routes(w: Workload, estate: Estate) -> None:
    """Configuration mounted from the project folder, at the paths the
    container will see it."""
    files: Dict[str, str] = {}
    for m in w.mounts:
        source, target = str(m.get("host_path") or ""), str(m.get("container_path") or "")
        if not os.path.isabs(source) or not target.startswith(proxies.CONFIG_DIRS[w.proxy]):
            continue
        found = [(source, target)] if os.path.isfile(source) else [
            (os.path.join(base, f), target.rstrip("/") + "/" + os.path.relpath(os.path.join(base, f), source))
            for base, _, names in os.walk(source) for f in sorted(names)][:500]
        for path, inside in found:
            if proxies.is_config(w.proxy, inside) and os.path.getsize(path) <= MAX_CONFIG:
                with open(path, encoding="utf-8", errors="replace") as f:
                    files[inside] = f.read()
    try:
        w.routes = proxies.routes(w.proxy, files)
    except (RuntimeError, ValueError) as e:
        estate.warnings.append(f"{w.label}: {e}")


def _range(text: str) -> List[int]:
    first, _, last = text.partition("-")
    if not first.isdigit() or (last and not last.isdigit()):
        return []
    a, b = int(first), int(last or first)
    return list(range(a, b + 1)) if a <= b <= 65535 else []


def parse_port(item: Any) -> List[Port]:
    """`"8080:80"`, `"127.0.0.1:53:53/udp"`, `"3000-3005:3000-3005"`, or the
    long form. A port with no host side gets a random one, so it isn't
    counted as published."""
    if isinstance(item, dict):
        inside, outside = _range(str(item.get("target") or "")), _range(str(item.get("published") or ""))
        ip, proto = str(item.get("host_ip") or ""), str(item.get("protocol") or "tcp")
    else:
        text, _, proto = str(item).partition("/")
        m = re.fullmatch(r"(?:(\[[^\]]*\]|[^:\[\]]*):)?(?:([\d-]*):)?([\d-]+)", text)
        if not m:
            return []
        ip, out, inner = m.group(1) or "", m.group(2), m.group(3)
        if out is None and re.fullmatch(r"\d+(-\d+)?", ip):
            ip, out = "", ip
        inside, outside, proto = _range(inner), _range(out or ""), proto or "tcp"
    ip = ip.strip("[]")
    ip = "" if ip in ("0.0.0.0", "::", "*") or "$" in ip else ip
    if not outside:
        return []
    if len(inside) == 1:
        inside = inside * len(outside)
    return [Port(i, o, proto, ip, audience_of(ip)) for i, o in zip(inside, outside)]


def _volume(item: Any) -> Dict[str, Any]:
    if isinstance(item, dict):
        kind, source, target = str(item.get("type") or "volume"), item.get("source"), item.get("target")
        read_only = _true(item.get("read_only"))
    else:
        parts = str(item).split(":")
        source, target = (parts[0], parts[1]) if len(parts) > 1 else (None, parts[0])
        kind = "bind" if source and re.match(r"[./~$]", source) else "volume"
        read_only = len(parts) > 2 and "ro" in parts[2].split(",")
    out = {"type": kind, "container_path": target,
           "volume" if kind == "volume" else "host_path": source, "read_only": read_only or None}
    return {k: v for k, v in out.items() if v not in (None, "")}
