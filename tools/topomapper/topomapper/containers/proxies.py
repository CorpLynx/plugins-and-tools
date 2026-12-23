"""Which hostname a reverse proxy sends where, read from its configuration.

Pure functions from text to `Route`s; finding the files is the caller's job.
They read what these programs actually load rather than looking for known
layouts: nginx includes are followed from `nginx.conf`, so Nginx Proxy
Manager, SWAG and hand-written configs all work, and a file left behind in
an unused folder isn't mistaken for a live site.
"""

from __future__ import annotations

import fnmatch
import posixpath
import re
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from .estate import Route

# Image name (last path component, or one before it) -> proxy kind.
_KINDS = (("nginx-proxy-manager", "nginx"), ("nginxproxymanager", "nginx"), ("openresty", "nginx"),
          ("swag", "nginx"), ("nginx-proxy", "nginx"), ("nginx", "nginx"), ("caddy", "caddy"),
          ("traefik", "traefik"), ("cloudflared", "cloudflared"))
# Where each kind keeps its configuration inside the container.
CONFIG_DIRS = {"nginx": ("/etc/nginx", "/data/nginx", "/config/nginx", "/usr/local/openresty/nginx/conf"),
               "caddy": ("/etc/caddy", "/config/caddy"),
               "traefik": ("/etc/traefik", "/traefik.yml", "/traefik.yaml", "/config"),
               "cloudflared": ("/etc/cloudflared", "/home/nonroot/.cloudflared")}
CONFIG_NAMES = {"nginx": ("*.conf", "*/sites-enabled/*"), "caddy": ("Caddyfile", "*.caddy", "*.caddyfile"),
                "traefik": ("*.yml", "*.yaml"), "cloudflared": ("*.yml", "*.yaml")}
MAX_INCLUDES = 5000


def proxy_kind(image: str) -> str:
    """Which reverse proxy an image is, or "". Exporters and other helpers
    that merely mention one in their name are not."""
    path = re.sub(r"(@.*|:[^:/]*)$", "", image.lower())
    name = path.rsplit("/", 1)[-1]
    if re.search(r"exporter|prometheus|certbot|ui\b", name):
        return ""
    for word, kind in _KINDS:
        if name == word or name.startswith(word + "-") or name.endswith("-" + word):
            return kind
    if "nginxinc/" in path or "/nginx/" in path:
        return "nginx"
    return ""


def is_config(kind: str, path: str) -> bool:
    name = path.rsplit("/", 1)[-1]
    return any(fnmatch.fnmatch(path if "/" in pattern else name, pattern)
               for pattern in CONFIG_NAMES.get(kind, ()))


def routes(kind: str, files: Dict[str, str]) -> List[Route]:
    """Every route in a proxy's configuration files (`{path: text}`)."""
    if kind == "nginx":
        found = nginx(files)
    elif kind == "caddy":
        found = [r for path in sorted(files) for r in caddy(files[path])]
    elif kind in ("traefik", "cloudflared"):
        from .yamlish import load_all
        parse = traefik_file if kind == "traefik" else cloudflared
        found = [r for path in sorted(files) for doc in load_all(files[path], path) for r in parse(doc)]
    else:
        found = []
    return merge(found)


def merge(found: Iterable[Route]) -> List[Route]:
    """One route per destination, with every hostname that leads to it."""
    out: Dict[Tuple[str, Optional[int], str], Route] = {}
    for r in found:
        have = out.setdefault((r.target.lower(), r.port, r.via), Route([], r.target, r.port, r.via))
        have.hosts.extend(h for h in r.hosts if h not in have.hosts)
    return list(out.values())


def split_target(text: str) -> Optional[Tuple[str, Optional[int]]]:
    """("app", 8080) from `http://app:8080/path`, `app:8080` or `app`; None
    when it isn't an address (a socket, an unresolved variable)."""
    text = text.strip().strip("\"'")
    scheme = ""
    m = re.match(r"([a-z][a-z0-9+.-]*)://", text, re.I)
    if m:
        scheme, text = m.group(1).lower(), text[m.end():]
    if scheme == "unix" or text.startswith(("unix:", "unix/", "/")):
        return None
    m = re.match(r"(\[[0-9a-fA-F:.]+\]|[A-Za-z0-9_.-]+)(?::(\d+))?(?=$|[/?$;\s])", text)
    if not m:
        return None
    port = int(m.group(2)) if m.group(2) else {"https": 443, "http": 80}.get(scheme)
    return m.group(1), port


# -- nginx -----------------------------------------------------------------------

Directive = Tuple[str, List[str], Optional[list]]
_NGINX_TOKEN = re.compile(r"""\s+|\#[^\n]*|"((?:\\.|[^"\\])*)"|'((?:\\.|[^'\\])*)'|([{};])"""
                          r"""|((?:\$\{[^}]*\}|\\.|[^\s;{}"'\\])+)""", re.S)
_PASS = {"proxy_pass", "grpc_pass", "fastcgi_pass", "uwsgi_pass", "scgi_pass", "http2_pass"}


def _nginx_tree(text: str) -> List[Directive]:
    root: List[Directive] = []
    stack = [root]
    words: List[str] = []
    at = 0
    while at < len(text):
        m = _NGINX_TOKEN.match(text, at)
        if not m:
            at += 1
            continue
        at = m.end()
        mark = m.group(3)
        if mark is None:
            word = next((g for g in (m.group(1), m.group(2), m.group(4)) if g is not None), None)
            if word is not None:
                words.append(word)
        elif mark == "{":
            block: List[Directive] = []
            if words and words[0].endswith("_by_lua_block"):
                at = _skip_braces(text, at)
            else:
                stack[-1].append((words[0] if words else "", words[1:], block))
                stack.append(block)
            words = []
        else:
            if words:
                stack[-1].append((words[0], words[1:], None))
            words = []
            if mark == "}" and len(stack) > 1:
                stack.pop()
    return root


def _skip_braces(text: str, at: int) -> int:
    depth = 1
    while at < len(text) and depth:
        depth += {"{": 1, "}": -1}.get(text[at], 0)
        at += 1
    return at


def nginx(files: Dict[str, str]) -> List[Route]:
    trees = {path: _nginx_tree(text) for path, text in files.items()}
    budget = [MAX_INCLUDES]

    def expand(tree: List[Directive], base: str, seen: Tuple[str, ...]) -> List[Directive]:
        out: List[Directive] = []
        for name, args, block in tree:
            if name == "include" and args and block is None:
                pattern = args[0] if args[0].startswith("/") else posixpath.join(base, args[0])
                for path in sorted(p for p in trees if fnmatch.fnmatchcase(p, pattern)):
                    budget[0] -= 1
                    if path not in seen and budget[0] > 0:
                        used.add(path)
                        out.extend(expand(trees[path], base, seen + (path,)))
            else:
                out.append((name, args, None if block is None else expand(block, base, seen)))
        return out

    used: set = set()
    mains = [p for p in sorted(trees) if p.endswith("/nginx.conf")]
    full: List[Directive] = []
    for main in mains:
        full += expand(trees[main], posixpath.dirname(main), (main,))
    if not any(name in ("http", "stream") for name, _, _ in full):
        # Only part of the configuration (a mounted conf.d): read every file
        # no other file includes.
        expanded = {p: expand(trees[p], posixpath.dirname(p), (p,)) for p in sorted(trees)}
        full = [d for p in sorted(trees) if p not in used for d in expanded[p]]
    return _nginx_servers(full)


def _nginx_servers(tree: List[Directive]) -> List[Route]:
    upstreams: Dict[str, List[str]] = {}
    servers: List[list] = []

    def walk(nodes: List[Directive]) -> None:
        for name, args, block in nodes:
            if block is None:
                continue
            if name == "upstream" and args:
                upstreams[args[0].lower()] = [a[0] for n, a, _ in block if n == "server" and a]
            elif name == "server":
                servers.append(block)
            else:
                walk(block)

    walk(tree)
    out: List[Route] = []
    for block in servers:
        hosts = [h.lower() for n, a, _ in block if n == "server_name" for h in a if h not in ("_", "")]
        if not hosts:
            listens = sorted({m.group(1) for n, a, _ in block if n == "listen" and a
                              for m in [re.search(r"(?:^|:)(\d+)$", a[0])] if m}, key=int)
            hosts = [f":{p}" for p in listens]
        out.extend(_nginx_passes(block, hosts, "", {}, upstreams))
    return out


def _nginx_passes(block: List[Directive], hosts: List[str], path: str, variables: Dict[str, str],
                  upstreams: Dict[str, List[str]]) -> List[Route]:
    variables = dict(variables)
    for name, args, _ in block:
        if name == "set" and len(args) >= 2:
            variables[args[0].lstrip("$").strip("{}")] = _expand(args[1], variables)
    out = []
    for name, args, inner in block:
        if inner is not None:
            where = path
            if name == "location" and args and args[0] not in ("~", "~*"):
                where = args[-1].rstrip("/")
            out.extend(_nginx_passes(inner, hosts, where, variables, upstreams))
        elif name in _PASS and args:
            target = split_target(_expand(args[0], variables))
            if target is None:
                continue
            for server in upstreams.get(target[0].lower(), [""]):
                real = split_target(server) if server else target
                if real:
                    out.append(Route([h + path for h in hosts], real[0], real[1] or target[1]))
    return out


def _expand(text: str, variables: Dict[str, str]) -> str:
    return re.sub(r"\$\{?(\w+)\}?", lambda m: variables.get(m.group(1), m.group(0)), text)


# -- Caddy -----------------------------------------------------------------------

def _caddy_lines(text: str) -> List[List[str]]:
    lines = []
    for line in text.splitlines():
        words = re.findall(r'"((?:\\.|[^"\\])*)"|`([^`]*)`|(\S+)', line)
        out = []
        for quoted, raw, plain in words:
            if plain.startswith("#"):
                break
            out.append(quoted or raw or plain)
        if out:
            lines.append(out)
    return lines


def caddy(text: str) -> List[Route]:
    """Site blocks, snippets and nested `handle`/`route` blocks. A Caddyfile
    with one site may leave the braces out."""
    lines = _caddy_lines(text)
    snippets: Dict[str, List[List[str]]] = {}
    sites: List[Tuple[List[str], List[List[str]]]] = []
    i = 0
    while i < len(lines):
        header = list(lines[i])
        while header[-1].endswith(",") and header[-1] != "{" and i + 1 < len(lines):
            i += 1
            header += lines[i]
        if header[-1] != "{":
            sites.append((header, lines[i + 1:]))
            break
        body, i = _caddy_block(lines, i + 1)
        header = header[:-1]
        if len(header) == 1 and header[0].startswith("(") and header[0].endswith(")"):
            snippets[header[0][1:-1]] = body
        elif header:
            sites.append((header, body))
    out: List[Route] = []
    for header, body in sites:
        hosts = [_caddy_host(a) for word in header for a in word.split(",") if a]
        out.extend(_caddy_routes(body, hosts, "", snippets, 0))
    return out


def _caddy_block(lines: List[List[str]], at: int) -> Tuple[List[List[str]], int]:
    depth, body = 1, []
    while at < len(lines):
        line = lines[at]
        if line == ["}"]:
            depth -= 1
            if not depth:
                return body, at + 1
        elif line[-1] == "{":
            depth += 1
        body.append(line)
        at += 1
    return body, at


def _caddy_host(address: str) -> str:
    return re.sub(r"^[a-z]+://", "", address).rstrip("/")


def _caddy_routes(body: List[List[str]], hosts: List[str], path: str,
                  snippets: Dict[str, List[List[str]]], depth: int) -> List[Route]:
    matchers = {l[0]: (l[1], l[2:]) for l in body if l[0].startswith("@") and len(l) > 2}
    out: List[Route] = []
    i = 0
    while i < len(body):
        line = body[i]
        inner: List[List[str]] = []
        if line[-1] == "{":
            inner, i = _caddy_block(body, i + 1)
            line = line[:-1]
        else:
            i += 1
        if not line or depth > 20:
            continue
        name, args = line[0], line[1:]
        at_hosts, at_path = hosts, path
        if args and args[0].startswith("@"):
            matcher, values = matchers.get(args[0], ("", []))
            if matcher == "host":
                at_hosts = list(values)
            elif matcher == "path" and values:
                at_path = values[0].rstrip("*").rstrip("/")
            args = args[1:]
        elif args and args[0].startswith("/"):
            at_path, args = path + args[0].rstrip("*").rstrip("/"), args[1:]
        elif args and args[0] == "*":
            args = args[1:]
        if name == "import" and args and args[0] in snippets:
            out.extend(_caddy_routes(snippets[args[0]], hosts, path, snippets, depth + 1))
        elif name in ("reverse_proxy", "php_fastcgi"):
            for upstream in args + [w for l in inner if l[0] == "to" for w in l[1:]]:
                target = split_target(upstream)
                if target:
                    out.append(Route([h + at_path for h in at_hosts], *target))
        elif inner:
            out.extend(_caddy_routes(inner, at_hosts, at_path, snippets, depth + 1))
    return out


def caddy_labels(labels: Dict[str, str]) -> List[Route]:
    """caddy-docker-proxy: `caddy: host` and `caddy.reverse_proxy: ...`,
    with `caddy_1...` for more sites. The target is the labelled container."""
    out = []
    for key, value in sorted(labels.items()):
        if re.fullmatch(r"caddy(_\d+)?", key) and any(
                k.startswith(key + ".") and "reverse_proxy" in k for k in labels):
            out.append(Route([_caddy_host(h) for h in re.split(r"[,\s]+", value) if h], ""))
    return out


# -- Traefik and cloudflared -------------------------------------------------------

def _rule_hosts(rule: str) -> List[str]:
    hosts = [h for m in re.finditer(r"Host(?:SNI)?\(([^)]*)\)", rule)
             for h in re.findall(r"[`'\"]([^`'\"]+)[`'\"]", m.group(1)) if h != "*"]
    path = re.search(r"Path(?:Prefix)?\(\s*[`'\"]([^`'\"]+)", rule)
    suffix = path.group(1).rstrip("/") if path else ""
    return [h + suffix for h in hosts] or ([suffix] if suffix else [])


def traefik_labels(labels: Dict[str, str]) -> List[Route]:
    lower = {k.lower(): v for k, v in labels.items()}
    if str(lower.get("traefik.enable", "true")).lower() == "false":
        return []
    ports = {m.group(1): v for k, v in lower.items() for m in
             [re.fullmatch(r"traefik\.(?:http|tcp)\.services\.([^.]+)\.loadbalancer\.server\.port", k)] if m}
    out = []
    for key, rule in sorted(lower.items()):
        m = re.fullmatch(r"traefik\.(http|tcp)\.routers\.([^.]+)\.rule", key)
        if not m:
            continue
        service = lower.get(f"traefik.{m.group(1)}.routers.{m.group(2)}.service", "")
        if service.endswith("@internal"):
            continue
        port = ports.get(service) or (next(iter(ports.values())) if len(ports) == 1 else None)
        out.append(Route(_rule_hosts(rule), "", int(port) if str(port or "").isdigit() else None))
    return merge(out)


def traefik_file(doc: Any) -> List[Route]:
    """Traefik's file provider: `http.routers` and `http.services`."""
    out = []
    for section in ("http", "tcp"):
        part = doc.get(section) if isinstance(doc, dict) else None
        if not isinstance(part, dict):
            continue
        services = part.get("services") or {}
        for router in (part.get("routers") or {}).values():
            if not isinstance(router, dict):
                continue
            service = services.get(str(router.get("service") or "").split("@")[0]) or {}
            servers = ((service.get("loadBalancer") or {}).get("servers") or [])
            for server in servers:
                target = split_target(str(server.get("url") or server.get("address") or ""))
                if target:
                    out.append(Route(_rule_hosts(str(router.get("rule") or "")), *target))
    return out


def cloudflared(doc: Any) -> List[Route]:
    rules = doc.get("ingress") if isinstance(doc, dict) else None
    out = []
    for rule in rules if isinstance(rules, list) else []:
        if not isinstance(rule, dict) or "://" not in str(rule.get("service") or ""):
            continue                     # http_status:404 and friends
        target = split_target(str(rule["service"]))
        if target:
            host = str(rule.get("hostname") or "") + str(rule.get("path") or "")
            out.append(Route([host] if host else [], *target))
    return out


def label_routes(labels: Dict[str, str]) -> List[Tuple[str, Route]]:
    return ([("traefik", r) for r in traefik_labels(labels)]
            + [("caddy", r) for r in caddy_labels(labels)])


_ENV_HOST = re.compile(r"(?:^|://|@|,)([A-Za-z0-9](?:[A-Za-z0-9_.-]*[A-Za-z0-9])?)(?=:\d+|/|,|$)")


def env_hosts(values: Sequence[str]) -> List[str]:
    """Things in environment values that could be hostnames: `db`, `db:5432`,
    `postgres://user:secret@db/app`. Callers keep only those that name a
    workload, and never the value itself."""
    out = set()
    for value in values:
        if len(value) <= 2000:
            out.update(m.group(1).lower() for m in _ENV_HOST.finditer(value))
    return sorted(out)
