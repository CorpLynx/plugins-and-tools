"""A live Podman or Docker host, on this machine or over SSH.

Everything runs as one or two small shell scripts, so a remote host needs
nothing installed but the engine, and each run is two connections at most.
The scripts only read: `ps`, `inspect`, `network inspect`, listening ports,
`tailscale serve status`, and `find` + `cat` of reverse proxy configuration
inside the containers that are one.

What leaves the host is chosen there. A full `inspect` includes environment
variables and every label, which is where passwords and tokens live, so the
template names the fields it wants. Environment variables are only read
with `--env-links`, and then only the names of other workloads found in
them are kept.

Saved `podman inspect` / `docker inspect` output goes through the same
parser, for a host that can't be reached.
"""

from __future__ import annotations

import json
import re
import secrets
import shlex
import subprocess
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple

from . import proxies
from .estate import HOST_ONLY, INTERNET, TAILNET, Estate, Port, Workload, audience_of

ENGINES = ("auto", "podman", "docker", "sudo podman", "sudo docker")
LABEL_ROOTS = ("com", "io", "traefik", "caddy", "caddy_0", "caddy_1", "caddy_2", "caddy_3", "caddy_4")
PATHS = "/opt/homebrew/bin:/opt/podman/bin:/usr/local/bin:/snap/bin:/usr/sbin:/sbin"
TIMEOUT = 120

Runner = Callable[[str], str]            # shell script -> stdout


class Shell:
    """Runs a script with `sh`, here or on `user@host` through ssh."""

    def __init__(self, destination: str = "", timeout: int = TIMEOUT):
        port = ""
        m = re.fullmatch(r"(.+?):(\d+)", destination)
        if m and destination.count(":") == 1:
            destination, port = m.groups()
        if destination.startswith("-") or re.search(r"[\s;|&$`<>\\'\"]", destination):
            raise ValueError(f"not an SSH destination: {destination!r}")
        self.destination, self.timeout = destination, timeout
        self.argv = ["sh", "-s"]
        if destination:
            self.argv = ["ssh", "-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10",
                         *(["-p", port] if port else []), "--", destination, "sh -s"]

    def __call__(self, script: str) -> str:
        where = self.destination or "this machine"
        try:
            done = subprocess.run(self.argv, input=script.encode(), stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, timeout=self.timeout)
        except FileNotFoundError:
            raise RuntimeError(f"{self.argv[0]} is not installed") from None
        except subprocess.TimeoutExpired:
            raise RuntimeError(f"{where}: no answer within {self.timeout} seconds") from None
        if self.destination and done.returncode == 255:
            reason = done.stderr.decode(errors="replace").strip().splitlines()
            raise RuntimeError(f"cannot connect to {where} over SSH: {reason[-1] if reason else 'failed'}")
        return done.stdout.decode(errors="replace")


# -- the scripts -----------------------------------------------------------------

def _template(env: bool) -> str:
    roots = " ".join(json.dumps(r) for r in LABEL_ROOTS)
    labels = ('{{range $k, $v := .Config.Labels}}{{if eq (index (split $k ".") 0) ' + roots
              + '}}{{json $k}}:{{json $v}},{{end}}{{end}}"":""')
    return ('{"Id":{{json .ID}},"Name":{{json .Name}},"Config":{"Image":{{json .Config.Image}},'
            '"Labels":{ ' + labels + ' }' + (',"Env":{{json .Config.Env}}' if env else "") + '},'
            '"State":{"Status":{{json .State.Status}},"Health":{"Status":'
            '{{with .State.Health}}{{json .Status}}{{else}}""{{end}}}},'
            '"HostConfig":{"NetworkMode":{{json .HostConfig.NetworkMode}},'
            '"Privileged":{{json .HostConfig.Privileged}}},"Mounts":{{json .Mounts}},'
            '"NetworkSettings":{"Ports":{{json .NetworkSettings.Ports}},'
            '"Networks":{{json .NetworkSettings.Networks}}}PODMAN}')


_PODMAN = ',"Pod":{{json .Pod}},"Dependencies":{{json .Dependencies}}'


def collect_script(engine: str, env: bool, mark: str) -> str:
    if engine not in ENGINES:
        raise ValueError(f"unknown engine {engine!r} (expected one of {', '.join(ENGINES)})")
    template = _template(env)
    if engine == "auto":
        choose = ('E=; for e in podman docker; do if command -v $e >/dev/null 2>&1 && '
                  '$e ps >/dev/null 2>&1; then E=$e; break; fi; done\n'
                  'if [ -z "$E" ]; then for e in podman docker; do command -v $e >/dev/null 2>&1 && '
                  '{ echo "$e: $($e ps 2>&1 | tail -n 1)"; }; done; exit 0; fi\n')
    else:
        words = engine.split()
        choose = f'E="{"sudo -n " if words[0] == "sudo" else ""}{words[-1]}"\nout=$($E ps 2>&1 >/dev/null) || echo "$out" | tail -n 1\n'
    return f'''PATH="$PATH:{PATHS}"; export PATH
say() {{ echo "{mark} $1"; }}
say problem
{choose}say engine
echo "$E"
$E --version 2>/dev/null
say containers
P=; case "$E" in *podman) P={shlex.quote(_PODMAN)};; esac
T=$(printf %s {shlex.quote(template)} | awk -v p="$P" '{{ i = index($0, "PODMAN}}"); print substr($0, 1, i - 1) p "}}" }}')
$E ps -aq | while read -r c; do $E inspect --type container --format "$T" "$c" 2>&1; done
say networks
for n in $($E network ls -q 2>/dev/null); do $E network inspect "$n" 2>/dev/null; echo "{mark} networks"; done
say pods
case "$E" in *podman) $E pod ps --format '{{{{.Id}}}} {{{{.Name}}}}' 2>/dev/null;; esac
say hostname
hostname 2>/dev/null || uname -n
say addresses
ip -o addr 2>/dev/null || ifconfig 2>/dev/null
say listening
ss -ltnH 2>/dev/null || netstat -an 2>/dev/null | grep LISTEN
say tailscale
TS=$(command -v tailscale || echo /Applications/Tailscale.app/Contents/MacOS/Tailscale)
[ -x "$TS" ] && "$TS" serve status --json 2>/dev/null
say end
'''


def config_script(engine: str, wanted: Sequence[Tuple[str, str]], mark: str) -> str:
    """Read the configuration files of `(container, proxy kind)` pairs.
    Only files with a configuration file's name are read, so private keys
    kept beside them stay where they are."""
    lines = [f'PATH="$PATH:{PATHS}"; export PATH']
    prefix = "sudo -n " if engine.startswith("sudo ") else ""
    binary = prefix + engine.split()[-1]
    for container, kind in wanted:
        names = " -o ".join(f"-{'path' if '/' in n else 'name'} {shlex.quote(n)}"
                            for n in proxies.CONFIG_NAMES[kind])
        inner = (f"find -L {' '.join(proxies.CONFIG_DIRS[kind])} -type f \\( {names} \\) -size -512k "
                 f"2>/dev/null | head -n 500 | while read -r f; do echo \"{mark} file $f\"; cat \"$f\"; echo; done")
        lines.append(f"echo {shlex.quote(f'{mark} proxy {container}')}")
        lines.append(f"{binary} exec {shlex.quote(container)} sh -c {shlex.quote(inner)} "
                     f"</dev/null 2>/dev/null || echo {shlex.quote(mark + ' unreadable')}")
    return "\n".join(lines) + "\n"


def _sections(text: str, mark: str) -> List[Tuple[str, str]]:
    out: List[Tuple[str, List[str]]] = []
    for line in text.splitlines():
        if line.startswith(mark + " "):
            out.append((line[len(mark) + 1:].strip(), []))
        elif out:
            out[-1][1].append(line)
    return [(name, "\n".join(lines)) for name, lines in out]


def collect(run: Runner, *, name: str = "", engine: str = "auto", env_links: bool = False,
            proxy_config: bool = True, where: str = "this machine") -> Estate:
    mark = "@@" + secrets.token_hex(8)
    parts: Dict[str, List[str]] = {}
    for section, body in _sections(run(collect_script(engine, env_links, mark)), mark):
        parts.setdefault(section, []).append(body)

    def one(section: str) -> str:
        return "\n".join(parts.get(section, [])).strip()

    if not one("engine") or "end" not in parts:
        raise RuntimeError(f"{where}: no working Podman or Docker"
                           + (f" ({one('problem')})" if one("problem") else ""))
    found, version = (one("engine").splitlines() + [""])[:2]
    if one("problem"):
        raise RuntimeError(f"{where}: {found}: {one('problem')}")
    warnings: List[str] = []
    containers = []
    for line in one("containers").splitlines():
        try:
            containers.append(json.loads(line))
        except ValueError:
            warnings.append(f"a container could not be inspected: {line[:200]}")
    networks: List[Any] = []
    for body in parts.get("networks", []):
        try:
            data = json.loads(body) if body.strip() else []
            networks += data if isinstance(data, list) else [data]
        except ValueError:
            warnings.append("a network could not be inspected")
    hostname = one("hostname").splitlines()[0].strip() if one("hostname") else ""
    estate = parse(containers, networks, name=name or hostname.split(".")[0] or where,
                   pods=dict(l.split(None, 1) for l in one("pods").splitlines() if " " in l),
                   fronts=tailscale_fronts(one("tailscale")))
    estate.attrs.update(engine=found.split()[-1],
                        engine_version=(re.findall(r"\d+(?:\.\d+)+", version) or [""])[0])
    estate.warnings += warnings
    estate.hostnames = {h.lower() for h in (hostname,) if h}
    estate.addresses = host_addresses(one("addresses"))
    estate.listening = listening_ports(one("listening")) or None

    wanted = [(w.containers[0], w.proxy) for w in estate.workloads.values()
              if w.proxy and w.status == "running" and w.containers]
    if proxy_config and wanted:
        _read_proxies(run, estate, found, wanted)
    return estate


def _read_proxies(run: Runner, estate: Estate, engine: str, wanted: List[Tuple[str, str]]) -> None:
    mark = "@@" + secrets.token_hex(8)
    by_container = {w.containers[0]: w for w in estate.workloads.values() if w.containers}
    files: Dict[str, Dict[str, str]] = {c: {} for c, _ in wanted}
    current = ""
    for section, body in _sections(run(config_script(engine, wanted, mark)), mark):
        what, _, rest = section.partition(" ")
        if what == "proxy":
            current = rest
        elif what == "file" and current in files:
            files[current][rest] = body
        elif what == "unreadable":
            estate.warnings.append(f"could not read the {by_container[current].proxy} configuration in "
                                   f"{current}, so its routes are missing")
    for container, kind in wanted:
        w = by_container[container]
        try:
            w.routes = proxies.routes(kind, files[container])
        except (RuntimeError, ValueError) as e:
            estate.warnings.append(f"{container}: {e}")


# -- parsing -------------------------------------------------------------------

def parse(containers: Sequence[Dict[str, Any]], networks: Sequence[Dict[str, Any]] = (), *, name: str,
          pods: Optional[Dict[str, str]] = None, fronts: Optional[Dict[int, List[Tuple[str, int]]]] = None
          ) -> Estate:
    """`inspect` output (whole, or the subset the script asks for)."""
    estate = Estate(name, "engine")
    for net in networks:
        n = estate.network(str(net.get("Name") or net.get("name") or ""))
        pools = net.get("subnets") or (net.get("IPAM") or {}).get("Config") or []
        n.subnets = [str(p.get("subnet") or p.get("Subnet")) for p in pools
                     if p.get("subnet") or p.get("Subnet")]
        n.driver = str(net.get("Driver") or net.get("driver") or "")
        n.internal = bool(net.get("Internal") or net.get("internal"))
    for name_ in ("host", "none", ""):   # Docker lists these; they aren't networks to draw
        estate.networks.pop(name_, None)
    by_id = {str(c.get("Id") or ""): str(c.get("Name") or "").lstrip("/") for c in containers}
    for c in containers:
        estate.add(_workload(c, by_id, pods or {}, fronts or {}))
    # A container using another's network is on whatever that one is on.
    for w in estate.workloads.values():
        if w.network_mode.startswith("container:"):
            owner = next((o for o in estate.workloads.values()
                          if w.network_mode[10:].lower() in o.names()), None)
            if owner is not None and owner is not w:
                w.networks = {net: [] for net in owner.networks}
                w.ports = []
    return estate


def _workload(c: Dict[str, Any], by_id: Dict[str, str], pods: Dict[str, str],
              fronts: Dict[int, List[Tuple[str, int]]]) -> Workload:
    config, state = c.get("Config") or {}, c.get("State") or {}
    host, settings = c.get("HostConfig") or {}, c.get("NetworkSettings") or {}
    labels = {str(k): str(v) for k, v in (config.get("Labels") or {}).items() if k}
    cid, container = str(c.get("Id") or ""), str(c.get("Name") or "").lstrip("/")
    group, service = _grouping(labels)
    if not group and c.get("Pod"):
        pod = str(c["Pod"])
        group = next((n for i, n in pods.items() if pod.startswith(i) or i.startswith(pod)), pod[:12])
    name = service or container
    image = str(c.get("ImageName") or config.get("Image") or "")
    w = Workload(group, name, image=image, containers=[container],
                 status=str(state.get("Status") or "").lower(),
                 health=str((state.get("Health") or {}).get("Status") or "").lower().replace("none", ""),
                 privileged=bool(host.get("Privileged")), proxy=proxies.proxy_kind(image))
    generated = re.fullmatch(rf"(?:{re.escape(group)}[-_.])?{re.escape(name)}(?:[-_.](?:\d+|[a-z0-9]{{25}}))*", container)
    w.label = name if generated else container
    w.aliases = {cid, cid[:12]} - {""}

    mode = str(host.get("NetworkMode") or "")
    if mode.startswith("container:"):
        ref = mode[10:]
        w.network_mode = "container:" + next((n for i, n in by_id.items() if i and i.startswith(ref)), ref)
    elif mode in ("host", "none"):
        w.network_mode = mode
    for net, info in (settings.get("Networks") or {}).items():
        if net in ("host", "none"):
            continue
        info = info or {}
        w.networks[net] = [a for a in (info.get("IPAddress"), info.get("GlobalIPv6Address")) if a]
        w.aliases |= {str(a) for a in [*(info.get("Aliases") or []), *(info.get("DNSNames") or [])]}
    w.ports = _ports(settings.get("Ports") or {}, fronts)
    w.mounts = [_mount(m) for m in c.get("Mounts") or []]
    w.depends = [(d.split(":")[0].strip(), "compose") for d in
                 re.split(r",(?![^{]*})", labels.get("com.docker.compose.depends_on", "")) if d.strip()]
    w.depends += [(by_id.get(str(d), str(d)), "engine") for d in c.get("Dependencies") or []
                  if not w.network_mode.endswith(":" + by_id.get(str(d), str(d)))]
    w.exposed = proxies.label_routes(labels)
    w.env_hosts = set(proxies.env_hosts([str(e).partition("=")[2] for e in config.get("Env") or []]))
    return w


def _grouping(labels: Dict[str, str]) -> Tuple[str, str]:
    """(project, service) from compose, podman-compose, Swarm or `kube play`."""
    for project, service in (("com.docker.compose.project", "com.docker.compose.service"),
                             ("io.podman.compose.project", "io.podman.compose.service"),
                             ("com.docker.stack.namespace", "com.docker.swarm.service.name")):
        if labels.get(project):
            name = labels.get(service, "")
            if project == "com.docker.stack.namespace" and name.startswith(labels[project] + "_"):
                name = name[len(labels[project]) + 1:]
            return labels[project], name
    return "", ""


def _ports(ports: Dict[str, Any], fronts: Dict[int, List[Tuple[str, int]]]) -> List[Port]:
    out: Dict[tuple, Port] = {}
    for inner, bindings in ports.items():
        number, _, proto = str(inner).partition("/")
        for b in bindings or []:
            if not str(b.get("HostPort") or "").isdigit():
                continue
            ip = str(b.get("HostIp") or "")
            ip = "" if ip in ("0.0.0.0", "::") else ip
            p = Port(int(number), int(b["HostPort"]), proto or "tcp", ip, audience_of(ip))
            forwards = fronts.get(p.host_port or 0, []) if p.protocol == "tcp" else []
            if p.audience == HOST_ONLY and forwards:
                for audience, front in forwards:
                    q = Port(p.port, p.host_port, p.protocol, ip, audience, front)
                    out[q.key()] = q
            else:
                out[p.key()] = p         # 0.0.0.0 and [::] are one published port
    return sorted(out.values(), key=Port.key)


def _mount(m: Dict[str, Any]) -> Dict[str, Any]:
    named = str(m.get("Type")) == "volume"
    out = {"type": m.get("Type"), "container_path": m.get("Destination"),
           "volume" if named else "host_path": m.get("Name") if named else m.get("Source"),
           "read_only": True if m.get("RW") is False else None}
    return {k: v for k, v in out.items() if v not in (None, "")}


def host_addresses(text: str) -> Set[str]:
    found = re.findall(r"\binet6? (?:addr:)?([0-9a-fA-F:.]+)", text)
    return {a.lower() for a in found if a not in ("127.0.0.1", "::1") and not a.lower().startswith("fe80")}


def listening_ports(text: str) -> Set[int]:
    """Port numbers from `ss -ltnH` or `netstat -an` LISTEN lines."""
    out = set()
    for line in text.splitlines():
        words = line.split()
        if len(words) >= 4:
            m = re.search(r"[.:](\d+)$", words[3])
            if m:
                out.add(int(m.group(1)))
    return out


def tailscale_fronts(text: str) -> Dict[int, List[Tuple[str, int]]]:
    """Local port -> who reaches it through `tailscale serve`, on which port."""
    try:
        status = json.loads(text) if text.strip() else {}
    except ValueError:
        return {}
    if not isinstance(status, dict):
        return {}
    funnel = {int(k.rsplit(":", 1)[-1]) for k, on in (status.get("AllowFunnel") or {}).items() if on}
    out: Dict[int, List[Tuple[str, int]]] = {}

    def add(front: str, target: str) -> None:
        m = re.search(r":(\d+)(?:/|$)", str(target))
        if m and front.isdigit():
            audience = INTERNET if int(front) in funnel else TAILNET
            entry = (audience, int(front))
            if entry not in out.setdefault(int(m.group(1)), []):
                out[int(m.group(1))].append(entry)

    for front, handler in (status.get("TCP") or {}).items():
        if handler.get("TCPForward"):
            add(str(front), handler["TCPForward"])
    for site, web in (status.get("Web") or {}).items():
        for handler in (web.get("Handlers") or {}).values():
            if handler.get("Proxy"):
                add(site.rsplit(":", 1)[-1], handler["Proxy"])
    return out
