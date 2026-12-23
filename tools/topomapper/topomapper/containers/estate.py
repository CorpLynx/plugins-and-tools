"""What every container source is read into, and how it becomes a topology.

The sources disagree about almost everything (a compose service, a running
container and a Deployment are three different things), but a diagram needs
the same few facts from each: what runs, what it is grouped with, which
networks it is on, which ports it opens, and what it sends traffic to. Those
are the dataclasses here.

`assemble` resolves references once every estate is known, because a reverse
proxy on one host may send to a container on another. A reference that leads
nowhere is kept and drawn as missing: a route to a container that no longer
exists is one of the more useful things a diagram can show.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from ..model import (CTR_GROUP, CTR_HOST, CTR_INGRESS, CTR_NETWORK, CTR_WORKLOAD, LINK_DEPENDS,
                     LINK_NETWORK, LINK_PUBLISH, LINK_ROUTE, NET_EXTERNAL, Topology, node_id)

# Who can reach a published port, widest first.
INTERNET, NETWORK, TAILNET, HOST_ONLY = "internet", "network", "tailnet", "host"
AUDIENCES = (INTERNET, NETWORK, TAILNET, HOST_ONLY)
CLIENTS = {INTERNET: "Internet", NETWORK: "Clients", TAILNET: "Tailnet"}

# Names that mean "the machine this container runs on".
HOST_ALIASES = {"host.containers.internal", "host.docker.internal", "gateway.docker.internal"}
SOCKETS = ("/podman.sock", "/docker.sock", "/containerd.sock", "/crio.sock")


@dataclass
class Port:
    port: Optional[int]                  # inside the container
    host_port: Optional[int] = None      # on the machine; None when only exposed
    protocol: str = "tcp"
    host_ip: str = ""
    audience: str = NETWORK
    front_port: Optional[int] = None     # the port clients use, when something forwards to host_port

    def shown(self) -> Optional[int]:
        return self.front_port or self.host_port

    def key(self) -> tuple:
        return (AUDIENCES.index(self.audience), self.shown() or 0, self.protocol, self.port or 0,
                self.host_ip)


@dataclass
class Route:
    """One "requests for these hostnames go there" rule."""
    hosts: List[str]
    target: str
    port: Optional[int] = None
    via: str = ""                        # the Kubernetes Service in between


@dataclass
class Network:
    name: str
    subnets: List[str] = field(default_factory=list)
    driver: str = ""
    internal: bool = False


@dataclass
class Workload:
    group: str                           # "" when it belongs to none
    name: str                            # unique within the group; what the ID is built from
    label: str = ""
    type: str = "container"
    image: str = ""
    status: str = ""
    health: str = ""
    replicas: int = 1
    containers: List[str] = field(default_factory=list)
    ports: List[Port] = field(default_factory=list)
    networks: Dict[str, List[str]] = field(default_factory=dict)     # name -> addresses
    network_mode: str = ""               # "host", "none", or "container:<ref>"
    aliases: Set[str] = field(default_factory=set)
    mounts: List[Dict[str, Any]] = field(default_factory=list)
    privileged: bool = False
    depends: List[Tuple[str, str]] = field(default_factory=list)     # (reference, evidence)
    env_hosts: Set[str] = field(default_factory=set)
    proxy: str = ""                      # which reverse proxy it is, if one
    routes: List[Route] = field(default_factory=list)
    exposed: List[Tuple[str, Route]] = field(default_factory=list)   # (proxy kind, rule from labels)
    attrs: Dict[str, Any] = field(default_factory=dict)

    @property
    def key(self) -> Tuple[str, str]:
        return (self.group, self.name)

    def names(self) -> Set[str]:
        return {n.lower() for n in [self.name, *self.containers, *self.aliases] if n}


@dataclass
class Estate:
    name: str
    type: str                            # "engine", "compose" or "cluster"
    workloads: Dict[Tuple[str, str], Workload] = field(default_factory=dict)
    networks: Dict[str, Network] = field(default_factory=dict)
    addresses: Set[str] = field(default_factory=set)
    hostnames: Set[str] = field(default_factory=set)
    listening: Optional[Set[int]] = None  # None: unknown, so never call a port dead
    attrs: Dict[str, Any] = field(default_factory=dict)
    warnings: List[str] = field(default_factory=list)

    def add(self, w: Workload) -> Workload:
        """Add a workload; another container of the same service is a replica."""
        old = self.workloads.get(w.key)
        if old is None:
            self.workloads[w.key] = w
            return w
        old.replicas += w.replicas
        old.containers += w.containers
        old.aliases |= w.aliases
        old.env_hosts |= w.env_hosts
        if w.status == "running":
            old.status = w.status
        old.health = old.health if old.health == "unhealthy" else w.health or old.health
        for net, addresses in w.networks.items():
            old.networks.setdefault(net, []).extend(addresses)
        for attr in ("ports", "mounts", "depends", "routes", "exposed"):
            have = getattr(old, attr)
            have.extend(x for x in getattr(w, attr) if x not in have)
        return old

    def network(self, name: str) -> Network:
        return self.networks.setdefault(name, Network(name))


# -- resolving references ------------------------------------------------------

@dataclass
class Target:
    """Where a reference leads: a workload, or a node standing in for one."""
    estate: Estate
    workload: Optional[Workload] = None
    label: str = ""
    problem: str = ""                    # why it can't work, if it can't
    note: str = ""


def _is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return False
    return True


def _is_loopback(text: str) -> bool:
    return text == "localhost" or (_is_ip(text) and ipaddress.ip_address(text).is_loopback)


def _isolated(a: Workload, b: Workload) -> bool:
    """Both are on known networks and share none, so neither can reach the
    other by name. Host networking and unknown networks get the benefit of
    the doubt."""
    if a is b or "host" in (a.network_mode, b.network_mode):
        return False
    return bool(a.networks) and bool(b.networks) and not set(a.networks) & set(b.networks)


def named(estate: Estate, source: Workload, name: str) -> List[Workload]:
    """Workloads `source` means by `name`. Two projects may both have a
    `db`, so ones it shares a network (or a namespace) with win."""
    name = name.lower().rstrip(".")
    found = [w for w in estate.workloads.values() if name in w.names()]
    if estate.type == "cluster":
        return found if "." in name else [w for w in found if w.group == source.group]
    near = [w for w in found if not _isolated(source, w)]
    if len(near) > 1 and not all(set(w.networks) & set(source.networks) for w in near):
        near = [w for w in near if set(w.networks) & set(source.networks)] or near
    return near or found


def _publishing(estate: Estate, port: Optional[int]) -> List[Workload]:
    return [w for w in estate.workloads.values()
            if port is not None and any(p.host_port == port for p in w.ports)]


def resolve(estates: Sequence[Estate], estate: Estate, source: Workload, host: str,
            port: Optional[int]) -> List[Target]:
    host = host.strip("[]").lower().rstrip(".")
    at = f"{host}:{port}" if port else host
    found = named(estate, source, host)
    if found:
        return [Target(estate, w, problem="no shared network" if _isolated(source, w) else "")
                for w in found]
    for w in estate.workloads.values():
        if any(host in addresses for addresses in w.networks.values()):
            return [Target(estate, w)]

    if _is_loopback(host) and source.network_mode != "host":
        return []                        # the proxy itself (its own admin page)
    if _is_loopback(host) or host in HOST_ALIASES or host in estate.addresses | estate.hostnames:
        found = _publishing(estate, port)
        if found:
            return [Target(estate, w) for w in found]
        label = at if host not in HOST_ALIASES and not _is_loopback(host) else (
            f"{estate.name}:{port}" if port else estate.name)
        if estate.listening is not None and port is not None and port not in estate.listening:
            return [Target(estate, label=label, problem="nothing listening")]
        return [Target(estate, label=label, note="on the host, not a container")]

    for other in estates:
        if other is not estate and host in other.addresses | other.hostnames:
            found = _publishing(other, port)
            if found:
                return [Target(other, w) for w in found]
            return [Target(other, label=at, note="on the host, not a container")]
    if "." not in host and not _is_ip(host):
        what = {"cluster": "no such service", "compose": "not in these files"}
        return [Target(estate, label=at, problem=what.get(estate.type, "no such container"))]
    if estate.type == "cluster" and (host.endswith(".svc") or ".svc." in host):
        return [Target(estate, label=at, problem="no such service")]
    return [Target(estate, label=at, note="another machine" if _is_ip(host) else "elsewhere")]


# -- text shared by nodes and links ----------------------------------------------

def port_texts(ports: Iterable[Tuple[int, str]]) -> List[str]:
    """[(8080,"tcp"),(8081,"tcp"),(53,"udp")] -> [":53/udp", ":8080-8081"]."""
    out = []
    runs: List[List[Any]] = []
    for port, proto in sorted(set(ports), key=lambda p: (p[1], p[0])):
        if runs and runs[-1][2] == proto and runs[-1][1] == port - 1:
            runs[-1][1] = port
        else:
            runs.append([port, port, proto])
    for first, last, proto in sorted(runs):
        out.append(f":{first}" + (f"-{last}" if last != first else "")
                   + ("" if proto == "tcp" else f"/{proto}"))
    return out


def audience_of(host_ip: str) -> str:
    return HOST_ONLY if _is_loopback(host_ip) else NETWORK


def slug(text: str) -> str:
    return re.sub(r"\s+", "-", str(text).strip().lower())


# -- building the topology -------------------------------------------------------

def host_id(estate: Estate) -> str:
    return node_id("ctr", "host", slug(estate.name))


def workload_id(estate: Estate, w: Workload) -> str:
    kind = "ingress" if w.type == "ingress" else "workload"
    return node_id("ctr", kind, slug(estate.name), f"{w.group}/{w.name}" if w.group else w.name)


def network_id(estate: Estate, name: str) -> str:
    return node_id("ctr", "network", slug(estate.name), name)


def assemble(estates: Sequence[Estate]) -> Topology:
    names = [slug(e.name) for e in estates]
    for name in names:
        if names.count(name) > 1:
            raise ValueError(f"two sources are both called {name!r}; collect them separately with "
                             "different --name values and merge the results")
    topo = Topology({"collector": "containers",
                     "collected_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                     "container_hosts": sorted(e.name for e in estates)})
    for e in estates:
        _nodes(topo, e)
        for warning in e.warnings:
            topo.warn(f"{e.name}: {warning}")
    for e in estates:
        for w in sorted(e.workloads.values(), key=lambda w: w.key):
            _dependencies(topo, e, w)
            for route in w.routes:
                for target in resolve(estates, e, w, route.target, route.port):
                    _route(topo, e, w, route, target)
        _label_routes(topo, e)
    return topo


def _nodes(topo: Topology, e: Estate) -> None:
    hid = host_id(e)
    topo.add_node(hid, CTR_HOST, e.name, type=e.type, addresses=sorted(e.addresses) or None, **e.attrs)
    used = {n for w in e.workloads.values() for n in w.networks}
    for name, net in sorted(e.networks.items()):
        topo.add_node(network_id(e, name), CTR_NETWORK, name, hid, subnets=net.subnets or None,
                      driver=net.driver or None, internal=net.internal or None,
                      unused=True if name not in used else None)
    for w in sorted(e.workloads.values(), key=lambda w: w.key):
        parent = hid
        if w.group:
            parent = node_id("ctr", "group", slug(e.name), w.group)
            topo.add_node(parent, CTR_GROUP, w.group, hid)
        wid = workload_id(e, w)
        ports = sorted(w.ports, key=Port.key)
        topo.add_node(
            wid, CTR_INGRESS if w.type == "ingress" else CTR_WORKLOAD, w.label or w.name, parent,
            workload_type=w.type, image=w.image or None, status=w.status or None,
            health=w.health or None,
            replicas=w.replicas if w.replicas != 1 else None, containers=sorted(w.containers) or None,
            networks=sorted(w.networks) or None, network_mode=w.network_mode or None,
            proxy=w.proxy or None,
            ports=[{k: v for k, v in (("host_port", p.host_port), ("port", p.port),
                                      ("protocol", p.protocol), ("host_ip", p.host_ip),
                                      ("audience", p.audience), ("front_port", p.front_port))
                    if v not in (None, "")} for p in ports if p.host_port] or None,
            mounts=w.mounts or None, privileged=w.privileged or None,
            engine_socket=True if any(str(m.get("host_path", "")).endswith(SOCKETS)
                                      for m in w.mounts) else None, **w.attrs)
        for net, addresses in sorted(w.networks.items()):
            e.network(net)
            topo.add_node(network_id(e, net), CTR_NETWORK, net, hid)
            topo.add_link(LINK_NETWORK, wid, network_id(e, net),
                          addresses=sorted(set(addresses)) or None)
        by_audience: Dict[str, List[Tuple[int, str]]] = {NETWORK: []} if w.type == "ingress" else {}
        for p in ports:
            if p.shown() and p.audience != HOST_ONLY:
                by_audience.setdefault(p.audience, []).append((p.shown() or 0, p.protocol))
        for audience, open_ports in by_audience.items():
            topo.add_link(LINK_PUBLISH, _clients(topo, audience), wid, directed=True,
                          ports=port_texts(open_ports) or None)


def _clients(topo: Topology, audience: str) -> str:
    nid = node_id("ext", "external", {NETWORK: "clients"}.get(audience, audience))
    topo.add_node(nid, NET_EXTERNAL, CLIENTS[audience])
    return nid


def _referenced(e: Estate, w: Workload, ref: str) -> List[Workload]:
    same = e.workloads.get((w.group, ref))
    if same:
        return [same]
    return [o for o in e.workloads.values() if ref.lower() in o.names()]


def _dependencies(topo: Topology, e: Estate, w: Workload) -> None:
    refs = [(o, evidence) for ref, evidence in w.depends for o in _referenced(e, w, ref)]
    if w.network_mode.startswith("container:"):
        refs += [(o, "shares its network") for o in _referenced(e, w, w.network_mode[10:])]
    refs += [(o, "environment") for host in sorted(w.env_hosts) for o in named(e, w, host)
             if not _isolated(w, o)]
    for other, evidence in refs:
        if other is not w:
            topo.add_link(LINK_DEPENDS, workload_id(e, w), workload_id(e, other), directed=True,
                          evidence=[evidence])


def _route(topo: Topology, e: Estate, w: Workload, route: Route, target: Target) -> None:
    source = workload_id(e, w)
    if target.workload is not None:
        tid = workload_id(target.estate, target.workload)
        if tid == source:
            return
    elif target.problem:
        tid = node_id("ctr", "workload", slug(target.estate.name), f"missing/{target.label}")
        topo.add_node(tid, CTR_WORKLOAD, target.label, host_id(target.estate), missing=True,
                      problem=target.problem)
    else:
        tid = node_id("ext", "external", target.label)
        topo.add_node(tid, NET_EXTERNAL, target.label, note=target.note or None, upstream=True)
    if target.problem:
        topo.warn(f"{e.name}: {w.label or w.name} sends {', '.join(route.hosts) or 'traffic'} to "
                  f"{target.label or target.workload.name}: {target.problem}")  # type: ignore[union-attr]
    topo.add_link(LINK_ROUTE, source, tid, directed=True, hosts=route.hosts or None,
                  ports=[route.port] if route.port else None, via=route.via or None,
                  problem=(target.problem if target.workload is not None else "") or None)


def _label_routes(topo: Topology, e: Estate) -> None:
    """Rules written as labels on the target (Traefik, caddy-docker-proxy)
    belong to whichever proxy of that kind can reach it."""
    orphans = set()
    for w in sorted(e.workloads.values(), key=lambda w: w.key):
        for kind, route in w.exposed:
            proxies = [p for p in e.workloads.values() if p.proxy == kind]
            near = [p for p in proxies if not _isolated(p, w)]
            for p in near or proxies:
                _route(topo, e, p, route, Target(e, w, problem="" if near else "no shared network"))
            if not proxies:
                orphans.add(kind)
    for kind in sorted(orphans):
        topo.warn(f"{e.name}: some workloads have {kind} labels, but no {kind} is among them")
