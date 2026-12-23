"""Readable pictures of a container topology, one question at a time.

The JSON holds everything at once: networks, proxy routes, published ports
and dependencies between the same workloads. Drawn together that is a
hairball, because one shared proxy network alone links to everything. A view
keeps one kind of relationship and turns the rest into text or grouping:

* **networks:** what shares a network. A network that belongs to one project
  is that project's box; one that joins several is written on its members
  (and the biggest becomes a zone around them) instead of drawn as lines.
* **traffic:** how a request gets in: who, through which proxy, to what.
  Workloads with only a published port are gathered in one box per audience.
* **dependencies:** what needs what.

Lines that leave one box for another cut across whatever is in between, so a
view only draws a box around things whose lines stay inside it. Otherwise the
box becomes a line of text on each workload ("in monitoring", "on nas").

A view is a topology like any other, so every renderer draws it. Nodes that
aren't container things are left out of a view.
"""

from __future__ import annotations

import copy
from typing import Any, Dict, List, Optional, Set

from ..model import (CTR_GROUP, CTR_HOST, CTR_INGRESS, CTR_NETWORK, CTR_WORKLOAD, LINK_DEPENDS,
                     LINK_NETWORK, LINK_PUBLISH, LINK_ROUTE, NET_EXTERNAL, Topology, node_id)

VIEWS = ("auto", "networks", "traffic", "dependencies", "all")
CONTAINER_KINDS = {CTR_HOST, CTR_GROUP, CTR_NETWORK, CTR_WORKLOAD, CTR_INGRESS}
WORKLOADS = (CTR_WORKLOAD, CTR_INGRESS)
TITLES = {"networks": "container networks", "traffic": "how traffic gets in",
          "dependencies": "what depends on what"}
DIRECT_LIMIT = 3        # this many published workloads get their own line; more share a box
MOSTLY = 0.75           # a network with this share of a project's workloads is the project's box
ZONE_GROUPS = 3         # a network joining this many projects gets a zone


def choose(topo: Topology) -> str:
    """The view `auto` means for this topology."""
    kinds = {n.kind for n in topo.nodes.values()}
    if topo.meta.get("view") or not kinds & CONTAINER_KINDS or not kinds <= CONTAINER_KINDS | {NET_EXTERNAL}:
        return "all"                     # already a view, nothing to do, or merged with other things
    if any(l.kind == LINK_NETWORK for l in topo.links.values()):
        return "networks"
    if any(l.kind in (LINK_ROUTE, LINK_PUBLISH) for l in topo.links.values()):
        return "traffic"
    return "all"


def apply_view(topo: Topology, view: str = "auto") -> Topology:
    if view not in VIEWS:
        raise ValueError(f"unknown view {view!r} (expected one of {', '.join(VIEWS)})")
    if view == "auto":
        view = choose(topo)
    if view == "all":
        return topo
    if not any(n.kind == CTR_WORKLOAD for n in topo.nodes.values()):
        raise ValueError(f"--view {view} draws containers, and there are none in this topology")
    out = Topology(copy.deepcopy(topo.meta))
    {"networks": _networks, "traffic": _traffic, "dependencies": _dependencies}[view](topo, out)
    drawn = {_host_of(topo, n) or n for n in out.nodes if n in topo.nodes}
    hosts = [n.label for n in topo.by_kind(CTR_HOST) if n.id in drawn or not drawn]
    out.meta.update(view=view, direction="LR" if view == "traffic" else "TB",
                    title=f"{', '.join(hosts) if len(hosts) <= 3 else f'{len(hosts)} hosts'}: {TITLES[view]}")
    return out


def _copy(topo: Topology, out: Topology, nid: str, parent: Optional[str], **extra: Any) -> None:
    node = topo.nodes[nid]
    out.add_node(nid, node.kind, node.label, parent, **{**copy.deepcopy(node.attrs), **extra})


def _copy_link(topo: Topology, out: Topology, lid: str) -> None:
    link = topo.links[lid]
    if link.source in out.nodes and link.target in out.nodes:
        out.links[lid] = copy.deepcopy(link)


def _host_of(topo: Topology, nid: str) -> Optional[str]:
    return next((a for a in topo.ancestors(nid) if topo.nodes[a].kind == CTR_HOST), None)


def _group_text(topo: Topology, nid: str) -> Optional[str]:
    """The project's name, unless the workload's own name already says it."""
    group, label = topo.nodes.get(topo.nodes[nid].parent or ""), topo.nodes[nid].label.lower()
    if group is None or group.kind != CTR_GROUP or group.label.lower() in label or label in group.label.lower():
        return None
    return group.label


def _of_kind(topo: Topology, *kinds: str) -> List[Any]:
    return [l for l in sorted(topo.links.values(), key=lambda l: l.id) if l.kind in kinds]


# -- networks ----------------------------------------------------------------------

def _networks(topo: Topology, out: Topology) -> None:
    members: Dict[str, Set[str]] = {}
    for link in _of_kind(topo, LINK_NETWORK):
        # Undirected, so either end may be the network.
        ends = (link.source, link.target)
        net = next((e for e in ends if e in topo.nodes and topo.nodes[e].kind == CTR_NETWORK), None)
        if net:
            members.setdefault(net, set()).update(e for e in ends if e != net)
    for host in topo.by_kind(CTR_HOST):
        if not any(c.kind in (CTR_GROUP, CTR_WORKLOAD) for c in topo.children(host.id)):
            continue                     # nothing runs there; the collector warned about it
        _copy(topo, out, host.id, None)
        _host_networks(topo, out, host.id, members)
    for link in _of_kind(topo, LINK_NETWORK):
        _copy_link(topo, out, link.id)


def _host_networks(topo: Topology, out: Topology, host: str, members: Dict[str, Set[str]]) -> None:
    groups: Dict[str, List[str]] = {}    # group (or a workload in none) -> its workloads
    for child in topo.children(host):
        if child.kind == CTR_GROUP:
            groups[child.id] = [w.id for w in topo.children(child.id) if w.kind == CTR_WORKLOAD]
        elif child.kind == CTR_WORKLOAD and not child.attrs.get("missing"):
            groups[child.id] = [child.id]
    groups = {g: ws for g, ws in groups.items() if ws}
    group_of = {w: g for g, ws in groups.items() for w in ws}
    nets = [n.id for n in topo.children(host) if n.kind == CTR_NETWORK and members.get(n.id)]
    spans = {n: {group_of[w] for w in members[n] if w in group_of} for n in nets}
    projects = [g for g in groups if topo.nodes[g].kind == CTR_GROUP]
    # Written on the members instead of drawn: a network across projects, and
    # one with a single member, whose line would lead nowhere else.
    written = [n for n in nets if projects and (
        len(spans[n]) > 1 or len(members[n]) == 1)]

    home: Dict[str, str] = {}            # project -> the network its box stands for
    for g in projects:
        own = sorted((n for n in nets if spans[n] == {g}), key=lambda n: (-len(members[n]), n))
        written = [n for n in written if n not in own[:1]]
        if own and len(members[own[0]]) >= MOSTLY * len(groups[g]):
            home[g] = own[0]

    def name(net: str) -> str:
        return topo.nodes[net].label

    def described(net: str) -> str:
        subnets = [s for s in topo.nodes[net].attrs.get("subnets") or [] if ":" not in s]
        return f"{name(net)} ({subnets[0]})" if subnets else name(net)

    hub = max(written, key=lambda n: (len(spans[n]), len(members[n]), n), default=None)
    zones = {}
    if hub is not None and len(spans[hub]) >= ZONE_GROUPS and len(groups) > len(spans[hub]):
        for key, label in (("on", f"Joined by {described(hub)}"), ("off", f"Not on {name(hub)}")):
            zones[key] = node_id("ctr", "group", host.split(":", 2)[-1], f"@{key}")
            out.add_node(zones[key], CTR_GROUP, label, host, zone=True)

    for g, workloads in groups.items():
        parent = zones["on" if g in spans[hub] else "off"] if zones else host
        if topo.nodes[g].kind == CTR_GROUP:
            subnets = [s for s in topo.nodes[home[g]].attrs.get("subnets") or [] if ":" not in s
                       ] if g in home else []
            _copy(topo, out, g, parent, subnet=subnets[0] if subnets else None)
        for w in workloads:
            _copy(topo, out, w, g if topo.nodes[g].kind == CTR_GROUP else parent,
                  on_networks=[name(n) for n in written if w in members[n]] or None,
                  off_network=name(home[g]) if g in home and w not in members[home[g]] else None)
    for n in nets:
        if n in written or n in home.values():
            continue
        only = next(iter(spans[n]), None) if len(spans[n]) == 1 else None
        _copy(topo, out, n, only if only in projects else host)


# -- traffic -----------------------------------------------------------------------

def _traffic(topo: Topology, out: Topology) -> None:
    routes, published = _of_kind(topo, LINK_ROUTE), _of_kind(topo, LINK_PUBLISH)
    behind = {l.target for l in routes if l.source != l.target}
    proxies = {l.source for l in routes}
    involved = behind | proxies | {l.target for l in published}

    several = len({_host_of(topo, n) for n in involved} - {None}) > 1

    def place(nid: str, parent: Optional[str] = None) -> None:
        host = _host_of(topo, nid)
        _copy(topo, out, nid, parent, in_group=_group_text(topo, nid),
              on_host=topo.nodes[host].label if several and host and not parent else None)

    audience: Dict[str, str] = {}        # workload -> the widest audience, for boxing
    order = ["internet", "clients", "tailnet"]
    for link in published:
        who = link.source.rsplit(":", 1)[-1]
        if link.target not in behind and link.target not in proxies and (
                link.target not in audience or order.index(who) < order.index(audience[link.target])):
            audience[link.target] = who
    boxes: Dict[tuple, List[str]] = {}
    for w, who in sorted(audience.items()):
        boxes.setdefault((_host_of(topo, w), who), []).append(w)

    for nid in sorted(behind | proxies):
        place(nid)
    in_box: Set[str] = set()
    for (host, who), workloads in sorted(boxes.items(), key=str):
        if len(workloads) <= DIRECT_LIMIT or (not proxies and len(workloads) <= 2 * DIRECT_LIMIT):
            for w in workloads:
                place(w)
            continue
        box = node_id("ctr", "group", (host or "").split(":", 2)[-1], f"@{who}")
        label = {"internet": "Published to the internet", "tailnet": "Published on the tailnet"}.get(
            who, "Published directly, no proxy" if proxies else "Published ports")
        if several and host:
            label = f"{topo.nodes[host].label}: {label[0].lower()}{label[1:]}"
        out.add_node(box, CTR_GROUP, label, None, zone=True)
        for w in workloads:
            place(w, box)
            in_box.add(w)
        client = f"ext:external:{who}"
        _copy(topo, out, client, None)
        out.add_link(LINK_PUBLISH, client, box, directed=True)
    for link in published:
        # A line past the proxy straight to what is behind it would be true
        # but unreadable; the workload's own label says the port is open.
        if link.target in out.nodes and link.target not in in_box and link.target not in behind:
            if link.source not in out.nodes:
                _copy(topo, out, link.source, None)
            _copy_link(topo, out, link.id)
    for link in routes:
        _copy_link(topo, out, link.id)


# -- dependencies --------------------------------------------------------------------

def _dependencies(topo: Topology, out: Topology) -> None:
    links = [l for l in _of_kind(topo, LINK_DEPENDS) if l.source in topo.nodes and l.target in topo.nodes]
    parent = {n: topo.nodes[n].parent for l in links for n in (l.source, l.target)}
    crossing = {p for l in links if parent[l.source] != parent[l.target]
                for p in (parent[l.source], parent[l.target])}
    for nid in sorted(parent):
        host, group = _host_of(topo, nid), parent[nid]
        if host:
            _copy(topo, out, host, None)
        if group is None or group == host or group in crossing:
            _copy(topo, out, nid, host, in_group=_group_text(topo, nid))
        else:
            _copy(topo, out, group, host)
            _copy(topo, out, nid, group)
    for link in links:
        _copy_link(topo, out, link.id)
    if not links:
        out.warn("no dependencies found; --env-links also looks for them in environment variables")
