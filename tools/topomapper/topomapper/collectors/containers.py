"""Map a container architecture, whatever form it comes in.

A SOURCE is worked out from what it is, not from flags:

* nothing                the Podman or Docker on this machine
* `user@host`, `ssh://…` the Podman or Docker there, over SSH
* `k8s`, `k8s:CONTEXT`   a Kubernetes cluster, through kubectl
* a file or `-`          a compose file, Kubernetes manifests, or saved `inspect` output
* a folder               every compose project, manifest, kustomization and Helm chart under it

Several sources make one topology, and a reverse proxy on one host that
sends to a container on another is linked to it. Collecting is read-only.
"""

from __future__ import annotations

import os
import re
import sys
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from ..containers import compose, engine, kube
from ..containers.estate import Estate, assemble
from ..containers.yamlish import load_all
from ..model import Topology
from ..render.views import VIEWS

HELP = ("Map containers from Podman, Docker, compose files or Kubernetes: what runs, its networks, "
        "and how traffic reaches it.")
PRODUCES_TOPOLOGY = True

SKIP_DIRS = {"node_modules", "vendor", "__pycache__", "venv", "site-packages", "dist", "build"}
MAX_DEPTH = 6
MAX_FILE = 5 * 1024 * 1024
_REMOTE = re.compile(r"[A-Za-z0-9_.+-]+@(?:[A-Za-z0-9_.-]+|\[[0-9A-Fa-f:]+\])(?::\d+)?")


def add_arguments(parser) -> None:
    parser.add_argument("sources", nargs="*", metavar="SOURCE",
                        help="user@host or ssh://HOST (Podman or Docker over SSH), k8s or k8s:CONTEXT, "
                             "a compose file, manifest or saved inspect JSON, a folder of any of "
                             "them, or - for stdin (default: the engine on this machine)")
    parser.add_argument("--view", choices=VIEWS, default="auto",
                        help="what a diagram shows: networks, traffic (who can reach what, and "
                             "through which proxy), dependencies, or all (default: networks for "
                             "engines and compose, traffic for Kubernetes); JSON always has everything")
    parser.add_argument("--name", help="what to call the host or cluster (one source only)")
    parser.add_argument("--engine", choices=engine.ENGINES, default="auto",
                        help="container engine to use (default: whichever of podman and docker works)")
    parser.add_argument("--namespace", "-n", action="append", default=[], metavar="NS",
                        help="only this Kubernetes namespace; repeatable")
    parser.add_argument("--env-links", action="store_true",
                        help="also read environment variables, to link workloads whose variables name "
                             "another workload (DB_HOST=db); only the names found are kept")
    parser.add_argument("--no-proxy-config", action="store_true",
                        help="don't read reverse proxy configuration inside running containers")
    parser.add_argument("--timeout", type=int, default=engine.TIMEOUT, metavar="SECONDS",
                        help=f"give up on a host after this long (default: {engine.TIMEOUT})")


# -- what a source is -------------------------------------------------------------

class _Found:
    """Compose projects, manifests and inspect output, gathered from files
    before they become estates, because one design spans many files."""

    def __init__(self) -> None:
        self.projects: List[Tuple[Dict[str, Any], str, Dict[str, str]]] = []
        self.objects: List[Dict[str, Any]] = []
        self.rendered: List[Tuple[str, List[Dict[str, Any]]]] = []   # kustomizations and charts
        self.inspected: List[Dict[str, Any]] = []
        self.networks: List[Dict[str, Any]] = []
        self.warnings: List[str] = []

    def __bool__(self) -> bool:
        return bool(self.projects or self.objects or self.rendered or self.inspected)


def _is_inspect(item: Any) -> bool:
    return isinstance(item, dict) and "Config" in item and "State" in item


def _is_network(item: Any) -> bool:
    return isinstance(item, dict) and ("IPAM" in item or "subnets" in item or "network_interface" in item)


def classify(docs: Sequence[Any]) -> str:
    if any(isinstance(d, dict) and str(d.get("schema", "")).startswith("topomap/") for d in docs):
        return "topology"
    if any(isinstance(d, dict) and d.get("apiVersion") and d.get("kind") for d in docs):
        return "kubernetes"
    if any(isinstance(d, dict) and isinstance(d.get("services"), dict) for d in docs):
        return "compose"
    items = [i for d in docs for i in (d if isinstance(d, list) else [d])]
    if any(_is_inspect(i) or _is_network(i) for i in items):
        return "inspect"
    return ""


def _add_docs(found: _Found, docs: List[Any], name: str) -> None:
    kind = classify(docs)
    if kind == "kubernetes":
        found.objects += kube.flatten(docs)
    elif kind == "compose":
        env = dict(os.environ)
        doc = compose.interpolate(compose.merge_documents(d for d in docs if isinstance(d, dict)), env)
        found.projects.append((doc, "", env))
    elif kind == "inspect":
        items = [i for d in docs for i in (d if isinstance(d, list) else [d])]
        found.inspected += [i for i in items if _is_inspect(i)]
        found.networks += [i for i in items if _is_network(i)]
    elif kind == "topology":
        raise ValueError(f"{name} is already a topology: draw it with `topomapper render`")
    else:
        raise ValueError(f"{name}: not a compose file, Kubernetes manifests or inspect output")


def _read_docs(path: str) -> List[Any]:
    if os.path.getsize(path) > MAX_FILE and not path.endswith(".json"):
        return []
    with open(path, encoding="utf-8", errors="replace") as f:
        return load_all(f.read(), path)


def _read_file(found: _Found, path: str, beside: Sequence[str] = ()) -> None:
    docs = _read_docs(path)
    if classify(docs) == "compose":
        found.projects.append(compose.load_project([path, *beside]))
    else:
        _add_docs(found, docs, path)


def _render(found: _Found, folder: str, name: str) -> None:
    """A kustomization or chart is a program for making manifests, so let its
    own tool run it. Both only print; neither contacts a cluster."""
    if os.path.isfile(os.path.join(folder, "Chart.yaml")):
        argv = ["helm", "template", os.path.basename(folder) or "release", folder]
    else:
        argv = ["kubectl", "kustomize", folder]
    text = kube._kubectl(argv)
    found.rendered.append((name, kube.flatten(load_all(text, folder))))


def _kustomization(folder: str) -> str:
    return next((p for p in (os.path.join(folder, n) for n in
                             ("kustomization.yaml", "kustomization.yml", "Kustomization"))
                 if os.path.isfile(p)), "")


def _scan(found: _Found, root: str) -> None:
    root = os.path.abspath(root)
    if os.path.isfile(os.path.join(root, "Chart.yaml")) or _kustomization(root):
        _render(found, root, os.path.basename(root))
        return
    kustomized: List[str] = []
    owned: List[str] = []                # folders a chart or kustomization speaks for
    loose: List[str] = []
    for base, dirs, names in os.walk(root):
        depth = 0 if base == root else os.path.relpath(base, root).count(os.sep) + 1
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not d.startswith(".")
                         ) if depth < MAX_DEPTH else []
        if "Chart.yaml" in names:
            owned.append(base)
            dirs[:] = []
            try:
                _render(found, base, os.path.relpath(base, root))
            except (RuntimeError, ValueError) as e:
                found.warnings.append(f"{os.path.relpath(base, root)}: {e}")
            continue
        if _kustomization(base):
            kustomized.append(base)
            continue
        main = next((n for n in compose.FILE_NAMES if n in names), None)
        if main:
            path = os.path.join(base, main)
            extra = compose.override_of(path)
            try:
                _read_file(found, path, [extra] if extra else [])
            except (OSError, ValueError) as e:
                found.warnings.append(str(e))
            others = [n for n in sorted(names) if re.match(r"(docker-|podman-)?compose\b.*\.ya?ml$", n)
                      and n != main and os.path.join(base, n) != extra]
            if others:
                found.warnings.append(f"{os.path.relpath(path, root)}: left out {', '.join(others)}; name "
                                      "the files yourself to merge them")
        loose += [os.path.join(base, n) for n in sorted(names)
                  if n.endswith((".yaml", ".yml", ".json")) and "compose" not in n]
    _kustomizations(found, root, kustomized)
    covered = [os.path.join(d, "") for d in owned + kustomized]
    for path in loose:
        if any(path.startswith(d) for d in covered):
            continue
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                head = f.read(MAX_FILE)
            if re.search(r'^\s*"?apiVersion"?\s*:', head, re.M) and "{{" not in head:
                found.objects += kube.flatten(load_all(head, path))
        except (OSError, ValueError) as e:
            found.warnings.append(str(e))


def _kustomizations(found: _Found, root: str, folders: List[str]) -> None:
    """Render the ones nothing else builds on: overlays, not their bases."""
    used = set()
    components = set()
    for folder in folders:
        for doc in _read_docs(_kustomization(folder)):
            if not isinstance(doc, dict):
                continue
            if doc.get("kind") == "Component":
                components.add(folder)
            for key in ("resources", "bases", "components"):
                used |= {os.path.normpath(os.path.join(folder, str(r))) for r in doc.get(key) or []}
    for folder in folders:
        if folder not in used and folder not in components:
            try:
                _render(found, folder, os.path.relpath(folder, root))
            except (RuntimeError, ValueError) as e:
                found.warnings.append(f"{os.path.relpath(folder, root)}: {e}")


# -- running ----------------------------------------------------------------------

def _estates(found: _Found, name: str, args) -> List[Estate]:
    out: List[Estate] = []
    several = sum(map(bool, (found.projects, found.objects, found.inspected))) + len(found.rendered) > 1
    if found.projects:
        e = Estate(name, "compose", attrs={"engine": "compose"})
        for doc, folder, env in found.projects:
            compose.add_project(e, doc, folder, env, args.env_links)
        out.append(e)
    if found.inspected:
        out.append(engine.parse(found.inspected, found.networks,
                                name=f"{name} (inspect)" if several else name))
        if not args.env_links:
            for w in out[-1].workloads.values():
                w.env_hosts = set()
    if found.objects:
        out.append(kube.build(found.objects, f"{name} (manifests)" if several else name,
                              args.env_links, args.namespace))
    for title, objects in found.rendered:
        out.append(kube.build(objects, title if several else name, args.env_links, args.namespace))
    if out:
        out[0].warnings += found.warnings
    return out


def _live(source: str) -> Optional[Tuple[str, str]]:
    """("engine", destination) or ("cluster", context), or None for files."""
    if source in ("", "local"):
        return "engine", ""
    if source.startswith("ssh://"):
        return "engine", source[6:].rstrip("/")
    if source in ("k8s", "kubernetes"):
        return "cluster", ""
    if source.startswith("k8s:"):
        return "cluster", source[4:]
    if _REMOTE.fullmatch(source) and not os.path.exists(source):
        return "engine", source
    return None


def run(args, runner: Optional[Callable[[str], engine.Runner]] = None) -> Topology:
    if args.timeout < 1:
        raise ValueError("--timeout must be at least 1 second")
    sources = list(dict.fromkeys(args.sources or [""]))
    if args.name and len(sources) > 1 and any(map(_live, sources)):
        raise ValueError("--name fits one source; collect the others separately and merge them")
    connect = runner or (lambda destination: engine.Shell(destination, args.timeout))
    estates: List[Estate] = []
    failed: List[str] = []
    found = _Found()
    files = [s for s in sources if _live(s) is None]
    for source in sources:
        live = _live(source)
        if live is None:
            continue
        what, where = live
        try:
            if what == "engine":
                estates.append(engine.collect(
                    connect(where), name=args.name or "", engine=args.engine, env_links=args.env_links,
                    proxy_config=not args.no_proxy_config, where=where or "this machine"))
            else:
                objects, context = kube.read_cluster(where, args.namespace)
                estates.append(kube.build(objects, args.name or context.rsplit("/", 1)[-1],
                                          args.env_links, args.namespace))
        except RuntimeError as e:
            if len(sources) == 1:
                raise
            failed.append(str(e))        # one unreachable host doesn't lose the others

    folders: Dict[str, List[str]] = {}
    for source in files:
        if source == "-":
            _add_docs(found, load_all(sys.stdin.read(), "stdin"), "stdin")
        elif os.path.isdir(source):
            _scan(found, source)
        elif os.path.isfile(source):
            folders.setdefault(os.path.dirname(os.path.abspath(source)), []).append(source)
        else:
            raise ValueError(f"{source}: no such file or folder (for a host, write ssh://{source} "
                             f"or user@{source})")
    for paths in folders.values():       # compose files side by side are merged, like `compose -f a -f b`
        designs = [p for p in paths if classify(_read_docs(p)) == "compose"]
        if designs:
            found.projects.append(compose.load_project(designs))
        for path in paths:
            if path not in designs:
                _read_file(found, path)
    if files and not found:
        raise ValueError(f"{', '.join(files)}: no compose files, manifests or inspect output found"
                         + "".join(f"\n  {w}" for w in found.warnings))
    estates += _estates(found, args.name or _title(files), args) if found else []
    if not estates:
        raise RuntimeError("; ".join(failed))
    topo = assemble(estates)
    for problem in failed:
        topo.warn(problem)
    for e in estates:
        if not e.workloads:
            topo.warn(f"{e.name}: no containers found")
    return topo


def _title(files: List[str]) -> str:
    first = next((f for f in files if f != "-"), "")
    if not first:
        return "stdin"
    path = os.path.abspath(first)
    return os.path.basename(path if os.path.isdir(path) else os.path.dirname(path)) or "design"
