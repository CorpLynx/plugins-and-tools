"""YAML for compose files and manifests, through PyYAML when it's needed.

Scalars stay strings. YAML 1.1 reads the port mapping `2222:22` as the
base-60 number 133342 and the country code `NO` as false, and nothing here
needs typed scalars, so the parsers convert the few numbers they use.
"""

from __future__ import annotations

import json
from typing import Any, List


def load_all(text: str, name: str = "input") -> List[Any]:
    """Every document in `text`. JSON (all of it, or what `kubectl get -o
    json` and `docker compose config --format json` print) needs no PyYAML."""
    stripped = text.lstrip()
    if stripped[:1] in ("{", "["):
        try:
            return [json.loads(text)]
        except ValueError:
            pass                         # YAML flow style, or several JSON documents
    try:
        import yaml
    except ImportError:
        raise RuntimeError("reading YAML needs PyYAML: pip install 'topomapper[containers]' "
                           "(JSON works without it)") from None
    try:
        return [d for d in yaml.load_all(text, Loader=_loader(yaml)) if d is not None]
    except yaml.YAMLError as e:
        where = getattr(e, "problem_mark", None)
        line = f" line {where.line + 1}" if where else ""
        raise ValueError(f"{name}:{line} not valid YAML ({getattr(e, 'problem', None) or 'parse error'})"
                         ) from None


def _loader(yaml: Any) -> Any:
    class Loader(yaml.SafeLoader):
        pass

    keep = ("tag:yaml.org,2002:null", "tag:yaml.org,2002:merge")
    Loader.yaml_implicit_resolvers = {
        first: [(tag, rx) for tag, rx in resolvers if tag in keep]
        for first, resolvers in yaml.SafeLoader.yaml_implicit_resolvers.items()}

    def plain(loader: Any, _suffix: str, node: Any) -> Any:
        """Compose's own tags (`!reset`, `!override`) and any others."""
        if isinstance(node, yaml.MappingNode):
            return loader.construct_mapping(node, deep=True)
        if isinstance(node, yaml.SequenceNode):
            return loader.construct_sequence(node, deep=True)
        return loader.construct_scalar(node)

    Loader.add_multi_constructor("!", plain)
    return Loader
