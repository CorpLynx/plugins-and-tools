"""Make a snapshot safe to share or commit.

A real run is full of things that identify an estate: account and
organization IDs, resource IDs, names, tags, e-mail addresses and
addresses. This replaces them with consistent fakes, so the same real value
always becomes the same fake and the picture keeps its shape:

* **AWS IDs** keep their prefix and length (`vpc-0a1b...` becomes
  `vpc-0000000000000001`); account IDs become `1000000000NN`.
* **Names** (account, OU, policy, device and site names, Name tags and
  other tag values) become `account-1`, `ou-2`, `device-3`, ... A name is
  never replaced inside a kind, an attribute key, a vocabulary value
  (`connectivity`, `state`, `region`...), an ID's `aws:vpc:` prefix or an
  ARN's partition and service, so a VPC called "transit" can't rename
  `transit-gateway`. Tag values that are common words (`prod`, `public`,
  `aws`) or numbers are only replaced where they are the whole value.
* **Public ASNs** move into the documentation range (64496-64511).
* **Free text** (descriptions, serial numbers, source file names) is
  replaced whole.
* **Addresses** go through `ipredact` when it's installed, which keeps
  prefixes and containment true. `--ips public` is the dependency-free
  fallback: it moves only public addresses into the documentation ranges and
  leaves private ones alone, and `--ips keep` leaves them all.

Nothing maps back: no key or table is written, so the fakes can't be undone.
`--strict` also drops every attribute that isn't on a short list of known,
non-free-text ones, for when an unfamiliar field might hold something
personal. `meta` keeps only counts, account and OU IDs and timestamps: the
run's warnings quote file paths, hostnames and error text verbatim, so they
are dropped (`warnings_removed` says how many). After rewriting, the output is searched for every original ID,
name and public address; any that survived is a warning (the value itself
is never printed).
"""

from __future__ import annotations

import importlib.util
import ipaddress
import json
import re
import shutil
import subprocess
import sys
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from .merge import read_topology
from .model import LINK_KINDS, NODE_KINDS, Topology

HELP = ("Replace account IDs, resource IDs, names, tags and addresses with consistent fakes, "
        "so a snapshot can be shared or committed.")
PRODUCES_TOPOLOGY = True
SENSITIVE = False

IPS_MODES = ("ipredact", "public", "keep")

_OU = re.compile(r"(?<![\w-])ou-([0-9a-z]{4,32})-([0-9a-z]{8,32})(?![\w-])")
_SHORT = {  # Organizations IDs: root, organization, policy
    "r": re.compile(r"(?<![\w-])r-([0-9a-z]{4,32})(?![\w-])"),
    "o": re.compile(r"(?<![\w-])o-([0-9a-z]{10,32})(?![\w-])"),
    "p": re.compile(r"(?<![\w-])p-([0-9a-z]{8,32})(?![\w-])"),
}
_RESOURCE = re.compile(r"(?<![A-Za-z0-9-])((?:[a-z]+-)*[a-z]+)-([0-9a-f]{17}|[0-9a-f]{8})(?![A-Za-z0-9-])")
_ACCOUNT = re.compile(r"(?<!\d)\d{12}(?!\d)")
# IAM unique IDs (AROA... for a role, AIDA... for a user), which AWS Config
# uses as their resource IDs, and UUIDs (KMS keys, stacks, ...).
_UNIQUE = re.compile(r"(?<![A-Z0-9])(A(?:RO|ID|GP|NP|NV|KI|SI|PK|IP|NA)A)([A-Z0-9]{12,28})(?![A-Za-z0-9])")
_UUID = re.compile(r"(?<![0-9A-Za-z])[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
                   r"[0-9a-fA-F]{12}(?![0-9A-Za-z])")
_OIDC = re.compile(r"(?<=/id/)[0-9A-Fa-f]{32}(?![0-9A-Za-z])")  # an EKS cluster's OIDC issuer ID
_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}")
_MAC = re.compile(r"(?<![0-9A-Fa-f:.-])(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}(?![0-9A-Fa-f:.-])"
                  r"|(?<![0-9A-Fa-f.])(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}(?![0-9A-Fa-f.])")
_IPV4 = re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?!\d|\.\d)")
_IPV6 = re.compile(r"(?<![\w:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![\w:])")
_LABEL = re.compile(r"^(.*\S) \(([^()]+)\)$")

# Kinds whose label is the name a person gave the thing.
_NAMED_KINDS = {"account": "account", "ou": "ou", "org-policy": "policy", "device": "device",
                "site": "site", "iam-role": "role", "iam-user": "user", "eks-cluster": "cluster",
                "aws-resource": "resource", "container-host": "host", "container-group": "project",
                "container-network": "network", "workload": "workload", "ingress": "ingress"}
_GENERIC = {"root", "main", "default", "internet"}
_FREE_TEXT = {"description": "description", "comment": "comment", "serial": "serial",
              "sources": "source", "image": "image", "sidecar_images": "image", "hosts": "hostname",
              "host_path": "path", "container_path": "path", "volume": "volume", "schedule": "schedule"}
_MIN_NAME = 3
# Words that are too common to search for inside other text: tag values like
# these are only replaced where they are the whole value, and other names
# like these aren't taken at all (`nat` would otherwise rewrite `nat-0abc`).
_COMMON = frozenset("""
    true false yes no on off none null enabled disabled active inactive public private shared
    internal external managed owned prod production dev development test testing stage staging qa
    uat sandbox demo aws amazon arn net ext vpc subnet igw eigw nat tgw vgw cgw vpn pcx rtb acl eni
    vol snap ami vpce dxcon dxvif dxlag attach endpoint instance
""".split()) | NODE_KINDS | LINK_KINDS
# Values that are vocabularies, never names. IDs and addresses in them are
# still replaced.
_LITERAL_KEYS = frozenset("""
    type state status connectivity role vendor platform device_type found_by source evidence rule
    protocol protocols routing vif_type endpoint_type resource_type service region az az_id
    inventory_sources scp_denied policy_types feature_set joined_method discovered principal
    relation inference_types input_modalities output_modalities lifecycle capacity_type ami_type
    instance_type instance_types trusted_services addons delegated_admin_for provider collector
    region_source regions workload_type audience engine engine_version proxy health driver scheme
    built_from
""".split())
# Spans a name is never replaced inside: an ID's namespace and kind, an ARN's
# partition and service, region and AZ names, and kind words.
_KEEP = re.compile(
    r"(?<![A-Za-z0-9-])(?:aws|net|ext|ctr):[a-z0-9-]+:"
    r"|(?<![A-Za-z0-9-])arn:aws[a-z-]*:[a-z0-9-]*:"
    r"|(?<![A-Za-z0-9-])[a-z]{2}(?:-gov|-iso[a-z]?)?-[a-z]+-\d{1,2}[a-z]?(?![A-Za-z0-9-])"
    r"|(?<![A-Za-z0-9-])(?:" + "|".join(sorted(
        map(re.escape, NODE_KINDS | LINK_KINDS | {"aws-public"}), key=lambda k: (-len(k), k)))
    + r")(?![A-Za-z0-9-])")
# Run metadata that is safe to keep (counts, IDs, timestamps). Everything
# else (warnings, seeds, filter arguments) is dropped.
_META_KEYS = frozenset("""
    collector collected_at accounts ous regions region_source organization management_account
    networks hosts files view direction devices contacted failed stitched sources
""".split())
_PRIVATE_ASNS = ((64496, 65551), (4200000000, 4294967295), (0, 0), (23456, 23456))
_AMAZON_ASNS = frozenset({7224, 9059, 10124, 14618, 16509, 17493, 17943})
IPREDACT_TIMEOUT = 300

# Attributes --strict keeps: everything DESIGN.md documents that isn't
# free text. Nested keys (interfaces, routes, tunnels) are listed too.
_SAFE_KEYS = frozenset("""
    account_id management_account_id org_id root_id ou_id policy_id feature_set arn path name
    policy_types policies type aws_managed status joined joined_method management collected empty
    delegated_admin_for region az az_id vpc_id subnet_id gateway_id nat_gateway_id endpoint_id
    tgw_id vgw_id cgw_id connection_id dxgw_id instance_id cidr cidrs ipv6_cidrs is_default public
    routes destination target route_tables id attachment peering_id attachment_id public_ips
    private_ips connectivity service endpoint_type asn ip location bandwidth state private_ips
    public_ip instance_type vendor platform model os_version mgmt_ip role interfaces addresses
    vrf discovered subnet subnets protocols source_port target_port rule address vpn_id routing
    tunnels outside_ip inside_cidr vif_id vif_type vlan customer_address amazon_address amazon_asn
    association_id allowed_prefixes vif_attachments resource_type external collapsed
    collapsed_links device_name hostname
    model_id model_name provider input_modalities output_modalities inference_types streaming
    lifecycle source models_shown models_offered models_in_use bedrock_models_shown
    bedrock_models_offered evidence invocable
    base_model version platform_version endpoint_public_access endpoint_private_access created
    summary aws_owned admin_access trusts_everyone trusts_own_account mfa_enabled active_access_keys nodegroups
    instance_types capacity_type ami_type desired min max
    resource_id found_by relationships relation inventory_sources resources summarized subnet_ids
    open_ports port protocol device_type os
    workload_type replicas image health networks network_mode proxy ports host_port host_ip audience
    front_port mounts host_path container_path volume read_only privileged engine_socket missing
    problem note upstream hosts via engine engine_version internal driver unused containers ready
    services ingress_class scheme sidecar_images schedule profiles built_from
""".split())
_DOC_NETS = (ipaddress.ip_network("192.0.2.0/24"), ipaddress.ip_network("198.51.100.0/24"),
             ipaddress.ip_network("203.0.113.0/24"))
_DOC_NET6 = ipaddress.ip_network("2001:db8::/32")


class _Mapper:
    def __init__(self, ips: str):
        self.ips = ips
        self.names: Dict[str, str] = {}        # lower-case original -> fake
        self.pending: Dict[str, Tuple[str, str, bool]] = {}
        self.taken: Set[str] = set()           # every original, so no fake can equal one
        self.counters: Dict[str, int] = {}
        self.ids: Dict[Tuple[str, str], str] = {}
        self.originals: Set[str] = set()       # IDs and e-mail addresses, for the leak check
        self.free: Dict[Tuple[str, str], str] = {}
        self.ipv4: Dict[str, str] = {}
        self.ipv6: Dict[str, str] = {}
        self.public: Set[str] = set()          # public addresses in the input, for the leak check
        self.documentation: Set[str] = set()   # documentation addresses in the input
        self.exact: Set[str] = set()           # names only replaced where they're the whole value
        self.asns: Dict[int, int] = {}
        self._index: Optional[_NameIndex] = None

    def _next(self, scope: str) -> int:
        self.counters[scope] = self.counters.get(scope, 0) + 1
        return self.counters[scope]

    # -- names ------------------------------------------------------------------

    def want(self, name: Any, prefix: str, always: bool = False) -> None:
        """Note a name to replace. IDs and addresses are left to their own
        fakes. Short, generic or common names and numbers are only kept when
        `always`, and then only replaced where they stand alone (a tag
        value), never inside other text."""
        if not isinstance(name, str) or not name.strip():
            return
        name = name.strip()
        if name.startswith("arn:"):
            name = _arn_name(name) or ""
            if not name:
                return
        key = name.lower()
        if key in self.pending or self._is_id(name) or _is_address(name):
            return
        if (len(name) < _MIN_NAME or key in _GENERIC or key in _COMMON
                or not re.search(r"[A-Za-z]", name)):
            if not always:
                return
            self.exact.add(key)
        self.pending[key] = (name, prefix, always)

    def assign_names(self) -> None:
        """Give each wanted name its fake, in a stable order, skipping any
        fake that equals a real value (which would merge two things)."""
        self.taken |= set(self.pending)
        for key, (_, prefix, _) in sorted(self.pending.items(), key=lambda kv: kv[1][1:] + (kv[0],)):
            fake = f"{prefix}-{self._next('name:' + prefix)}"
            while fake.lower() in self.taken:
                fake = f"{prefix}-{self._next('name:' + prefix)}"
            self.names[key] = fake
        self._index = None

    def known_name(self, name: str) -> Optional[str]:
        return self.names.get(name.strip().lower())

    def _is_id(self, text: str) -> bool:
        return any(rx.fullmatch(text) for rx in (_OU, _RESOURCE, _ACCOUNT, _UNIQUE, _UUID,
                                                 *_SHORT.values()))

    def _name_index(self) -> "_NameIndex":
        if self._index is None:
            self._index = _NameIndex(n for n in self.names if n not in self.exact)
        return self._index

    # -- identifiers ------------------------------------------------------------

    def _fake_id(self, scope: str, original: str, make) -> str:
        key = (scope, original)
        if key not in self.ids:
            self.originals.add(original)
            fake = make(self._next("id:" + scope))
            while fake in self.taken:
                fake = make(self._next("id:" + scope))
            self.ids[key] = fake
        return self.ids[key]

    def scan(self, text: str) -> None:
        """Note every identifier and address already in the input, so a fake
        never lands on a real one and the leak check knows what to look for."""
        for rx in (_OU, _RESOURCE, _OIDC, _ACCOUNT, _EMAIL, _UNIQUE, _UUID, *_SHORT.values()):
            self.taken.update(m.group(0) for m in rx.finditer(text))
        for rx in (_IPV4, _IPV6):
            for m in rx.finditer(text):
                try:
                    ip = ipaddress.ip_address(m.group(0))
                except ValueError:
                    continue
                if ip.is_global:
                    self.public.add(m.group(0))
                elif ip.version == 4 and any(ip in net for net in _DOC_NETS):
                    self.documentation.add(str(ip))
                elif ip.version == 6 and ip in _DOC_NET6:
                    self.documentation.add(ip.compressed)

    def identifiers(self, text: str) -> str:
        def ou(m):
            a, b = m.group(1), m.group(2)
            return self._fake_id("ou", m.group(0), lambda n: f"ou-{n:0{len(a)}x}-{n:0{len(b)}x}")

        text = _UUID.sub(lambda m: self._fake_id(
            "uuid", m.group(0), lambda n: f"00000000-0000-4000-8000-fa4e{n:08x}"), text)
        text = _UNIQUE.sub(lambda m: self._fake_id(
            "unique", m.group(0), lambda n: f"{m.group(1)}{n:0{len(m.group(2))}d}"), text)
        text = _OU.sub(ou, text)
        for letter, rx in _SHORT.items():
            text = rx.sub(lambda m, letter=letter: self._fake_id(
                letter, m.group(0), lambda n: f"{letter}-{n:0{len(m.group(1))}x}"), text)
        text = _RESOURCE.sub(lambda m: self._fake_id(
            m.group(1), m.group(0), lambda n: f"{m.group(1)}-{n:0{len(m.group(2))}x}"), text)
        text = _OIDC.sub(lambda m: self._fake_id(
            "oidc", m.group(0), lambda n: f"{n:032X}"), text)
        text = _ACCOUNT.sub(lambda m: self._fake_id(
            "account", m.group(0), lambda n: f"{100000000000 + n:012d}"), text)
        text = _EMAIL.sub(lambda m: self._fake_id(
            "email", m.group(0), lambda n: f"user-{n}@example.com"), text)
        return _MAC.sub(lambda m: self._fake_id(
            "mac", m.group(0), lambda n: f"02:00:00:00:{n >> 8 & 255:02x}:{n & 255:02x}"), text)

    # -- addresses --------------------------------------------------------------

    def public_addresses(self, text: str) -> str:
        def v4(m):
            try:
                ip = ipaddress.IPv4Address(m.group(0))
            except ValueError:
                return m.group(0)
            if not ip.is_global:
                return m.group(0)
            if m.group(0) not in self.ipv4:
                while True:
                    n = self._next("ipv4") - 1
                    if n >= 254 * len(_DOC_NETS):
                        raise ValueError("more public IPv4 addresses than the documentation "
                                         "ranges hold; use --ips ipredact or --ips keep")
                    fake = str(_DOC_NETS[n // 254].network_address + n % 254 + 1)
                    if fake not in self.documentation:
                        break
                self.ipv4[m.group(0)] = fake
            return self.ipv4[m.group(0)]

        def v6(m):
            try:
                ip = ipaddress.IPv6Address(m.group(0))
            except ValueError:
                return m.group(0)
            if not ip.is_global:
                return m.group(0)
            key = ip.compressed
            if key not in self.ipv6:
                fake = f"2001:db8::{self._next('ipv6'):x}"
                while fake in self.documentation:
                    fake = f"2001:db8::{self._next('ipv6'):x}"
                self.ipv6[key] = fake
            return self.ipv6[key]

        return _IPV6.sub(v6, _IPV4.sub(v4, text))

    # -- text and structure -------------------------------------------------------

    def text(self, value: str, names: bool = True) -> str:
        if names:
            value = self._names(value)
        value = self.identifiers(value)
        return self.public_addresses(value) if self.ips == "public" else value

    def _names(self, value: str) -> str:
        """Names replaced inside `value`, except inside the spans that are
        structure (`_KEEP`) or another kind of identifier."""
        index = self._name_index()
        if not index.find(value):
            return value
        out, at = [], 0
        for start, end, key in index.find(value, _kept_spans(value)):
            out.append(value[at:start] + self.names[key])
            at = end
        return "".join(out) + value[at:]

    def asn(self, value: Any) -> Any:
        """A public ASN moved into the documentation range; private and
        Amazon's own ASNs are kept."""
        try:
            number = int(value)
        except (TypeError, ValueError):
            return value
        if isinstance(value, bool) or number in _AMAZON_ASNS or any(
                low <= number <= high for low, high in _PRIVATE_ASNS):
            return value
        if number not in self.asns:
            n = len(self.asns)
            self.asns[number] = 64496 + n if n < 16 else 65536 + n - 16 if n < 32 else 4200000000 + n
        fake = self.asns[number]
        return fake if isinstance(value, int) else str(fake)

    def free_text(self, key: str, value: str) -> str:
        pair = (key, value)
        if pair not in self.free:
            self.free[pair] = f"{_FREE_TEXT[key]}-{self._next('free:' + key)}"
        return self.free[pair]

    def rewrite(self, data: Dict[str, Any]) -> Dict[str, Any]:
        """The whole topology, rewritten. Kinds are structure and stay as
        they are; IDs, labels, parents and link ends are text."""
        out = {k: v for k, v in data.items() if k not in ("meta", "nodes", "links")}
        out["meta"] = self.meta(data.get("meta") or {})
        for section in ("nodes", "links"):
            out[section] = [self._item(item) for item in data.get(section, [])]
        return out

    def _item(self, item: Dict[str, Any]) -> Dict[str, Any]:
        out = {}
        for k, v in item.items():
            if k == "attrs":
                out[k] = self.walk(v)
            elif k != "kind" and isinstance(v, str):
                out[k] = self.text(v)
            else:
                out[k] = v
        return out

    def meta(self, meta: Dict[str, Any]) -> Dict[str, Any]:
        out = {k: self.walk(v, k) for k, v in meta.items() if k in _META_KEYS and k != "sources"}
        if isinstance(meta.get("sources"), list):
            out["sources"] = [self.meta(m) for m in meta["sources"] if isinstance(m, dict)]
        dropped = len(meta.get("warnings") or [])
        if dropped:
            out["warnings_removed"] = dropped
        return out

    def walk(self, obj: Any, key: str = "") -> Any:
        if isinstance(obj, dict):
            out = {}
            for k, v in obj.items():
                if k == "tags" and isinstance(v, dict):
                    out[k] = {self.text(tk): self._tag_value(tv) for tk, tv in v.items()}
                else:
                    out[self._key(k)] = self.walk(v, k)
            return out
        if isinstance(obj, list):
            return [self.walk(v, key) for v in obj]
        if key == "asn":
            return self.asn(obj)
        if isinstance(obj, str):
            if key in _FREE_TEXT and obj:
                return self.free_text(key, obj)
            return self.text(obj, names=key not in _LITERAL_KEYS)
        return obj

    def _key(self, key: Any) -> Any:
        """Attribute keys are structure; only a key that is a node ID (as
        in an l3 link's `addresses`) is rewritten, like the ID itself."""
        if not isinstance(key, str):
            return key
        return self.text(key) if ":" in key else self.identifiers(key)

    def _tag_value(self, value: Any) -> Any:
        if not isinstance(value, str) or not value:
            return value
        return self.known_name(value) or self.text(value)


class _NameIndex:
    """Finds names inside text, case-insensitively, where they stand as
    whole words (no letter or digit just before or after). Names are looked
    up by their first word, so the cost grows with the text, not with the
    number of names, which a single regex alternation would."""

    _WORD = re.compile(r"[A-Za-z0-9]+")

    def __init__(self, names: Iterable[str]):
        self.by_first: Dict[str, List[str]] = {}
        for name in names:
            first = self._WORD.match(name)
            if first:  # a name that doesn't start with a letter or digit can't be found in text
                self.by_first.setdefault(first.group(0).lower(), []).append(name.lower())
        for candidates in self.by_first.values():
            candidates.sort(key=lambda n: (-len(n), n))

    def __bool__(self) -> bool:
        return bool(self.by_first)

    def find(self, text: str, keep: Iterable[Tuple[int, int]] = ()) -> List[Tuple[int, int, str]]:
        """Non-overlapping (start, end, name) matches, leftmost and then
        longest first, none of them overlapping a `keep` span."""
        keep = list(keep)
        if not self.by_first:
            return []
        found, at, lower = [], 0, None
        for word in self._WORD.finditer(text):
            if word.start() < at:
                continue
            candidates = self.by_first.get(word.group(0).lower())
            if not candidates:
                continue
            lower = lower if lower is not None else text.lower()
            start = word.start()
            for name in candidates:
                end = start + len(name)
                if lower.startswith(name, start) and not (end < len(text) and text[end].isascii()
                                                           and text[end].isalnum()) \
                        and not any(start < k_end and k_start < end for k_start, k_end in keep):
                    found.append((start, end, name))
                    at = end
                    break
        return found


def _is_address(text: str) -> bool:
    try:
        ipaddress.ip_interface(text)
    except ValueError:
        return False
    return True


def _kept_spans(value: str) -> List[Tuple[int, int]]:
    """Where in `value` names must not be replaced: structure, and the
    identifiers and addresses that get fakes of their own."""
    spans = [m.span() for m in _KEEP.finditer(value)]
    for rx in (_UUID, _UNIQUE, _OU, *_SHORT.values(), _ACCOUNT, _EMAIL, _MAC, _IPV4, _IPV6):
        spans.extend(m.span() for m in rx.finditer(value))
    merged: List[Tuple[int, int]] = []
    for start, end in sorted(spans):
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return merged


def _arn_name(arn: Any) -> Optional[str]:
    """The resource name at the end of an ARN in a customer's account
    (`role/path/NAME`, `saml-provider/NAME`, `function:NAME`), or None for
    AWS-owned ARNs such as managed policies and foundation models."""
    if not isinstance(arn, str) or not arn.startswith("arn:"):
        return None
    parts = arn.split(":", 5)
    if len(parts) < 6 or parts[4] in ("", "aws"):
        return None
    segments = [s for s in re.split(r"[/:]", parts[5]) if s and s != "*"]
    return segments[-1] if len(segments) > 1 or "/" not in parts[5] else None


def _harvest(topo: Topology, mapper: _Mapper, keep_names: bool) -> None:
    """Find every name worth replacing before any text is rewritten, so a
    name is replaced the same way wherever it turns up."""
    if keep_names:
        return
    nodes = sorted(topo.nodes.values(), key=lambda n: n.id)
    for node in nodes:
        prefix = _NAMED_KINDS.get(node.kind, "resource")
        m = _LABEL.match(node.label or "")
        if m and m.group(2) in node.id:
            mapper.want(m.group(1), prefix)
        elif node.kind in _NAMED_KINDS and node.label and node.label != node.id:
            mapper.want(node.label, prefix)
        if node.id.startswith("ctr:"):
            # A compose service's name may only be in the ID, when its
            # container was given another one.
            for part in node.id.split(":", 3)[-1].split("/"):
                mapper.want(part, prefix)
            for attr in ("containers", "services", "profiles"):
                for name in node.attrs.get(attr) or []:
                    mapper.want(str(name).split(" (")[0], prefix)
            mapper.want(node.attrs.get("ingress_class"), "class")
        if node.kind in ("device", "site"):
            mapper.want(node.id.rsplit(":", 1)[-1], prefix)
        for attr in ("name", "hostname", "device_name", "cluster_name", "role_name", "user_name"):
            mapper.want(node.attrs.get(attr), prefix)
        if node.kind == "bedrock-model" and node.attrs.get("source") in ("custom", "imported"):
            mapper.want(node.label, "model")
        if node.kind in ("iam-role", "iam-user") and isinstance(node.attrs.get("path"), str):
            for segment in node.attrs["path"].split("/"):
                mapper.want(segment, "path")
        policies = node.attrs.get("policies")
        if isinstance(policies, dict):
            for names in policies.values():
                for name in names if isinstance(names, list) else []:
                    mapper.want(name, "policy")
        _harvest_lists(node.attrs, mapper)
    links = sorted(topo.links.values(), key=lambda l: l.id)
    for link in links:
        m = _LABEL.match(link.label or "")
        if m:
            mapper.want(m.group(1), "resource")
        mapper.want(link.attrs.get("vrf"), "vrf")
    for item in [*nodes, *links]:
        tags = item.attrs.get("tags")
        for value in tags.values() if isinstance(tags, dict) else ():
            mapper.want(value, "tag", always=True)
    mapper.assign_names()


def _strict(value: Any) -> Any:
    """`value` with every dict key outside _SAFE_KEYS removed, at any depth."""
    if isinstance(value, dict):
        return {k: _strict(v) for k, v in value.items() if k in _SAFE_KEYS}
    if isinstance(value, list):
        return [_strict(v) for v in value]
    return value


def _bare(end: str) -> str:
    return end.split("[", 1)[0]


def _canonical_links(topo: Topology) -> None:
    """Renaming can reorder two ends ("device-10" sorts before "device-2"),
    but an undirected link must keep source < target, with ports and the ID
    following, or `diff` and `merge` will see a different link."""
    for link in list(topo.links.values()):
        if link.directed or link.source <= link.target:
            continue
        parts = link.id.split("|")
        in_id = len(parts) >= 3 and (_bare(parts[1]), _bare(parts[2])) == (link.source, link.target)
        link.source, link.target = link.target, link.source
        ports = link.attrs
        if "source_port" in ports or "target_port" in ports:
            a, b = ports.pop("source_port", None), ports.pop("target_port", None)
            if b is not None:
                ports["source_port"] = b
            if a is not None:
                ports["target_port"] = a
        if in_id:
            parts[1], parts[2] = parts[2], parts[1]
            del topo.links[link.id]
            link.id = "|".join(parts)
            topo.links[link.id] = link


_STRUCTURAL = frozenset(NODE_KINDS) | {"true", "false", "null", "none"}


def _survivors(mapper: _Mapper, text: str) -> Dict[str, int]:
    """How many originals of each sort are still in `text`."""
    addresses = set(mapper.ipv4) | set(mapper.ipv6) | (mapper.public if mapper.ips != "keep" else set())
    found = {"identifier": sum(1 for o in mapper.originals if o in text),
             "public address": sum(1 for o in addresses
                                   if re.search(rf"(?<![\w.:]){re.escape(o)}(?![\w:]|\.\d)", text))}
    rest = _KEEP.sub("", text)
    # Fakes for names and free text are all `<prefix>-<n>`: strip them by
    # shape, in one pass, so a real name can't be found inside a fake.
    prefixes = {fake.rsplit("-", 1)[0] for fake in [*mapper.names.values(), *mapper.free.values()]}
    if prefixes:
        alt = "|".join(re.escape(p) for p in sorted(prefixes, key=lambda p: (-len(p), p)))
        rest = re.sub(rf"(?<![A-Za-z0-9])(?:{alt})-\d+(?![A-Za-z0-9])", "", rest)
    for rx in (_UUID, _UNIQUE, _EMAIL, _OU, *_SHORT.values(), _RESOURCE, _MAC):
        rest = rx.sub("", rest)
    rest = re.sub(r'"[^"\n]*":', "", rest)
    index = _NameIndex(n for n in mapper.names if len(n) >= _MIN_NAME and n not in _GENERIC
                       and n not in _STRUCTURAL and n not in mapper.exact)
    if index:
        found["name"] = len({name for _, _, name in index.find(rest)})
    return {k: v for k, v in found.items() if v}


def _harvest_lists(attrs: Dict[str, Any], mapper: "_Mapper") -> None:
    """Names kept inside list attributes: IAM policy and group names, the
    names of principals in other accounts, node group and Fargate profile
    names."""
    for key, prefix in (("attached_policies", "policy"), ("inline_policies", "policy"),
                        ("groups", "group")):
        for name in attrs.get(key) or []:
            mapper.want(name, prefix)
    mapper.want(attrs.get("permissions_boundary"), "policy")
    for key in ("granted_to", "granted_all_to"):
        for name in attrs.get(key) or []:
            mapper.want(name, "principal")
    for principal in attrs.get("trusted_principals") or []:
        if isinstance(principal, dict):
            mapper.want(principal.get("name"), principal.get("type") or "principal")
    for key, prefix in (("nodegroups", "nodegroup"), ("fargate_profiles", "profile"),
                        ("provisioned_throughput", "throughput")):
        for item in attrs.get(key) or []:
            if isinstance(item, dict):
                mapper.want(item.get("name"), prefix)
                for namespace in item.get("namespaces") or []:
                    mapper.want(namespace, "namespace")
    for interface in attrs.get("interfaces") or []:
        if isinstance(interface, dict):
            mapper.want(interface.get("vrf"), "vrf")
    mapper.want(attrs.get("vrf"), "vrf")
    for relationship in attrs.get("relationships") or []:
        if isinstance(relationship, dict):
            mapper.want(relationship.get("name"), "resource")
            rid = relationship.get("id")
            mapper.want(_arn_name(rid) if isinstance(rid, str) and rid.startswith("arn:") else rid,
                        "resource")
    for key in ("arn", "role_arn"):
        mapper.want(_arn_name(attrs.get(key)), "resource")
    for federated in attrs.get("trusted_federated") or []:
        if isinstance(federated, str) and ":saml-provider/" in federated:
            mapper.want(_arn_name(federated), "provider")


def anonymize(topo: Topology, ips: str = "public", keep_names: bool = False,
              ip_key_file: Optional[str] = None, strict: bool = False) -> Topology:
    """An anonymized copy of `topo`; the input is not changed."""
    if ips not in IPS_MODES:
        raise ValueError(f"--ips must be one of {', '.join(IPS_MODES)}, not {ips!r}")
    mapper = _Mapper(ips)
    mapper.scan(topo.dumps())
    _harvest(topo, mapper, keep_names)
    data = mapper.rewrite(json.loads(topo.dumps()))
    if strict:
        for item in data.get("nodes", []) + data.get("links", []):
            if "attrs" in item:
                item["attrs"] = _strict(item["attrs"])
                if not item["attrs"]:
                    del item["attrs"]
    data.setdefault("meta", {})["anonymized"] = True
    if strict:
        data["meta"]["strict"] = True
    text = json.dumps(data, indent=2, sort_keys=True) + "\n"
    if ips == "ipredact":
        text = _ipredact(text, ip_key_file)
    out = Topology.loads(text)
    _canonical_links(out)
    for what, count in _survivors(mapper, _checkable(out)).items():
        out.warn(f"anonymize: {count} original {what}(s) are still present in the output")
    for problem in out.validate():
        out.warn(f"anonymize: {problem}")
    return out


def _checkable(topo: Topology) -> str:
    """The output as text for the leak check, without kinds and vocabulary
    values: a device called "server" must not count as surviving in every
    `device_type: server`."""
    def strip(value: Any, key: str = "") -> Any:
        if isinstance(value, dict):
            return {k: strip(v, k) for k, v in value.items() if k not in _LITERAL_KEYS}
        if isinstance(value, list):
            return [strip(v, key) for v in value]
        return value
    data = topo.to_dict()
    for item in data["nodes"] + data["links"]:
        item.pop("kind", None)
    return json.dumps(strip(data), indent=2, sort_keys=True)


def _ipredact_command() -> List[str]:
    found = shutil.which("ipredact")
    if found:
        return [found]
    if importlib.util.find_spec("ipredact") is not None:
        return [sys.executable, "-m", "ipredact"]
    raise RuntimeError("--ips ipredact needs the ipredact tool: pip install ./tools/ip-redactor "
                       "(or use --ips public, which only rewrites public addresses, or --ips keep)")


def _ipredact(text: str, key_file: Optional[str]) -> str:
    command = _ipredact_command()
    if key_file:
        command += ["--key-file", key_file]
    try:
        done = subprocess.run(command, input=text, capture_output=True, text=True,
                              timeout=IPREDACT_TIMEOUT)
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"ipredact took more than {IPREDACT_TIMEOUT} seconds; giving up") from None
    if done.returncode != 0:
        raise RuntimeError(f"ipredact failed: {done.stderr.strip() or done.returncode}")
    return done.stdout


def add_arguments(parser) -> None:
    parser.add_argument("input", nargs="?", default="-", metavar="TOPOLOGY",
                        help="topology JSON to anonymize (default: stdin)")
    parser.add_argument("--ips", choices=IPS_MODES, default="ipredact",
                        help="addresses: ipredact (structure-preserving, needs the ipredact tool), "
                             "public (only public addresses, into documentation ranges) or keep "
                             "(default: ipredact)")
    parser.add_argument("--ip-key-file", metavar="FILE",
                        help="ipredact key file, to get the same addresses on every run")
    parser.add_argument("--strict", action="store_true",
                        help="also drop every attribute that isn't on the known, non-free-text list "
                             "(tags, descriptions, serials, anything unfamiliar)")
    parser.add_argument("--keep-names", action="store_true",
                        help="leave names and tag values alone; IDs and addresses are still replaced")


def run(args) -> Topology:
    if args.ip_key_file and args.ips != "ipredact":
        raise ValueError("--ip-key-file only applies to --ips ipredact")
    return anonymize(read_topology(args.input), ips=args.ips, keep_names=args.keep_names,
                     ip_key_file=args.ip_key_file, strict=args.strict)
