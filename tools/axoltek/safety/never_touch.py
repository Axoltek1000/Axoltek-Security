# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Single never-auto-touch / never-isolate classifier shared by every automation lane.

Project decision (roadmap section 6 question 4, requirement row 18): domain controllers,
backup servers, hypervisors and OT/ICS assets are excluded from ALL automation (auto-patch,
containment, deception placement), whatever the approvals say.

Before this module each lane had its own classifier and they disagreed (exact-label matching
in the respond lane, hostnames ignored in the patch lane, no check at all in deception), so
the same asset could be refused by one lane and automated by another. Every lane now
delegates here and keeps only its own return shape.

Design rules:
  * Lean towards excluding: a false positive only means a human acts manually; a false
    negative could isolate or reboot a domain controller. When in doubt, it is never-touch.
  * Token based, case-insensitive. Text is split on every non-alphanumeric character and
    digits are treated as separators inside a token, so "dc01", "nyc-dc-02", "line4-plc-07",
    "Domain Controller (AD DS)" and "vmware-esxi" all hit, while "dcache", "hotel", "robotics"
    or "graphics-01" do not (no blind substring matching of short markers).
  * A few long, unambiguous product markers (esxi, vcenter, veeam, backup, scada, ...) are
    also matched inside a token ("prodesxi01", "VMwareESXi").
  * Hostname-like values additionally match short OT / hypervisor / backup markers as a prefix
    or suffix of a letter run ("lineplc07", "xenhost01", "vbrproxy01", "prodvcsa01") and
    site-glued DC names ("HQDC01", "CORPDC01"), so this is never less strict than the legacy
    containment name regexes.
  * Opaque identifiers (uuid, cloud instance ids, long hex, ARNs) and the random suffix of OS
    default names (DESKTOP-PH4J1DC, EC2AMAZ-4BDC7A2) are never read as role markers.
  * Every explicit flag spelling is honoured: neverAutoTouch, never_auto_touch, neverTouch,
    never_touch, neverIsolate, never_isolate (any case / separator; true, "true", "yes", 1,
    [true]), also inside nested mappings ("flags", "attributes").
  * Keys are matched case- and separator-insensitively ("Hostname", "ROLE", "assetRole").
  * Fields inspected: class/role/tags/type/category/os/product labels, hostname/fqdn/name
    identifiers, free text (notes/description: long markers and phrases only) and software
    inventories (agent / client / console components ignored). A deception location
    contributes its host part and every path segment.
"""

from __future__ import annotations

import re
from typing import Any, Dict, FrozenSet, Iterable, List, Mapping, Optional, Sequence, Tuple, Union
from urllib.parse import urlparse

NEVER_TOUCH_CLASSES: Tuple[str, ...] = ("domain_controller", "backup", "hypervisor", "ot")

# Whole-token markers (matched against each token, its digit-stripped form and its alpha runs).
_TOKEN_MARKERS: Dict[str, FrozenSet[str]] = {
    "domain_controller": frozenset({
        "dc", "dcs", "pdc", "bdc", "rodc", "kdc", "ntds", "adds", "addc", "adc",
        "domaincontroller", "domaincontrollers", "tier0dc",
    }),
    "backup": frozenset({
        "backup", "backups", "bkp", "bkup", "bak", "bk", "veeam", "vbr", "commvault", "rubrik", "cohesity",
        "netbackup", "avamar", "networker", "bacula", "borg", "restic", "datadomain",
        "arcserve", "acronis", "nakivo", "storeonce", "backupexec", "dpm", "tsm", "spectrumprotect",
    }),
    "hypervisor": frozenset({
        "hypervisor", "hypervisors", "esxi", "esx", "vcenter", "vcsa", "vsphere", "proxmox", "pve",
        "xenserver", "xcp", "xcpng", "xen", "hyperv", "nutanix", "ahv", "ovirt", "rhev", "kvm",
        "kvmhost", "hv", "vmhost", "virthost", "olvm",
    }),
    "ot": frozenset({
        "ot", "ics", "scada", "plc", "plcs", "hmi", "rtu", "historian", "modbus", "bacnet", "dnp3",
        "profinet", "iec61850", "s7", "bms", "sis", "iiot", "otics", "dcsot",
    }),
}

# Consecutive-token phrases.
_PHRASE_MARKERS: Dict[str, Tuple[Tuple[str, ...], ...]] = {
    "domain_controller": (("domain", "controller"), ("domain", "controllers"), ("ad", "ds"),
                          ("active", "directory", "domain", "services"), ("tier0", "dc")),
    "backup": (("backup", "server"), ("data", "domain"), ("backup", "exec"), ("spectrum", "protect")),
    "hypervisor": (("hyper", "v"), ("kvm", "host"), ("virtualization", "host"), ("virtualisation", "host"),
                   ("xcp", "ng"), ("vmware", "host")),
    "ot": (("operational", "technology"), ("industrial", "control"), ("building", "management"),
           ("safety", "system"), ("safety", "instrumented")),
}

# Long, unambiguous markers that may appear inside a larger token.
_SUBSTRING_MARKERS: Dict[str, Tuple[str, ...]] = {
    "domain_controller": ("domaincontroller",),
    "backup": ("backup", "veeam", "commvault", "rubrik", "cohesity", "netbackup", "arcserve", "storeonce"),
    "hypervisor": ("esxi", "vcenter", "vsphere", "proxmox", "nutanix", "hyperv", "xenserver", "hypervisor"),
    "ot": ("scada", "historian", "modbus", "profinet"),
}

# Short markers matched as a PREFIX (or, for 3+ letters, a SUFFIX) of a letter run inside a
# hostname-like value: "lineplc07", "plcline4", "xenhost01", "vbrproxy01", "prodvcsa01",
# "corphmi2", "fieldrtu5", "bmsctl01". Names only, never labels or prose.
_NAME_AFFIX_MARKERS: Dict[str, Tuple[str, ...]] = {
    "domain_controller": (),
    "backup": ("vbr", "bkp", "bkup", "veeam"),
    "hypervisor": ("xen", "esx", "vcsa", "pve", "hyperv"),
    "ot": ("plc", "hmi", "rtu", "bms", "scada"),
}
# Short markers matched ANYWHERE inside a letter run of a hostname-like value ("prodplcline7",
# "hostxenapp01", "labvbrnyc7"), mirroring the legacy containment name regexes. "rtu" skips the
# English words that contain it (virtual, virtue, fortune, ...).
_NAME_INFIX_RES: Dict[str, "re.Pattern[str]"] = {
    "backup": re.compile(r"vbr"),
    "hypervisor": re.compile(r"xen|vcsa"),
    "ot": re.compile(r"plc|hmi|bms|(?<!vi)(?<!fo)(?<!po)rtu(?!al|e|ous|re)"),
}
# Site-glued DC names: HQDC01, CORPDC01, NYCDC02, WINDC01, SRVDC01, BRANCHRODC1.
_GLUED_DC_RE = re.compile(r"^[a-z]{1,10}dc\d+$")

# Keys are normalised to lower-case letters only before lookup.
_FLAG_KEYS = frozenset({"neverautotouch", "nevertouch", "neverisolate"})
_TRUE_STRINGS = frozenset({"true", "yes", "y", "1", "on"})

# Structured role / class labels: full token matching.
_LABEL_KEYS = frozenset({
    "class", "assetclass", "role", "roles", "assetrole", "assetroles", "serverrole", "serverroles",
    "tags", "tag", "labels", "label", "type", "assettype", "category", "devicetype", "devicecategory",
    "servicesrole", "kind", "function", "os", "osfamily", "osname", "operatingsystem", "platform",
    "product", "zone", "networkzone",
})
# Free text: only long, unambiguous markers and multi-word phrases (the vocabulary the KEV lane
# always used for notes), never short tokens ("ot", "dc", "bk", "hv") that prose contains.
_FREE_TEXT_KEYS = frozenset({"notes", "note", "description", "comment", "comments", "remarks"})
_FREE_TEXT_MARKERS: Dict[str, Tuple[str, ...]] = {
    "domain_controller": ("domaincontroller",),
    "backup": ("backup", "veeam", "commvault", "rubrik", "cohesity", "netbackup", "arcserve", "storeonce"),
    "hypervisor": ("hypervisor", "esxi", "vcenter", "vsphere", "proxmox", "hyperv", "xenserver", "nutanix"),
    "ot": ("scada", "historian", "modbus", "profinet"),
}
# Software inventories: an entry counts unless it is an agent / client / console component.
_PRODUCT_LIST_KEYS = frozenset({"products", "software", "installedsoftware", "applications", "apps"})
_PRODUCT_COMPONENT_TOKENS = frozenset({
    "agent", "agents", "client", "clients", "console", "tools", "tool", "plugin", "plugins", "addon",
    "sdk", "cli", "viewer", "rsat", "driver", "drivers", "guest", "integration", "integrations",
    "feature", "features", "explorer", "extension", "connector", "library", "powershell", "module",
    "management", "manager", "vmtools", "redistributable",
})
_CLIENT_OS_RE = re.compile(r"windows\s*(?:7|8|8\.1|10|11|xp|vista)\b|macos|mac\s*os|os\s*x|chromeos|\bios\b|android")
# Hostname / identifier fields.
_NAME_KEYS = frozenset({
    "name", "hostname", "host", "fqdn", "dnsname", "dnshostname", "computer", "computername",
    "netbios", "netbiosname", "machinename", "devicename", "servername", "server", "systemname",
    "assetname", "displayname", "assetkey", "id", "assetid", "targethost",
})
# Opaque identifiers are never read as hostnames (a uuid4 segment "dc25" is not a DC).
_UUID_RE = re.compile(r"[0-9a-f]{8}-?[0-9a-f]{4}-?[0-9a-f]{4}-?[0-9a-f]{4}-?[0-9a-f]{12}")
_CLOUD_ID_RE = re.compile(
    r"(?<![a-z0-9])(?:i|vol|eni|sg|ami|snap|subnet|vpc|igw|rtb|acl|nat|eipalloc|lt|tgw|vpce)"
    r"-[0-9a-f]{8,17}(?![a-z0-9])")
_ARN_RE = re.compile(r"arn:[a-z0-9-]+:\S*")
_LONG_HEX_RE = re.compile(r"[0-9a-f]{8,}")
# OS-generated default names carry a random suffix (DESKTOP-PH4J1DC, EC2AMAZ-4BDC7A2, WIN-5BK4HOJ).
_DEFAULT_NAME_RE = re.compile(r"^(?:desktop|laptop|win|ec2amaz)-([a-z0-9]{7,15})(?=$|\.)")
_MAX_DEPTH = 4

_SPLIT_RE = re.compile(r"[^a-z0-9]+")
_ALPHA_RUN_RE = re.compile(r"[a-z]+")
_EDGE_DIGITS_RE = re.compile(r"^\d+|\d+$")

AssetLike = Union[str, Mapping[str, Any], None]


def _norm_key(key: Any) -> str:
    return re.sub(r"[^a-z]", "", str(key).lower())


def _truthy(value: Any) -> bool:
    if value is True:
        return True
    if isinstance(value, bool) or value is None:
        return False
    if isinstance(value, (int, float)):
        return value == 1
    if isinstance(value, (list, tuple, set, frozenset)):
        # A non-empty list holding any truthy value counts as set ([true], ["yes"]).
        return any(_truthy(v) for v in value)
    return str(value).strip().lower() in _TRUE_STRINGS


def never_touch_flagged(asset: AssetLike, _depth: int = 0) -> bool:
    """True when the asset carries any explicit never-touch flag spelling set to true.

    Keys compare case- and separator-insensitively; nested mappings ("flags", "attributes")
    are searched too."""
    if not isinstance(asset, Mapping) or _depth > _MAX_DEPTH:
        return False
    for key, value in asset.items():
        if _norm_key(key) in _FLAG_KEYS and _truthy(value):
            return True
    return any(isinstance(v, Mapping) and never_touch_flagged(v, _depth + 1) for v in asset.values())


def _flatten(value: Any) -> List[str]:
    out: List[str] = []
    if value is None or value is False:
        return out
    if isinstance(value, Mapping):
        for k, v in value.items():
            out.append(str(k))
            out.extend(_flatten(v))
    elif isinstance(value, (list, tuple, set, frozenset)):
        for v in value:
            out.extend(_flatten(v))
    elif value is not True:
        s = str(value).strip()
        if s:
            out.append(s)
    return out


def _collect(asset: Mapping[str, Any], acc: Dict[str, List[Any]], depth: int = 0) -> None:
    """Group values by field kind (keys matched case/separator-insensitively), recursing into
    nested mappings that are not themselves a known field ({"attributes": {"Role": ...}})."""
    if depth > _MAX_DEPTH:
        return
    for key, value in asset.items():
        nk = _norm_key(key)
        if nk in _LABEL_KEYS:
            acc["label"].append(value)
        elif nk in _NAME_KEYS:
            acc["name"].append(value)
        elif nk in _FREE_TEXT_KEYS:
            acc["free"].append(value)
        elif nk in _PRODUCT_LIST_KEYS:
            acc["products"].append(value)
        elif isinstance(value, Mapping):
            _collect(value, acc, depth + 1)


def _token_candidates(tok: str) -> Iterable[str]:
    yield tok
    stripped = _EDGE_DIGITS_RE.sub("", tok)
    if stripped and stripped != tok:
        yield stripped
    for run in _ALPHA_RUN_RE.findall(tok):
        # Short runs (<= 2 letters) inside a mixed token are noise ("ph4j1dc", "5bk4hoj"); they
        # only count as the whole token or with edge digits stripped ("dc01", "01dc") above.
        if run != tok and len(run) >= 3:
            yield run


def _scrub_opaque(low: str) -> str:
    low = _ARN_RE.sub(" ", low)
    low = _UUID_RE.sub(" ", low)
    return _CLOUD_ID_RE.sub(" ", low)


def _tokens(low: str) -> List[str]:
    out: List[str] = []
    for t in _SPLIT_RE.split(low):
        if not t:
            continue
        # Long hex strings (hashes, serials, instance ids) are opaque, never names.
        if _LONG_HEX_RE.fullmatch(t) and re.search(r"\d", t) and re.search(r"[a-f]", t):
            continue
        out.append(t)
    return out


def _name_affix_hits(tokens: Sequence[str]) -> List[str]:
    hits: List[str] = []
    for cls in NEVER_TOUCH_CLASSES:
        markers = _NAME_AFFIX_MARKERS[cls]
        found = cls == "domain_controller" and any(_GLUED_DC_RE.fullmatch(t) for t in tokens)
        if not found:
            runs = [r for t in tokens for r in _ALPHA_RUN_RE.findall(t)]
            found = any(len(r) > len(m) and (r.startswith(m) or r.endswith(m)) for r in runs for m in markers)
            infix = _NAME_INFIX_RES.get(cls)
            if not found and infix is not None:
                found = any(infix.search(r) for r in runs)
        if found:
            hits.append(cls)
    return hits


def _classes_in_text(text: str, *, name: bool = False) -> List[str]:
    low = str(text).lower()
    if name:
        m = _DEFAULT_NAME_RE.match(low)
        if m:
            # The random suffix of an OS default name is never classified; the domain part is.
            low = low[:m.start(1)] + low[m.end(1):]
    low = _scrub_opaque(low)
    tokens = _tokens(low)
    if not tokens:
        return []
    cands = set()
    for tok in tokens:
        cands.update(_token_candidates(tok))
    # Phrase matching runs on the alpha-split token stream so "Hyper-V" and "AD DS" match.
    stream: List[str] = []
    for tok in tokens:
        stream.extend(_ALPHA_RUN_RE.findall(tok) if not tok.isalpha() else [tok])
    hits: List[str] = []
    for cls in NEVER_TOUCH_CLASSES:
        if cands & _TOKEN_MARKERS[cls]:
            hits.append(cls)
            continue
        if any(m in tok for tok in tokens for m in _SUBSTRING_MARKERS[cls]):
            hits.append(cls)
            continue
        for phrase in _PHRASE_MARKERS[cls]:
            n = len(phrase)
            if any(tuple(stream[i:i + n]) == phrase for i in range(len(stream) - n + 1)):
                hits.append(cls)
                break
    if name:
        hits.extend(c for c in _name_affix_hits(tokens) if c not in hits)
    return [c for c in NEVER_TOUCH_CLASSES if c in hits]


def _classes_in_free_text(text: str) -> List[str]:
    low = str(text).lower()
    squashed = re.sub(r"[^a-z0-9]+", "", low)
    stream = _ALPHA_RUN_RE.findall(low)
    hits: List[str] = []
    for cls in NEVER_TOUCH_CLASSES:
        if any(m in squashed for m in _FREE_TEXT_MARKERS[cls]):
            hits.append(cls)
            continue
        for phrase in _PHRASE_MARKERS[cls]:
            n = len(phrase)
            if n > 1 and any(tuple(stream[i:i + n]) == phrase for i in range(len(stream) - n + 1)):
                hits.append(cls)
                break
    return hits


def _product_classes(entries: Any, client_os: bool) -> List[str]:
    found: List[str] = []
    items = entries if isinstance(entries, (list, tuple, set, frozenset)) else [entries]
    for entry in items:
        text = " ".join(_flatten(entry)).lower()
        if not text:
            continue
        if set(_tokens(text)) & _PRODUCT_COMPONENT_TOKENS:
            continue  # Veeam Agent, vSphere Client, Hyper-V Management Tools: not the server role
        for cls in _classes_in_text(text):
            if cls == "hypervisor" and client_os:
                continue  # Hyper-V feature on a Windows 10/11 or macOS workstation
            if cls not in found:
                found.append(cls)
    return found


def classify(asset: AssetLike, *, extra_names: Optional[Iterable[str]] = None) -> List[str]:
    """Return why ``asset`` is never-touch: ``"explicit"`` (a flag) then any classes; [] = none.

    ``asset`` is a mapping (inventory host, containment target, ...) or a bare hostname string.
    ``extra_names`` adds hostnames to inspect (e.g. the host part of a deception location).
    """
    if asset is None and not extra_names:
        return []
    if isinstance(asset, str):
        asset = {"name": asset}
    if asset is not None and not isinstance(asset, Mapping):
        asset = {"name": str(asset)}
    asset = asset or {}
    hits: List[str] = []
    if never_touch_flagged(asset):
        hits.append("explicit")
    acc: Dict[str, List[Any]] = {"label": [], "name": [], "free": [], "products": []}
    _collect(asset, acc)
    found = set()
    labels = [t for v in acc["label"] for t in _flatten(v)]
    for t in labels:
        found.update(_classes_in_text(t))
    names = [t for v in acc["name"] for t in _flatten(v)]
    names.extend(str(n) for n in (extra_names or []) if str(n or "").strip())
    for t in names:
        found.update(_classes_in_text(t, name=True))
    for v in acc["free"]:
        for t in _flatten(v):
            found.update(_classes_in_free_text(t))
    client_os = any(_CLIENT_OS_RE.search(str(t).lower()) for t in labels)
    for v in acc["products"]:
        found.update(_product_classes(v, client_os))
    hits.extend(cls for cls in NEVER_TOUCH_CLASSES if cls in found)
    return hits


def is_never_touch(asset: AssetLike) -> bool:
    return bool(classify(asset))


_UNC_PREFIX_RE = re.compile(r"^[\\/]{2}[?.][\\/](unc[\\/])?", re.IGNORECASE)


def _segs(path: str) -> List[str]:
    return [p for p in re.split(r"[\\/]+", path) if p]


def _split_location(location: Any) -> Tuple[str, List[str]]:
    """(host, path segments) of a location. Host is "" for a local drive / absolute path."""
    loc = str(location or "").strip()
    if not loc:
        return "", []
    m = _UNC_PREFIX_RE.match(loc)
    if m:
        # \\?\UNC\host\share and \\.\UNC\host\share; \\?\C:\x is a local drive path.
        parts = _segs(loc[m.end():])
        if m.group(1):
            return (parts[0] if parts else ""), parts[1:]
        return "", parts
    if loc.startswith("\\\\") or loc.startswith("//"):
        parts = _segs(loc)
        return (parts[0] if parts else ""), parts[1:]
    if "://" in loc:
        scheme, _, rest = loc.partition("://")
        rest = re.split(r"[?#]", rest, maxsplit=1)[0]
        if scheme.lower() == "file":
            # file://host/share, file:////host/share (UNC); file:///C:/x and file:///x are local.
            parts = _segs(rest)
            if rest.startswith("//") or rest.startswith("\\\\"):
                return (parts[0] if parts else ""), parts[1:]
            if rest.startswith("/") or (parts and re.match(r"^[A-Za-z]:$", parts[0])):
                return "", parts
            return (parts[0] if parts else ""), parts[1:]
        try:
            host = urlparse(loc).hostname or ""
        except ValueError:
            host = ""
        netloc, _, path = rest.partition("/")
        if not host and netloc:
            host = netloc.rsplit("@", 1)[-1].split(":", 1)[0]
        return host, _segs(path)
    if re.match(r"^[A-Za-z]:([\\/]|$)", loc):
        return "", _segs(loc[2:])
    if loc.startswith("git@") or re.match(r"^[^\\/\s:@]+@[^\\/\s:]+:", loc):
        host, _, path = loc.split("@", 1)[1].partition(":")
        return host, _segs(path)
    m = re.match(r"^([A-Za-z0-9][A-Za-z0-9.\-_]*):(.*)$", loc)
    if m:
        return m.group(1), _segs(m.group(2))
    if not re.search(r"[\\/\s]", loc):
        return loc, []
    parts = _segs(loc)
    if loc[0] in "\\/":
        return "", parts  # absolute POSIX path (/mnt/backup01/share): segments only
    # Relative "host\share\x" / "host/share": the first segment is a host candidate.
    return (parts[0] if parts else ""), parts[1:]


def location_host(location: Any) -> str:
    r"""Host part of a location: UNC (\\host\share, \\?\UNC\host\share, \\.\UNC\host\share),
    URL (scheme://host/.., file:////host/share), scp-style (host:/path), relative host\share or a
    bare hostname. Local drive and absolute POSIX paths return ""."""
    return _split_location(location)[0]


def classify_location(location: Any) -> List[str]:
    """Never-touch classes for a location: its host AND every path segment (share name, mount
    directory, repository folder) are classified as names, leaning towards excluding."""
    host, segments = _split_location(location)
    names = [n for n in [host] + segments if n and n not in (".", "..", "?")]
    return classify(None, extra_names=names) if names else []
