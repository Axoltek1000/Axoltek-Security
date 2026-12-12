# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Ownership verification for scan targets (roadmap OWN, requirement rows 3 and 16).

Release blocker: the toolkit must not be usable to scan infrastructure the operator does not
own. Rules (identical to tools/Test-Ownership.ps1 and the scope guard):

* Private / non-routable targets need no proof at any tier: RFC 1918, CGNAT (100.64/10),
  loopback, link-local (169.254/16, fe80::/10), IPv6 ULA (fc00::/7), documentation and
  benchmarking ranges, multicast and reserved space. Home/LAN use stays zero-friction.
* Public-internet targets need a valid proof at EVERY tier:
    - DNS TXT ``axoltek-verify=<token>`` on the domain itself or on
      ``_axoltek-verify.<domain>`` (a domain proof covers its subdomains);
    - ``https://<host>/.well-known/axoltek-verify.txt`` (http fallback) containing the token
      (proves that one host only);
    - for IPv4 addresses/blocks: the same TXT record in the reverse zone of every /24 the
      block covers (``_axoltek-verify.<c>.<b>.<a>.in-addr.arpa``), which only the address
      holder can publish.
* Cloud targets (``<provider>:<account id>``) need a tenant/account id match the operator
  recorded from their own read-only credentials.

The token is generated per engagement and stored in scope.json ``ownership.token``.
Verification results are cached in ``<engagement>/ownership/ownership-verification.json``
with a timestamp and must be re-verified after 30 days. The guard only READS the cache (it
never does DNS/HTTP lookups for ownership), so a scan decision is deterministic and offline.

DNS and HTTP access are injectable (``resolver`` / ``fetcher`` arguments) so tests never touch
the network. Fetched content is DATA: it is compared with the expected token and never
executed or forwarded to an LLM.
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import re
import secrets
import shutil
import socket
import subprocess
import sys
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

SCHEMA = "axoltek.ownership/v1"
TXT_PREFIX = "axoltek-verify="
TXT_LABEL = "_axoltek-verify"
WELL_KNOWN_PATH = "/.well-known/axoltek-verify.txt"
CACHE_REL_PATH = Path("ownership") / "ownership-verification.json"
REVERIFY_DAYS = 30
CLOCK_SKEW = timedelta(minutes=5)
TOKEN_RE = re.compile(r"^axv-[0-9a-f]{32}$")
HOST_RE = re.compile(
    r"^(?=.*[A-Za-z])[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9])?)*\.?$"
)
CLOUD_RE = re.compile(r"^(aws|azure|gcp|kubernetes|m365|github|aliyun|oci):[A-Za-z0-9._@/-]{1,128}$", re.I)
MAX_BODY = 4096

# IPv4 space that is not globally routable (IANA special-purpose registry). Kept identical to
# $script:NonGlobalV4 in Invoke-SafeScan.ps1 / NON_GLOBAL_V4 in invoke-safescan.sh.
NON_GLOBAL_V4 = [ipaddress.ip_network(c) for c in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16",
    "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
)]
NON_GLOBAL_V6 = [ipaddress.ip_network(c) for c in (
    "::/128", "::1/128", "::ffff:0:0/96", "64:ff9b::/96", "100::/64", "2001:db8::/32",
    "fc00::/7", "fe80::/10", "ff00::/8",
)]

TxtResolver = Callable[[str], List[str]]
Fetcher = Callable[[str, float], Optional[str]]
AddressResolver = Callable[[str], List[str]]


# ---------------------------------------------------------------- classification ----
def _net(value: str):
    return ipaddress.ip_network(value.strip(), strict=False)


def is_public_ip(ip: str) -> bool:
    """True when ``ip`` is a globally routable address (needs ownership proof)."""
    addr = ipaddress.ip_address(ip.strip())
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    ranges = NON_GLOBAL_V4 if addr.version == 4 else NON_GLOBAL_V6
    return not any(addr in r for r in ranges)


def is_public_cidr(cidr: str) -> bool:
    """True unless the whole block lies inside ONE non-global range (fail-closed approximation)."""
    net = _net(cidr)
    ranges = NON_GLOBAL_V4 if net.version == 4 else NON_GLOBAL_V6
    return not any(net.subnet_of(r) for r in ranges)


def _is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def _is_cidr(text: str) -> bool:
    if "/" not in text:
        return False
    try:
        _net(text)
        return True
    except ValueError:
        return False


def _norm_name(name: str) -> str:
    n = name.strip().lower().rstrip(".")
    if n.startswith("*."):
        n = n[2:]
    return n


def host_of(target: str) -> str:
    """Host part of a URL target, or the target itself."""
    t = target.strip()
    if "://" in t:
        rest = t.split("://", 1)[1]
        rest = re.split(r"[/?#]", rest, maxsplit=1)[0]
        if rest.startswith("["):
            return rest[1:rest.find("]")] if "]" in rest else rest
        return rest.rsplit(":", 1)[0] if rest.count(":") == 1 else rest
    return t


# ------------------------------------------------------------------------ token ----
def generate_token() -> str:
    """New per-engagement token (published in DNS / on the web server, so not a secret)."""
    return "axv-" + secrets.token_hex(16)


def token_sha256(token: str) -> str:
    return hashlib.sha256(token.strip().encode("utf-8")).hexdigest()


def expected_txt(token: str) -> str:
    return TXT_PREFIX + token.strip()


def scope_token(scope: Dict[str, Any]) -> str:
    own = scope.get("ownership") if isinstance(scope, dict) else None
    tok = str((own or {}).get("token") or "").strip() if isinstance(own, dict) else ""
    return tok


def ensure_token(scope_path: Path) -> Tuple[str, bool]:
    """Return (token, created). Writes scope.json ownership.token when it is missing.

    Operator command only (the agent never edits scope.json, roadmap row 15).
    """
    scope_path = Path(scope_path)
    data = json.loads(scope_path.read_text(encoding="utf-8-sig"))
    tok = scope_token(data)
    if tok:
        return tok, False
    tok = generate_token()
    own = data.get("ownership") if isinstance(data.get("ownership"), dict) else {}
    own["token"] = tok
    own.setdefault("createdAt", _iso(datetime.now(timezone.utc)))
    data["ownership"] = own
    tmp = scope_path.with_name(scope_path.name + ".tmp-ownership")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    tmp.replace(scope_path)
    return tok, True


# ---------------------------------------------------------------------- records ----
def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_iso(text: Any) -> Optional[datetime]:
    s = str(text or "").strip()
    if not re.match(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d+)?)?(Z|[+-]\d{2}:\d{2})$", s):
        return None
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        return None


@dataclass
class OwnershipRecord:
    subject: str
    kind: str          # domain | host | ipblock | cloud
    method: str        # dns-txt | well-known | dns-txt-reverse | cloud-tenant
    verified: bool
    verifiedAt: str
    expiresAt: str
    tokenSha256: str
    evidence: str = ""
    recordedBy: Optional[str] = None
    checked: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _record(subject: str, kind: str, method: str, ok: bool, token: str, evidence: str,
            checked: Sequence[str], now: Optional[datetime], recorded_by: Optional[str] = None) -> OwnershipRecord:
    now = now or datetime.now(timezone.utc)
    return OwnershipRecord(subject=subject, kind=kind, method=method, verified=bool(ok),
                           verifiedAt=_iso(now), expiresAt=_iso(now + timedelta(days=REVERIFY_DAYS)),
                           tokenSha256=token_sha256(token), evidence=evidence,
                           recordedBy=recorded_by, checked=list(checked))


def record_is_valid(rec: Dict[str, Any], token_sha: str, now: Optional[datetime] = None) -> bool:
    """A cached record counts only if verified, made with the CURRENT token and < 30 days old."""
    now = now or datetime.now(timezone.utc)
    if not isinstance(rec, dict) or rec.get("verified") is not True:
        return False
    if str(rec.get("tokenSha256") or "").lower() != token_sha.lower():
        return False
    at = _parse_iso(rec.get("verifiedAt"))
    if at is None or at > now + CLOCK_SKEW:
        return False
    return now - at <= timedelta(days=REVERIFY_DAYS)


# ------------------------------------------------------------------- resolvers ----
_QUOTED = re.compile(r'"((?:[^"\\]|\\.)*)"')


def _join_quoted(line: str) -> str:
    return "".join(_QUOTED.findall(line))


def default_txt_resolver(name: str) -> List[str]:
    """TXT strings of ``name`` (dnspython if present, else dig, else nslookup). [] = none."""
    if not HOST_RE.match(name):
        raise ValueError(f"not a DNS name: {name!r}")
    try:  # optional, never a hard dependency
        import dns.resolver  # type: ignore

        try:
            answers = dns.resolver.resolve(name, "TXT")
        except Exception:
            return []
        return ["".join(p.decode("utf-8", "replace") for p in r.strings) for r in answers]
    except ImportError:
        pass
    if shutil.which("dig"):
        out = subprocess.run(["dig", "+short", "TXT", name], capture_output=True, text=True, errors="replace", timeout=15)
        return [_join_quoted(l) for l in out.stdout.splitlines() if '"' in l]
    if shutil.which("nslookup"):
        out = subprocess.run(["nslookup", "-type=TXT", name], capture_output=True, text=True, errors="replace", timeout=15)
        # Windows prints the data on the line(s) after "text =", Unix on the same line
        return [_join_quoted(l) for l in out.stdout.splitlines() if '"' in l]
    raise RuntimeError("no DNS TXT resolver available (install dig/nslookup, or pass resolver=)")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        return None  # redirects are not followed: the proof must be served by the host itself


def default_fetcher(url: str, timeout: float = 10.0) -> Optional[str]:
    """GET ``url`` (no redirects, first 4 KiB). None on any error."""
    opener = urllib.request.build_opener(_NoRedirect())
    req = urllib.request.Request(url, headers={"User-Agent": "axoltek-ownership-check/1"})
    try:
        with opener.open(req, timeout=timeout) as resp:
            if getattr(resp, "status", 200) != 200:
                return None
            return resp.read(MAX_BODY).decode("utf-8", "replace")
    except (urllib.error.URLError, OSError, ValueError):
        return None


def default_address_resolver(name: str) -> List[str]:
    infos = socket.getaddrinfo(name, None, socket.AF_INET)
    return sorted({i[4][0] for i in infos})


# ---------------------------------------------------------------- verification ----
def _txt_has_token(values: Iterable[str], token: str) -> bool:
    want = expected_txt(token)
    return any(str(v).strip() == want for v in values)


def verify_domain(domain: str, token: str, resolver: Optional[TxtResolver] = None,
                  now: Optional[datetime] = None) -> OwnershipRecord:
    """DNS TXT proof for ``domain`` (covers its subdomains)."""
    resolver = resolver or default_txt_resolver
    d = _norm_name(domain)
    names = [f"{TXT_LABEL}.{d}", d]
    for n in names:
        try:
            vals = resolver(n)
        except Exception:
            vals = []
        if _txt_has_token(vals, token):
            return _record(d, "domain", "dns-txt", True, token, f'TXT "{expected_txt(token)}" found at {n}', names, now)
    return _record(d, "domain", "dns-txt", False, token, "TXT record not found at " + " or ".join(names), names, now)


def verify_well_known(host: str, token: str, fetcher: Optional[Fetcher] = None,
                      now: Optional[datetime] = None, schemes: Sequence[str] = ("https", "http")) -> OwnershipRecord:
    """/.well-known/axoltek-verify.txt proof for one host (name or IP)."""
    fetcher = fetcher or default_fetcher
    h = _norm_name(host)
    urls = [f"{s}://{h}{WELL_KNOWN_PATH}" for s in schemes]
    for u in urls:
        body = fetcher(u, 10.0)
        if body is None:
            continue
        lines = [l.strip() for l in body.splitlines() if l.strip()]
        if token.strip() in lines or expected_txt(token) in lines:
            return _record(h, "host", "well-known", True, token, f"token served at {u}", urls, now)
    return _record(h, "host", "well-known", False, token, "token not served at " + " or ".join(urls), urls, now)


def reverse_zone(net24) -> str:
    a, b, c, _ = str(net24.network_address).split(".")
    return f"{c}.{b}.{a}.in-addr.arpa"


def blocks_24(cidr: str) -> List[Any]:
    """The /24 blocks whose reverse zones must carry the proof for ``cidr`` (max /16)."""
    net = _net(cidr)
    if net.version != 4:
        raise ValueError("reverse-zone proof is IPv4 only")
    if net.prefixlen >= 24:
        return [net.supernet(new_prefix=24)] if net.prefixlen > 24 else [net]
    if net.prefixlen < 16:
        raise ValueError(f"{cidr} is broader than /16; split it (ownership is proven per /24 reverse zone)")
    return list(net.subnets(new_prefix=24))


def verify_ip_block(cidr: str, token: str, resolver: Optional[TxtResolver] = None,
                    now: Optional[datetime] = None) -> OwnershipRecord:
    """Reverse-zone TXT proof for every /24 of an IPv4 address or block."""
    resolver = resolver or default_txt_resolver
    net = _net(cidr)
    subject = str(net)
    checked: List[str] = []
    try:
        blocks = blocks_24(subject)
    except ValueError as exc:
        return _record(subject, "ipblock", "dns-txt-reverse", False, token, str(exc), checked, now)
    missing = []
    for b in blocks:
        zone = reverse_zone(b)
        names = [f"{TXT_LABEL}.{zone}", zone]
        checked.extend(names)
        found = False
        for n in names:
            try:
                vals = resolver(n)
            except Exception:
                vals = []
            if _txt_has_token(vals, token):
                found = True
                break
        if not found:
            missing.append(zone)
    if missing:
        return _record(subject, "ipblock", "dns-txt-reverse", False, token,
                       f"TXT record missing in reverse zone(s): {', '.join(missing[:8])}" + (" ..." if len(missing) > 8 else ""),
                       checked, now)
    return _record(subject, "ipblock", "dns-txt-reverse", True, token,
                   f"TXT found in {len(blocks)} reverse zone(s)", checked, now)


CLOUD_IDENTITY_COMMANDS = {
    # Fixed, read-only identity queries (never built from scan data or LLM output)
    "aws": ["aws", "sts", "get-caller-identity", "--query", "Account", "--output", "text"],
    "azure": ["az", "account", "show", "--query", "tenantId", "-o", "tsv"],
    "gcp": ["gcloud", "config", "get-value", "project"],
}


def observe_cloud_identity(provider: str, runner: Optional[Callable[..., Any]] = None) -> str:
    """Account/tenant id visible to the operator's own read-only credentials ('' if unknown)."""
    cmd = CLOUD_IDENTITY_COMMANDS.get(provider.lower())
    if not cmd:
        return ""
    runner = runner or subprocess.run
    try:
        out = runner(cmd, capture_output=True, text=True, errors="replace", timeout=30)
    except Exception:
        return ""
    return str(getattr(out, "stdout", "") or "").strip().splitlines()[0].strip() if getattr(out, "stdout", "") else ""


def record_cloud_tenant(provider: str, account_id: str, observed_account_id: str, token: str,
                        recorded_by: str, now: Optional[datetime] = None) -> OwnershipRecord:
    """Tenant/account match: the declared id equals the one the operator's read-only creds see."""
    subject = f"{provider.strip().lower()}:{account_id.strip().lower()}"
    ok = bool(CLOUD_RE.match(subject)) and bool(observed_account_id.strip()) and \
        observed_account_id.strip().lower() == account_id.strip().lower() and bool(str(recorded_by).strip())
    ev = (f"operator {recorded_by!s} recorded account/tenant '{observed_account_id.strip()}' from read-only credentials"
          if ok else f"declared '{account_id}' does not match observed '{observed_account_id}' (or no recorder)")
    return _record(subject, "cloud", "cloud-tenant", ok, token, ev, [subject], now, recorded_by=str(recorded_by or "") or None)


# ------------------------------------------------------------------------ cache ----
def cache_path(engagement_dir: Path) -> Path:
    return Path(engagement_dir) / CACHE_REL_PATH


def load_cache(engagement_dir: Path) -> Dict[str, Any]:
    """Cache contents; a missing or unreadable cache is an empty one (nothing verified)."""
    p = cache_path(engagement_dir)
    try:
        data = json.loads(p.read_text(encoding="utf-8-sig"))
        if isinstance(data, dict) and isinstance(data.get("records"), list):
            return data
    except (OSError, ValueError):
        pass
    return {"schema": SCHEMA, "records": []}


def save_cache(engagement_dir: Path, cache: Dict[str, Any]) -> Path:
    from axoltek.guard.lock import atomic_write_json

    cache = dict(cache)
    cache["schema"] = SCHEMA
    cache["updatedAt"] = _iso(datetime.now(timezone.utc))
    return atomic_write_json(cache_path(engagement_dir), cache)


def merge_records(cache: Dict[str, Any], records: Iterable[OwnershipRecord]) -> Dict[str, Any]:
    """Replace records with the same subject+kind+method; a failed re-check never erases a
    still-valid earlier success for the same subject (it is kept alongside)."""
    out = [r for r in cache.get("records", []) if isinstance(r, dict)]
    for rec in records:
        d = rec.to_dict()
        key = (d["subject"], d["kind"], d["method"])
        if d["verified"]:
            out = [r for r in out if (r.get("subject"), r.get("kind"), r.get("method")) != key]
        else:
            out = [r for r in out if not ((r.get("subject"), r.get("kind"), r.get("method")) == key and not r.get("verified"))]
        out.append(d)
    cache = dict(cache)
    cache["records"] = out
    return cache


# ------------------------------------------------------------------ scope walk ----
def subjects_from_scope(scope: Dict[str, Any]) -> List[Tuple[str, str]]:
    """(kind, subject) pairs that may need proof: public IP space, names, cloud accounts."""
    out: List[Tuple[str, str]] = []
    seen = set()

    def add(kind: str, subject: str) -> None:
        if (kind, subject) not in seen:
            seen.add((kind, subject))
            out.append((kind, subject))

    for c in scope.get("inScopeCidrs") or []:
        c = str(c).strip()
        if c and _is_cidr(c) and is_public_cidr(c):
            add("ipblock", str(_net(c)))
    for h in scope.get("inScopeHosts") or []:
        h = str(h).strip()
        if not h:
            continue
        if _is_ip(h):
            if is_public_ip(h):
                add("ipblock", str(_net(h)))
        elif HOST_RE.match(h):
            add("name", _norm_name(h))
    for d in scope.get("inScopeDomains") or []:
        d = str(d).strip()
        if d and HOST_RE.match(d.lstrip("*.")):
            add("domain", _norm_name(d))
    own = scope.get("ownership") or {}
    for d in (own.get("domains") or []) if isinstance(own, dict) else []:
        if HOST_RE.match(str(d).strip()):
            add("domain", _norm_name(str(d)))
    for acct in scope.get("cloudAccounts") or []:
        if isinstance(acct, dict) and acct.get("provider") and acct.get("accountId"):
            add("cloud", f"{str(acct['provider']).strip().lower()}:{str(acct['accountId']).strip().lower()}")
    return out


def verify_scope(scope: Dict[str, Any], engagement_dir: Path, resolver: Optional[TxtResolver] = None,
                 fetcher: Optional[Fetcher] = None, now: Optional[datetime] = None,
                 try_well_known: bool = True, write: bool = True) -> List[OwnershipRecord]:
    """Verify every subject of the scope that can be verified automatically and cache results.

    Cloud accounts are not verified here (they need an operator recording, see
    ``record_cloud_tenant``). Only names/addresses listed in scope are ever contacted.
    """
    token = scope_token(scope)
    if not token:
        raise ValueError("scope.json has no ownership.token. In the app, open AI-Adversary Defence > Ownership verification (public targets) and press Create token (if missing) "
                         "(Advanced: Test-Ownership.ps1 -NewToken or python -m axoltek.ownership.verify new-token)")
    records: List[OwnershipRecord] = []
    for kind, subject in subjects_from_scope(scope):
        if kind == "ipblock":
            rec = verify_ip_block(subject, token, resolver, now)
            if not rec.verified and try_well_known and subject.endswith("/32"):
                wk = verify_well_known(subject[:-3], token, fetcher, now)
                if wk.verified:
                    rec = wk
            records.append(rec)
        elif kind == "domain":
            records.append(verify_domain(subject, token, resolver, now))
        elif kind == "name":
            rec = verify_domain(subject, token, resolver, now)
            if not rec.verified and try_well_known:
                wk = verify_well_known(subject, token, fetcher, now)
                if wk.verified:
                    rec = wk
            records.append(rec)
    if write:
        save_cache(engagement_dir, merge_records(load_cache(engagement_dir), records))
    return records


# ------------------------------------------------------------- guard decision ----
@dataclass
class OwnershipDecision:
    ok: bool
    public: bool
    reason: str
    hint: str = ""


def _valid_records(cache: Dict[str, Any], token: str, now: datetime) -> List[Dict[str, Any]]:
    tsha = token_sha256(token)
    return [r for r in cache.get("records", []) if record_is_valid(r, tsha, now)]


def _name_covered(name: str, recs: List[Dict[str, Any]]) -> bool:
    n = _norm_name(name)
    for r in recs:
        subj = _norm_name(str(r.get("subject") or ""))
        if not subj:
            continue
        if r.get("kind") == "domain" and (n == subj or n.endswith("." + subj)):
            return True
        if r.get("kind") == "host" and n == subj:
            return True
    return False


def _ip_blocks(recs: List[Dict[str, Any]]) -> List[Any]:
    nets = []
    for r in recs:
        if r.get("kind") == "ipblock":
            try:
                nets.append(_net(str(r.get("subject"))))
            except ValueError:
                continue
    return nets


def _cidr_covered(cidr: str, recs: List[Dict[str, Any]]) -> bool:
    net = _net(cidr)
    hosts = {str(r.get("subject")).strip() for r in recs if r.get("kind") == "host"}
    if net.prefixlen == net.max_prefixlen and str(net.network_address) in hosts:
        return True
    blocks = _ip_blocks(recs)
    units = [net] if net.prefixlen >= 24 else list(net.subnets(new_prefix=24))
    return all(any(u.version == b.version and u.subnet_of(b) for b in blocks) for u in units)


def required_record_hint(target: str, token: str, kind: str = "network") -> str:
    """Exactly what the operator must publish for ``target``."""
    tok = token or "<token: run Test-Ownership.ps1 -NewToken first>"
    want = expected_txt(tok)
    if kind == "cloud":
        return (f"record the tenant/account id seen by your own read-only credentials: "
                f"Test-Ownership.ps1 -RecordCloud -CloudTarget {target} -ObservedAccountId <id> -RecordedBy <name>")
    host = host_of(target)
    if _is_cidr(host) or _is_ip(host):
        try:
            zones = [reverse_zone(b) for b in blocks_24(host)]
        except ValueError as exc:
            return str(exc)
        extra = f" (and {len(zones) - 1} more /24 zone(s))" if len(zones) > 1 else ""
        alt = (f", or serve http(s)://{host}{WELL_KNOWN_PATH} containing {tok}" if _is_ip(host) else "")
        return (f'add DNS TXT "{want}" at {TXT_LABEL}.{zones[0]}{extra}{alt}; then run Test-Ownership.ps1 -Verify')
    n = _norm_name(host)
    labels = n.split(".")
    parent = ".".join(labels[-2:]) if len(labels) > 2 else n
    return (f'add DNS TXT "{want}" at {TXT_LABEL}.{n} (or at {TXT_LABEL}.{parent} to cover all of {parent}), '
            f"or serve https://{n}{WELL_KNOWN_PATH} containing {tok}; then run Test-Ownership.ps1 -Verify")


def check_target(target: str, scope: Dict[str, Any], cache: Dict[str, Any], *, now: Optional[datetime] = None,
                 tier: int = 1, resolved_ips: Optional[Sequence[str]] = None,
                 address_resolver: Optional[AddressResolver] = None, kind: str = "network") -> OwnershipDecision:
    """Ownership decision for one guard target (mirrors Get-OwnershipIssue in Invoke-SafeScan.ps1).

    ``tier`` is accepted for parity: private targets are exempt at every tier, public and cloud
    targets need proof at every tier.
    """
    now = now or datetime.now(timezone.utc)
    if kind in ("path", "image"):
        return OwnershipDecision(True, False, "local path / image reference: no ownership proof needed")
    token = scope_token(scope)
    if kind == "cloud":
        subject = target.strip().lower()
        if not CLOUD_RE.match(subject):
            return OwnershipDecision(False, True, f"cloud target '{target}' is not '<provider>:<account id>'")
        if not token:
            return OwnershipDecision(False, True, "scope.json has no ownership.token", required_record_hint(target, "", "cloud"))
        recs = _valid_records(cache, token, now)
        if any(r.get("kind") == "cloud" and str(r.get("subject")).lower() == subject for r in recs):
            return OwnershipDecision(True, True, f"cloud account {subject} ownership recorded")
        return OwnershipDecision(False, True, f"cloud target {subject} has no valid (< {REVERIFY_DAYS} days) tenant/account match",
                                 required_record_hint(target, token, "cloud"))
    host = host_of(target)
    if _is_cidr(host):
        public = is_public_cidr(host)
    elif _is_ip(host):
        public = is_public_ip(host)
    else:
        ips = list(resolved_ips) if resolved_ips is not None else None
        if ips is None:
            try:
                ips = (address_resolver or default_address_resolver)(host)
            except Exception:
                ips = []
        if not ips:
            return OwnershipDecision(False, False, f"hostname {host} does not resolve; ownership cannot be decided (fail closed)")
        public = any(is_public_ip(i) for i in ips)
    if not public:
        return OwnershipDecision(True, False, "private or non-routable target: no ownership proof needed")
    if not token:
        return OwnershipDecision(False, True, "public target needs ownership proof but scope.json has no ownership.token",
                                 required_record_hint(target, "", kind))
    recs = _valid_records(cache, token, now)
    if _is_cidr(host) or _is_ip(host):
        try:
            covered = _cidr_covered(host, recs)
        except ValueError:
            covered = False
    else:
        covered = _name_covered(host, recs)
    if covered:
        return OwnershipDecision(True, True, f"ownership of {host} verified (< {REVERIFY_DAYS} days)")
    return OwnershipDecision(False, True, f"public target {host} has no valid ownership verification (< {REVERIFY_DAYS} days)",
                             required_record_hint(target, token, kind))


# -------------------------------------------------------------------------- CLI ----
def _load_scope(path: Path) -> Dict[str, Any]:
    return json.loads(Path(path).read_text(encoding="utf-8-sig"))


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m axoltek.ownership.verify", description=__doc__.splitlines()[0])
    ap.add_argument("command", choices=["new-token", "verify", "status", "record-cloud", "check"])
    ap.add_argument("--scope", default="engagement/scope.json")
    ap.add_argument("--engagement", default="")
    ap.add_argument("--target", default="")
    ap.add_argument("--tier", type=int, default=1)
    ap.add_argument("--cloud-target", default="", help="<provider>:<account id> (record-cloud)")
    ap.add_argument("--observed", default="", help="account/tenant id seen by your read-only credentials")
    ap.add_argument("--observe", action="store_true", help="query it with the provider CLI (read-only identity call)")
    ap.add_argument("--recorded-by", default="")
    ap.add_argument("--no-well-known", action="store_true")
    a = ap.parse_args(argv)
    scope_path = Path(a.scope)
    eng = Path(a.engagement) if a.engagement else scope_path.parent
    if a.command == "new-token":
        tok, created = ensure_token(scope_path)
        print(("Created" if created else "Existing") + f" ownership token: {tok}")
        print(f'Publish DNS TXT "{expected_txt(tok)}" at {TXT_LABEL}.<your-domain>, or serve it at https://<host>{WELL_KNOWN_PATH}.')
        return 0
    scope = _load_scope(scope_path)
    if a.command == "verify":
        try:
            recs = verify_scope(scope, eng, try_well_known=not a.no_well_known)
        except ValueError as exc:
            print(f"FAIL: {exc}")
            return 1
        for r in recs:
            print(f"  {'PASS' if r.verified else 'FAIL'}  {r.kind:8} {r.subject}: {r.evidence}")
        return 0 if all(r.verified for r in recs) else 1
    if a.command == "record-cloud":
        if ":" not in a.cloud_target:
            print("FAIL: --cloud-target must be <provider>:<account id>")
            return 1
        prov, acct = a.cloud_target.split(":", 1)
        observed = a.observed or (observe_cloud_identity(prov) if a.observe else "")
        rec = record_cloud_tenant(prov, acct, observed, scope_token(scope), a.recorded_by)
        save_cache(eng, merge_records(load_cache(eng), [rec]))
        print(f"  {'PASS' if rec.verified else 'FAIL'}  cloud {rec.subject}: {rec.evidence}")
        return 0 if rec.verified else 1
    if a.command == "check":
        kind = "cloud" if CLOUD_RE.match(a.target) else "network"
        d = check_target(a.target, scope, load_cache(eng), tier=a.tier, kind=kind)
        print(("OK: " if d.ok else "REFUSED: ") + d.reason + (f"\n  -> {d.hint}" if d.hint else ""))
        return 0 if d.ok else 2
    cache = load_cache(eng)
    tok = scope_token(scope)
    tsha = token_sha256(tok) if tok else ""
    now = datetime.now(timezone.utc)
    for r in cache.get("records", []):
        state = "VALID" if tok and record_is_valid(r, tsha, now) else "INVALID/EXPIRED"
        print(f"  {state:15} {r.get('kind', ''):8} {r.get('subject', '')} ({r.get('method', '')}, verified {r.get('verifiedAt', '')})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
