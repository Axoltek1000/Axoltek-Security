# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Signed approval tickets (design section 7.1, docs/dev/SWARM-WAVE3-CONTRACT.md 2.3, 2.4, 3.1).

A person's decision in the GUI ("approve", "skip", "reject") is written as a **ticket**: a record in
``<engagement>/swarm/hitl-decisions.jsonl`` signed with an Ed25519 key that the GUI process creates in
memory (:class:`SessionSigner`). The private key never leaves that object: it is never written to disk,
logged, pickled, copied or handed to a child process. Children (the swarm, the runner) receive only the
public key, as one line on their standard input (:meth:`SessionSigner.stdin_line`).

The swarm runs an approved step only when :func:`verify_ticket` accepts the ticket against the key the
CURRENT process received on stdin. Signatures let the swarm notice a ticket another program wrote or
changed; they cannot stop a program running as the same user from doing other harm (design 7.5).

Nothing in this module touches the network, the operating system or a key folder.
"""

from __future__ import annotations

import base64
import hashlib
import re
import unicodedata
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, Iterable, Optional, Set, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from axoltek.trust.keys import canonical_json

TICKET_SCHEMA = "axoltek.swarm.ticket/1"
#: Ticket lifetime per tier (matches the catalogue rules): 24 h for Tier 2, 4 h for Tier 3.
EXPIRY_S = {2: 86400, 3: 14400}
STDIN_PREFIX = "AXOLTEK-TICKET-KEY v1"
#: Clock difference tolerated between the GUI and the swarm when a ticket's issue time is in the future.
CLOCK_SKEW_S = 300

#: Every reason :func:`verify_ticket` can give (``swarm.ticket.<reason>`` message keys).
REASONS = ("ok", "malformed", "unknown_key", "bad_signature", "args_mismatch", "run_mismatch", "item_mismatch",
           "tier_mismatch", "expired", "used", "rejected", "one_approver", "same_person", "no_phone_confirm")

KINDS = ("decision", "first_approval")
DECISIONS = ("APPROVE", "REJECT", "SKIP")
_HEX16 = re.compile(r"^[0-9a-f]{16}$")
_TICKET_ID = re.compile(r"^T-[0-9a-f]{16}$")
_SHA = re.compile(r"^[0-9a-f]{64}$")
_STDIN_RE = re.compile(r"^AXOLTEK-TICKET-KEY v1 ([0-9a-f]{16}) ([A-Za-z0-9+/]{43}=)$")
#: Fields that are NOT covered by the signature (the signature itself and the chain link).
UNSIGNED_FIELDS = ("sig", "prev_entry_sha256")
REQUIRED_FIELDS = ("schema", "seq", "ticket_id", "kind", "item_id", "card_id", "run_id", "engagement_id",
                   "action_id", "asset", "argsSha256", "tier", "decision", "approvers", "issued_at",
                   "expires_at", "key_id", "sig")


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_ts(value: Any) -> Optional[datetime]:
    """A zone-qualified ISO-8601 time, or None."""
    if not isinstance(value, str) or not value.strip() or len(value) > 40:
        return None
    try:
        dt = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo is not None else None


def _now(now: Optional[datetime]) -> datetime:
    return now if isinstance(now, datetime) and now.tzinfo is not None else datetime.now(timezone.utc)


def key_id_for(public_raw: bytes) -> str:
    """16 hex characters identifying a session public key (SHA-256 of the raw 32 bytes)."""
    return hashlib.sha256(public_raw).hexdigest()[:16]


class SessionSigner:
    """The GUI's per-process ticket key. The private key lives only inside this object.

    No method returns the private bytes; ``repr`` hides them; pickling, copying and deep-copying raise
    ``TypeError`` (so the key cannot leak into a settings file, a child process or a log by accident).
    """

    __slots__ = ("_priv", "_key_id", "_public_b64")

    def __init__(self, _private: Any = None, _token: Any = None):
        if _token is not _GEN_TOKEN or not isinstance(_private, ed25519.Ed25519PrivateKey):
            raise TypeError("use SessionSigner.generate()")
        raw = _private.public_key().public_bytes(encoding=serialization.Encoding.Raw,
                                                 format=serialization.PublicFormat.Raw)
        object.__setattr__(self, "_priv", _private)
        object.__setattr__(self, "_key_id", key_id_for(raw))
        object.__setattr__(self, "_public_b64", base64.b64encode(raw).decode("ascii"))

    @classmethod
    def generate(cls) -> "SessionSigner":
        return cls(ed25519.Ed25519PrivateKey.generate(), _GEN_TOKEN)

    @property
    def key_id(self) -> str:
        return self._key_id

    @property
    def public_b64(self) -> str:
        return self._public_b64

    def public_key(self) -> ed25519.Ed25519PublicKey:
        return self._priv.public_key()

    def stdin_line(self) -> str:
        """``AXOLTEK-TICKET-KEY v1 <key_id> <public_b64>\\n``: the only thing a child ever receives."""
        return f"{STDIN_PREFIX} {self._key_id} {self._public_b64}\n"

    def sign(self, body: Dict[str, Any]) -> str:
        """Base64 Ed25519 signature over ``canonical_json(body)``."""
        return base64.b64encode(self._priv.sign(canonical_json(body))).decode("ascii")

    def __setattr__(self, name: str, value: Any) -> None:
        raise AttributeError("SessionSigner is read-only")

    def __repr__(self) -> str:
        return f"<SessionSigner key_id={self._key_id} (private key hidden)>"

    __str__ = __repr__

    def __reduce__(self):
        raise TypeError("SessionSigner cannot be pickled or copied")

    def __reduce_ex__(self, protocol):
        raise TypeError("SessionSigner cannot be pickled or copied")

    def __getstate__(self):
        raise TypeError("SessionSigner cannot be pickled or copied")

    def __copy__(self):
        raise TypeError("SessionSigner cannot be copied")

    def __deepcopy__(self, memo):
        raise TypeError("SessionSigner cannot be copied")


_GEN_TOKEN = object()


def args_sha256(action_id: str, asset: Optional[str], args: Dict[str, Any]) -> str:
    """SHA-256 hex of ``canonical_json({"action_id", "asset", "args"})``.

    Probe args are ``{"port": int, "probe_type": "HTTP-GET"}``. Raises ValueError for values that
    cannot be hashed canonically."""
    if not isinstance(action_id, str) or not isinstance(args, dict):
        raise ValueError("bad action or args")
    return hashlib.sha256(canonical_json({"action_id": action_id, "asset": asset, "args": args})).hexdigest()


def parse_stdin_key(line: Any) -> Optional[Dict[str, Any]]:
    """``{"key_id", "public_key", "public_b64"}`` for a well-formed stdin key line, else None."""
    if isinstance(line, bytes):
        try:
            line = line.decode("ascii")
        except UnicodeDecodeError:
            return None
    if not isinstance(line, str) or len(line) > 200:
        return None
    m = _STDIN_RE.fullmatch(line.strip("\r\n"))
    if not m:
        return None
    try:
        raw = base64.b64decode(m.group(2), validate=True)
        if len(raw) != 32 or key_id_for(raw) != m.group(1):
            return None
        pub = ed25519.Ed25519PublicKey.from_public_bytes(raw)
    except Exception:
        return None
    return {"key_id": m.group(1), "public_key": pub, "public_b64": m.group(2)}


def public_key_from_b64(public_b64: Any) -> Optional[ed25519.Ed25519PublicKey]:
    try:
        raw = base64.b64decode(str(public_b64), validate=True)
        return ed25519.Ed25519PublicKey.from_public_bytes(raw) if len(raw) == 32 else None
    except Exception:
        return None


#: Look-alike letters (Cyrillic / Greek / fullwidth already folded by NFKC) mapped to the Latin letter they
#: imitate, in the spirit of the Unicode confusable skeleton (UTS #39): "Аlex" with a Cyrillic A is the same
#: person as "Alex". Lower-case targets (applied after case folding).
_CONFUSABLES = {
    # Cyrillic
    "а": "a", "в": "b", "с": "c", "д": "d", "е": "e", "ё": "e", "һ": "h", "і": "i", "ї": "i", "ј": "j",
    "к": "k", "ӏ": "l", "м": "m", "н": "h", "о": "o", "р": "p", "ԛ": "q", "г": "r", "ѕ": "s", "т": "t",
    "у": "y", "ү": "y", "х": "x", "ԝ": "w", "ь": "b", "п": "n", "ɡ": "g",
    # Greek
    "α": "a", "β": "b", "ε": "e", "η": "n", "ι": "i", "κ": "k", "ν": "v", "ο": "o", "ρ": "p", "τ": "t",
    "υ": "u", "χ": "x", "γ": "y", "ϲ": "c", "ϳ": "j", "μ": "u",
    # Latin look-alikes outside a-z
    "ı": "i", "ȷ": "j", "ł": "l", "ø": "o", "đ": "d", "ħ": "h", "ŀ": "l", "ʀ": "r", "ꞵ": "b",
}


def name_key(value: Any) -> str:
    """Identity key for "same person" checks: NFKD, accents removed, case folded, look-alike letters mapped to
    the Latin letter they imitate, letters and digits only.

    Stricter than plain case folding: "José Example", "jose  example" and "Аlex" (Cyrillic A) vs "Alex" are
    each the same person."""
    text = unicodedata.normalize("NFKD", str(value or ""))
    text = "".join(ch for ch in text if not unicodedata.combining(ch))
    text = unicodedata.normalize("NFKC", text).casefold()
    text = "".join(_CONFUSABLES.get(ch, ch) for ch in text)
    return "".join(ch for ch in text if ch.isalnum())


def _script(ch: str) -> str:
    """Rough script of a letter from its Unicode name (LATIN, CYRILLIC, GREEK, CJK ...)."""
    try:
        name = unicodedata.name(ch)
    except ValueError:
        return "OTHER"
    first = name.split(" ", 1)[0]
    if first in ("CJK", "HIRAGANA", "KATAKANA", "HALFWIDTH", "IDEOGRAPHIC"):
        return "CJK"                       # Japanese mixes kanji and kana in one name
    if first in ("FULLWIDTH",):
        return "LATIN"
    return first


def mixed_script(value: Any) -> bool:
    """True when a name's letters come from more than one script (for example Latin with one Cyrillic
    letter), the usual trick to look like a different person. CJK and kana count as one script."""
    scripts = {_script(ch) for ch in str(value or "") if ch.isalpha()}
    return len(scripts) > 1


#: Role, system and tool words that are never a person's name on an approval (compared via :func:`name_key`).
_NOT_A_PERSON = frozenset((
    "admin", "administrator", "root", "system", "sys", "user", "users", "owner", "gui", "app", "ai", "llm",
    "bot", "agent", "assistant", "swarm", "conductor", "warden", "approver", "approvers", "operator", "human",
    "guest", "test", "tester", "me", "myself", "self", "nobody", "anonymous", "anon", "unknown", "service",
    "auto", "automatic", "policy", "computer", "localsystem", "networkservice", "localservice", "someone",
    "na", "none", "null", "yes", "ok", "approve", "approved"))
#: The only non-person label a ticket may carry: a REJECT / SKIP made without typing a name.
NO_NAME_LABEL = "gui"


def is_real_name(value: Any) -> bool:
    """A typed full name of a real person (Wave 0 approver rules: no placeholder, AI model, detector
    or bare role word). Fails closed."""
    try:
        if not isinstance(value, str) or not value.strip() or len(value) > 120:
            return False
        if any(unicodedata.category(c) in ("Cc", "Cf") for c in value):
            return False
        if mixed_script(value):
            return False                   # "Аlex Example" with a Cyrillic A is not a different person
        if name_key(value) in _NOT_A_PERSON:
            return False
        from axoltek.response import governance as gov
        return bool(gov.is_human_name(value)) and len(name_key(value)) >= 2
    except Exception:
        return False


def signed_body(ticket: Dict[str, Any]) -> Dict[str, Any]:
    return {k: v for k, v in ticket.items() if k not in UNSIGNED_FIELDS}


def build_ticket(signer: SessionSigner, *, seq: int, kind: str, item: Dict[str, Any], decision: str,
                 approvers: Iterable[Dict[str, Any]], engagement_id: str, now: Optional[datetime] = None,
                 ticket_id: Optional[str] = None) -> Dict[str, Any]:
    """A signed ticket for one queue item (no chain link yet). Raises ValueError on bad input."""
    if kind not in KINDS or decision not in DECISIONS:
        raise ValueError("bad kind or decision")
    tier = int(item.get("tier") or 0)
    if tier not in EXPIRY_S:
        raise ValueError("tickets exist for tier 2 and 3 only")
    issued = _now(now).replace(microsecond=0)
    import secrets
    body = {
        "schema": TICKET_SCHEMA, "seq": int(seq), "ticket_id": ticket_id or ("T-" + secrets.token_hex(8)),
        "kind": kind, "item_id": str(item.get("id") or ""), "card_id": str(item.get("card_id") or ""),
        "run_id": str(item.get("run_id") or ""), "engagement_id": str(engagement_id or ""),
        "action_id": str(item.get("action_id") or ""), "asset": item.get("asset"),
        "argsSha256": str(item.get("argsSha256") or ""), "tier": tier, "decision": decision,
        "approvers": [dict(a) for a in approvers],
        "issued_at": _iso(issued), "expires_at": _iso(issued + timedelta(seconds=EXPIRY_S[tier])),
        "key_id": signer.key_id,
    }
    body["sig"] = signer.sign(body)
    return body


def _malformed(ticket: Any) -> bool:
    if not isinstance(ticket, dict) or ticket.get("schema") != TICKET_SCHEMA:
        return True
    if any(k not in ticket for k in REQUIRED_FIELDS):
        return True
    if not isinstance(ticket.get("ticket_id"), str) or not _TICKET_ID.fullmatch(ticket["ticket_id"]):
        return True
    if ticket.get("kind") not in KINDS or ticket.get("decision") not in DECISIONS:
        return True
    tier = ticket.get("tier")
    if isinstance(tier, bool) or tier not in EXPIRY_S:
        return True
    if not isinstance(ticket.get("key_id"), str) or not _HEX16.fullmatch(ticket["key_id"]):
        return True
    if not isinstance(ticket.get("sig"), str) or len(ticket["sig"]) > 200:
        return True
    if not isinstance(ticket.get("argsSha256"), str) or not _SHA.fullmatch(ticket["argsSha256"]):
        return True
    appr = ticket.get("approvers")
    if not isinstance(appr, list) or not 1 <= len(appr) <= 4:
        return True
    for a in appr:
        if not isinstance(a, dict) or a.get("via") not in ("gui", "phone-link"):
            return True
        if not is_real_name(a.get("name")) and not (
                ticket.get("decision") != "APPROVE" and len(appr) == 1 and a.get("name") == NO_NAME_LABEL):
            return True
    if parse_ts(ticket.get("issued_at")) is None or parse_ts(ticket.get("expires_at")) is None:
        return True
    return False


def verify_ticket(ticket: Any, *, trusted: Dict[str, Any], item: Dict[str, Any], used: Set[str],
                  now: Optional[datetime] = None,
                  cosign_check: Optional[Callable[[str, str], bool]] = None,
                  engagement_id: Optional[str] = None) -> Tuple[bool, str]:
    """Is ``ticket`` a valid, unused APPROVE for exactly this queue ``item``?

    ``trusted`` maps key ids to Ed25519 public keys (execution passes only the current process's stdin
    key). ``cosign_check(cosign_id, card_id)`` confirms the phone-link second approval of a Tier-3
    ticket; without it a Tier-3 ticket is refused (``no_phone_confirm``). ``engagement_id`` (the consumer
    passes the one in scope.json) must equal the ticket's signed engagement id, else ``item_mismatch``: a
    ticket copied into another engagement's queue does not verify there. Returns ``(ok, reason)`` with
    ``reason`` one of :data:`REASONS` (the message key is ``"swarm.ticket." + reason``). Never raises.
    """
    try:
        return _verify(ticket, trusted, item, used, _now(now), cosign_check, engagement_id)
    except Exception:
        return False, "malformed"


def _verify(ticket: Any, trusted: Dict[str, Any], item: Dict[str, Any], used: Set[str], now: datetime,
            cosign_check: Optional[Callable[[str, str], bool]],
            engagement_id: Optional[str] = None) -> Tuple[bool, str]:
    if _malformed(ticket) or not isinstance(item, dict):
        return False, "malformed"
    pub = (trusted or {}).get(ticket["key_id"])
    if pub is None:
        return False, "unknown_key"
    try:
        pub.verify(base64.b64decode(ticket["sig"], validate=True), canonical_json(signed_body(ticket)))
    except (InvalidSignature, ValueError, TypeError):
        return False, "bad_signature"
    if ticket["decision"] != "APPROVE":
        return False, "rejected"
    if ticket.get("item_id") != item.get("id") or ticket.get("card_id") != item.get("card_id") \
            or ticket.get("action_id") != item.get("action_id") or ticket.get("asset") != item.get("asset"):
        return False, "item_mismatch"
    if engagement_id is not None and (not engagement_id or ticket.get("engagement_id") != engagement_id):
        return False, "item_mismatch"
    if ticket.get("run_id") != item.get("run_id"):
        return False, "run_mismatch"
    if ticket["tier"] != item.get("tier"):
        return False, "tier_mismatch"
    try:
        recomputed = args_sha256(str(item.get("action_id")), item.get("asset"), item.get("args"))
    except Exception:
        return False, "args_mismatch"
    if ticket["argsSha256"] != item.get("argsSha256") or ticket["argsSha256"] != recomputed:
        return False, "args_mismatch"
    issued, expires = parse_ts(ticket["issued_at"]), parse_ts(ticket["expires_at"])
    if issued > now + timedelta(seconds=CLOCK_SKEW_S) or now >= expires \
            or (expires - issued).total_seconds() > EXPIRY_S[ticket["tier"]] + 1:
        return False, "expired"
    item_exp = parse_ts(item.get("expires_at"))
    if item_exp is None or now >= item_exp:
        return False, "expired"
    if ticket["ticket_id"] in (used or set()):
        return False, "used"
    approvers = ticket["approvers"]
    if ticket["tier"] == 2:
        if ticket["kind"] != "decision":
            return False, "one_approver"
        if approvers[0].get("via") != "gui":
            return False, "malformed"
        return True, "ok"
    # Tier 3: two genuinely different people, the second only by phone link.
    if ticket["kind"] != "decision" or len(approvers) != 2:
        return False, "one_approver"
    first, second = approvers
    if name_key(first.get("name")) == name_key(second.get("name")):
        return False, "same_person"
    if first.get("via") != "gui" or second.get("via") != "phone-link":
        return False, "no_phone_confirm"
    cid = second.get("cosign_id")
    if not isinstance(cid, str) or cosign_check is None:
        return False, "no_phone_confirm"
    try:
        if cosign_check(cid, str(item.get("card_id") or "")) is not True:
            return False, "no_phone_confirm"
    except Exception:
        return False, "no_phone_confirm"
    return True, "ok"
