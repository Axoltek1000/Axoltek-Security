# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""
Axoltek Model Policy Manager
============================
Enforces jurisdiction and security policy constraints on AI model execution:
national-origin limits (e.g. Five-Eyes aligned), privacy alignment (EU/GDPR),
on-prem OpenAI-compatible cluster boundaries (vLLM / SGLang / llama.cpp), and
air-gapped network egress boundaries. The profiles are self-assessed alignment
checks; they are not a certification and do not establish legal compliance.
"""

from __future__ import annotations

import json
import os
import warnings
from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

#: Reason returned when a model meets the selected profile. Deliberately not "Compliant":
#: the profiles are self-assessed alignment checks, not certifications.
POLICY_OK_REASON = "Meets selected policy (self-assessed)"

#: Policy tag ids renamed in 1.0.0 (design C section 5): "*-compliant" overclaimed, so the ids now say "aligned".
#: Old ids are still accepted on input (model catalogs, profile files and scope files written before the rename)
#: for one release.
LEGACY_TAG_ALIASES: Dict[str, str] = {
    "five-eyes-compliant": "five-eyes-aligned",
    "eu-compliant": "eu-aligned",
}

#: Short policy aliases accepted alongside canonical profile keys in data/model-policy-profiles.json.
POLICY_ID_ALIASES: Dict[str, str] = {
    "five-eyes": "five-eyes-gov",
    "eu": "eu-regulated",
    "air-gapped": "air-gapped-local-only",
}


#: ``allowedEndpoints`` tokens for on-prem OpenAI-compatible clusters (documented in
#: data/model-policy-profiles.json ``endpointTokens``). A profile must list a token explicitly before a cluster in
#: that address class may be used; anything else (e.g. an allowlisted public host) must match a listed URL exactly.
ONPREM_LOOPBACK_TOKEN = "onprem-loopback"
ONPREM_PRIVATE_LAN_TOKEN = "onprem-private-lan"

#: Address class (as reported by axoltek.llm.openai_compat) -> the token a profile must list for it.
#: "unknown" is a hostname that was checked without DNS: it can only ever connect to a vetted LAN address later
#: (hostnames that resolve to loopback are refused), so it needs the private-LAN token.
ONPREM_CLASS_TOKENS: Dict[str, str] = {
    "loopback": ONPREM_LOOPBACK_TOKEN,
    "private-lan": ONPREM_PRIVATE_LAN_TOKEN,
    "cgnat": ONPREM_PRIVATE_LAN_TOKEN,
    "unknown": ONPREM_PRIVATE_LAN_TOKEN,
}


def normalize_tag(tag: str) -> str:
    """Map a legacy policy tag id to its current id; other tags are returned unchanged."""
    t = str(tag)
    return LEGACY_TAG_ALIASES.get(t, t)


def normalize_tags(tags: Iterable[str]) -> List[str]:
    """Normalise a tag list (legacy ids mapped, order kept, duplicates dropped)."""
    out: List[str] = []
    for t in tags or []:
        n = normalize_tag(t)
        if n not in out:
            out.append(n)
    return out


class _TagList(list):
    """A list of current tag ids whose membership test also accepts the legacy id of a tag (one release)."""

    def __contains__(self, item: object) -> bool:  # type: ignore[override]
        return list.__contains__(self, normalize_tag(item) if isinstance(item, str) else item)


#: Values of the catalogue's ``commercial_use`` field (data/model-catalog.json ``licenseFields``). A model without a
#: recognised value counts as ``unverified``.
COMMERCIAL_USE_VALUES: Tuple[str, ...] = ("allowed", "restricted", "non-commercial-only")
COMMERCIAL_USE_UNVERIFIED = "unverified"

#: Licence gate a profile gets when its file does not set one: business use only. Every built-in profile is meant for
#: business or government use, so non-commercial, research-only and unverified models are refused (fail closed).
DEFAULT_ALLOWED_COMMERCIAL_USE: Tuple[str, ...] = ("allowed", "restricted")
DEFAULT_EXCLUDED_LICENSE_CLASSES: Tuple[str, ...] = ("noncommercial", "research_only", "unverified")


def model_commercial_use(model: Dict[str, Any]) -> str:
    """The model's ``commercial_use`` value, or ``"unverified"`` when it is missing or not a known value."""
    v = str((model or {}).get("commercial_use") or "").strip().lower()
    return v if v in COMMERCIAL_USE_VALUES else COMMERCIAL_USE_UNVERIFIED


def model_license_class(model: Dict[str, Any]) -> str:
    """The model's ``license_class``; ``"unverified"`` when missing and its commercial use is not recorded either."""
    v = str((model or {}).get("license_class") or "").strip().lower()
    if v:
        return v
    return COMMERCIAL_USE_UNVERIFIED if model_commercial_use(model) == COMMERCIAL_USE_UNVERIFIED else ""


@dataclass
class PolicyProfile:
    id: str
    name: str
    description: str
    prohibited_origins: List[str]
    required_tags: List[str]
    allowed_providers: List[str]
    allowed_endpoints: List[str]
    allow_model_pull: bool = True
    #: Catalogue ``commercial_use`` values this profile accepts. ``None`` (only for profiles built in code) means no
    #: licence gate; ``load_policy_profiles`` always sets a list (the safe default when the file omits it).
    allowed_commercial_use: Optional[List[str]] = None
    excluded_license_classes: Optional[List[str]] = None
    excluded_license_restrictions: Optional[List[str]] = None

    def __post_init__(self) -> None:
        self.required_tags = _TagList(normalize_tags(self.required_tags))

    def licence_decision(self, model: Dict[str, Any]) -> Tuple[bool, str]:
        """Licence half of :meth:`meets_profile`: refuse a model whose licence conflicts with this profile."""
        mid = str((model or {}).get("id", "") or "")
        lic = str((model or {}).get("license", "") or "unknown")
        if self.allowed_commercial_use is not None:
            cu = model_commercial_use(model)
            if cu not in [str(x).lower() for x in self.allowed_commercial_use]:
                if cu == COMMERCIAL_USE_UNVERIFIED:
                    return False, (f"Model '{mid}' has no verified licence record; policy '{self.id}' only permits "
                                   "models whose licence is recorded in the catalogue.")
                return False, (f"Model '{mid}' licence '{lic}' is {cu}; policy '{self.id}' is for business or "
                               "government use and does not permit it.")
        if self.excluded_license_classes:
            lc = model_license_class(model)
            if lc and lc in [str(x).lower() for x in self.excluded_license_classes]:
                return False, f"Model '{mid}' licence '{lic}' ({lc}) is not permitted by policy '{self.id}'."
        if self.excluded_license_restrictions:
            have = {str(x).lower() for x in ((model or {}).get("license_restrictions") or [])}
            hit = sorted(have & {str(x).lower() for x in self.excluded_license_restrictions})
            if hit:
                return False, (f"Model '{mid}' licence '{lic}' has a restriction ({', '.join(hit)}) that conflicts "
                               f"with policy '{self.id}'.")
        return True, POLICY_OK_REASON

    def meets_profile(self, model: Dict[str, Any], *, backend: Optional[str] = None) -> tuple[bool, str]:
        """Check whether a model definition meets this (self-assessed) policy profile.

        Returns ``(ok, reason)``. Legacy tag ids on either side are mapped through ``LEGACY_TAG_ALIASES``.
        When ``backend`` is supplied (e.g. ``"openai_compat"``), validates that both the policy profile and
        the model's ``supportedBackends`` permit that backend. The licence gate (:meth:`licence_decision`) is
        checked as well: a model whose catalogue licence conflicts with the profile never meets it.
        """
        origin = str(model.get("origin", "")).upper()
        if origin in [o.upper() for o in self.prohibited_origins]:
            return False, f"Model origin '{origin}' is prohibited by policy '{self.id}'"

        provider = str(backend or model.get("provider", "")).strip().lower()
        if self.allowed_providers and provider not in [p.lower() for p in self.allowed_providers]:
            return False, f"Provider '{provider}' is not permitted by policy '{self.id}'"

        if backend is not None:
            supported = model.get("supportedBackends")
            if isinstance(supported, list) and supported:
                sup_lower = [str(b).strip().lower() for b in supported]
                if provider not in sup_lower:
                    return False, f"Model '{model.get('id', '')}' does not support backend '{provider}'"

        model_tags = set(normalize_tags(model.get("policyTags", [])))
        for req in self.required_tags:
            if req not in model_tags:
                return False, f"Model lacks required policy tag '{req}' for policy '{self.id}'"

        return self.licence_decision(model)

    def is_model_compliant(self, model: Dict[str, Any]) -> tuple[bool, str]:
        """Deprecated alias of :meth:`meets_profile` (the old name overclaimed). Kept for one release."""
        warnings.warn(
            "PolicyProfile.is_model_compliant is deprecated; use meets_profile",
            DeprecationWarning,
            stacklevel=2,
        )
        return self.meets_profile(model)

    def is_endpoint_allowed(self, endpoint_url: str) -> bool:
        """Verify endpoint URL is within the profile's permitted allowlist."""
        url_lower = endpoint_url.lower().rstrip("/")
        for allowed in self.allowed_endpoints:
            base = allowed.lower().rstrip("/")
            if url_lower == base or url_lower.startswith(base + "/"):
                return True
        return False

    def onprem_endpoint_decision(self, base_url: str, address_classes: Iterable[str]) -> Tuple[bool, str]:
        """Decide whether an on-prem OpenAI-compatible cluster at ``base_url`` may be used under this profile.

        ``address_classes`` are the classes of every vetted address (``loopback``, ``private-lan``, ``cgnat``,
        ``public`` or ``unknown``). Fails closed: the provider must be allowed, and every class must be allowed by
        an explicit ``allowedEndpoints`` token, or the exact URL must be listed in ``allowedEndpoints``.
        """
        if self.allowed_providers and "openai_compat" not in [p.lower() for p in self.allowed_providers]:
            return False, f"Provider 'openai_compat' is not permitted by policy '{self.id}'."
        if isinstance(base_url, str) and base_url and self.is_endpoint_allowed(base_url):
            return True, POLICY_OK_REASON
        classes = sorted({str(c) for c in (address_classes or ())}) or ["unknown"]
        listed = {str(e).strip().lower() for e in self.allowed_endpoints}
        for cls in classes:
            token = ONPREM_CLASS_TOKENS.get(cls)
            if token is None:
                return False, (
                    f"Policy '{self.id}' only allows this cluster address if its exact URL is listed in the "
                    "policy's allowed endpoints."
                )
            if token not in listed:
                return False, (
                    f"Policy '{self.id}' does not allow on-prem cluster endpoints of this kind "
                    f"(allowed endpoints lack '{token}')."
                )
        return True, POLICY_OK_REASON


def load_policy_profiles(file_path: Optional[str] = None) -> Dict[str, PolicyProfile]:
    """Load policy profile definitions from JSON file."""
    if not file_path:
        repo_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
        candidates = [
            os.path.join(repo_root, "data", "model-policy-profiles.json"),
            os.path.join(os.path.dirname(repo_root), "data", "model-policy-profiles.json"),
            os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "data", "model-policy-profiles.json"),
        ]
        for c in candidates:
            if os.path.isfile(c):
                file_path = c
                break
        if not file_path:
            file_path = candidates[0]

    with open(file_path, "r", encoding="utf-8") as f:
        data = json.load(f)

    profiles: Dict[str, PolicyProfile] = {}
    for pid, pdata in data.get("profiles", {}).items():
        profiles[pid] = PolicyProfile(
            id=pid,
            name=pdata.get("name", pid),
            description=pdata.get("description", ""),
            prohibited_origins=pdata.get("prohibitedOrigins", []),
            required_tags=pdata.get("requiredTags", []),
            allowed_providers=pdata.get("allowedProviders", []),
            allowed_endpoints=pdata.get("allowedEndpoints", []),
            allow_model_pull=bool(pdata.get("allowModelPull", True)),
            allowed_commercial_use=list(pdata.get("allowedCommercialUse", DEFAULT_ALLOWED_COMMERCIAL_USE)),
            excluded_license_classes=list(pdata.get("excludedLicenseClasses", DEFAULT_EXCLUDED_LICENSE_CLASSES)),
            excluded_license_restrictions=list(pdata.get("excludedLicenseRestrictions", [])),
        )
    return profiles


def resolve_policy_profile(
    policy_id: Optional[str],
    policy_path: Optional[str] = None,
    profiles: Optional[Dict[str, PolicyProfile]] = None,
) -> Optional[PolicyProfile]:
    """Resolve ``policy_id`` (including short aliases ``five-eyes``, ``eu``, ``air-gapped``) or None."""
    if not isinstance(policy_id, str) or not policy_id.strip():
        return None
    raw = policy_id.strip()
    canonical = POLICY_ID_ALIASES.get(raw.lower(), raw)
    loaded = profiles if profiles is not None else load_policy_profiles(policy_path)
    return loaded.get(canonical)


#: Registry and hub prefixes that name the same weights as the bare Ollama tag or HuggingFace repo id.
_MODEL_NAME_PREFIXES: Tuple[str, ...] = (
    "https://registry.ollama.ai/library/", "registry.ollama.ai/library/", "registry.ollama.ai/",
    "https://ollama.com/library/", "ollama.com/library/", "library/",
    "https://huggingface.co/", "huggingface.co/", "hf.co/",
)

#: Licence ranking used to pick the most restrictive catalogue entry when a name maps to several sizes of one family
#: (``:latest`` or no tag). Lower = more restrictive.
_COMMERCIAL_USE_RANK: Dict[str, int] = {"unverified": 0, "non-commercial-only": 0, "restricted": 1, "allowed": 2}


def _canonical_model_name(model_id: str) -> str:
    """Lower-case ``model_id`` with registry/hub prefixes removed (``hf.co/org/repo:Q4_K_M`` -> ``org/repo:q4_k_m``)."""
    name = str(model_id or "").strip().lower()
    for prefix in _MODEL_NAME_PREFIXES:
        if name.startswith(prefix):
            name = name[len(prefix):]
            break
    return name


def _tag_matches(requested: str, catalogued: str) -> bool:
    """True when an Ollama tag names the catalogued size (``123b-instruct-2411-q4_k_m`` matches ``123b``)."""
    return requested == catalogued or requested.startswith(catalogued + "-") or requested.startswith(catalogued + "_")


def _most_restrictive(entries: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    return min(entries, key=lambda e: (_COMMERCIAL_USE_RANK.get(model_commercial_use(e), 0),
                                       0 if e.get("license_restrictions") else 1))


def find_catalog_model(
    model_id: str,
    catalog: Optional[Iterable[Dict[str, Any]]],
    *,
    match_variants: bool = False,
) -> Optional[Dict[str, Any]]:
    """Find a catalog entry by primary ``id`` or by any vetted HuggingFace/vLLM ``aliases`` entry.

    With ``match_variants`` (used by the licence/origin gates, never for availability), names that select the same
    weights under another spelling also match: registry/hub prefixes (``registry.ollama.ai/library/``, ``hf.co/``),
    a HuggingFace quantisation tag (``org/repo:Q4_K_M``), an Ollama tag that extends the catalogued size
    (``mistral-large:123b-instruct-2411-q4_K_M``), and ``:latest`` or no tag at all. When a family has several
    catalogued sizes and the name does not say which, the most restrictive entry is returned (fail closed); a
    family with a non-commercial or research-only size also takes that entry for a size the catalogue does not list.
    """
    needle = str(model_id or "").strip().lower()
    if not needle or not catalog:
        return None
    entries = [e for e in catalog if isinstance(e, dict)]
    for entry in entries:
        cid = str(entry.get("id", "")).strip().lower()
        if cid == needle:
            return entry
        aliases = entry.get("aliases")
        if isinstance(aliases, list):
            for alias in aliases:
                if str(alias or "").strip().lower() == needle:
                    return entry
    if not match_variants:
        return None

    name = _canonical_model_name(needle)
    if "/" in name:
        # HuggingFace repo id, optionally with an Ollama-style quantisation tag.
        repo = name.split(":", 1)[0]
        for entry in entries:
            for alias in entry.get("aliases") or []:
                if str(alias or "").strip().lower() == repo:
                    return entry
        return None

    family, _sep, tag = name.partition(":")
    tag = tag or "latest"
    same_family = [e for e in entries
                   if str(e.get("id", "")).strip().lower().partition(":")[0] == family
                   and str(e.get("provider", "ollama")).lower() == "ollama"]
    if not same_family:
        return None
    sized = [e for e in same_family if _tag_matches(tag, str(e.get("id", "")).strip().lower().partition(":")[2])]
    if sized:
        return max(sized, key=lambda e: len(str(e.get("id", ""))))
    if tag == "latest":
        return _most_restrictive(same_family)
    strict = [e for e in same_family if model_commercial_use(e) in ("non-commercial-only", COMMERCIAL_USE_UNVERIFIED)]
    if strict:
        return _most_restrictive(strict)
    return None


def _restricted_family_match(model_id: str, catalog_path: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """The ``restrictedFamilies`` entry (data/model-catalog.json) whose licence covers ``model_id``, or None.

    These are well-known model families that are not catalogued (so never recommended) but whose licence is known
    to forbid business use. A name matches when its Ollama family is listed (``command-r-plus:104b``) or its
    HuggingFace repo id starts with a listed repo prefix (``CohereLabs/c4ai-command-r7b-12-2024``).
    """
    name = _canonical_model_name(model_id)
    if not name:
        return None
    for fam in _load_restricted_families(catalog_path):
        if "/" in name:
            repo = name.split(":", 1)[0]
            for prefix in fam.get("hfRepoPrefixes") or []:
                if repo.startswith(str(prefix).strip().lower()):
                    return fam
        else:
            family = name.partition(":")[0]
            for f in fam.get("ollamaFamilies") or []:
                f = str(f).strip().lower()
                if family == f or family.startswith(f + "-"):
                    return fam
    return None


_RESTRICTED_FAMILIES_CACHE: Dict[str, List[Dict[str, Any]]] = {}


def _load_restricted_families(catalog_path: Optional[str] = None) -> List[Dict[str, Any]]:
    from axoltek.router.recommender import model_catalog_path
    path = catalog_path or model_catalog_path()
    if path not in _RESTRICTED_FAMILIES_CACHE:
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
            fams = [x for x in (data.get("restrictedFamilies") or {}).get("families", []) if isinstance(x, dict)]
        except (OSError, ValueError, AttributeError):
            fams = []
        _RESTRICTED_FAMILIES_CACHE[path] = fams
    return _RESTRICTED_FAMILIES_CACHE[path]


def _uncatalogued_decision(
    policy: PolicyProfile, model_id: str, catalog_path: Optional[str] = None
) -> Tuple[bool, str]:
    """Decision for a model that is not in the catalogue, so neither its origin nor its licence is recorded.

    Refused (fail closed) when the profile restricts origin or tags, or when its licence gate refuses unverified
    licences (every built-in profile except Default does, and so does a profile file that omits the gate). Default
    lets a model the person names themselves through, with a reason saying its licence is not recorded; such a
    model is never recommended (the recommender only offers catalogue models). A name from a well-known
    non-commercial family (``restrictedFamilies``) is checked against that family's licence first, so Default
    refuses it too.
    """
    fam = _restricted_family_match(model_id, catalog_path)
    if fam is not None:
        ok, _why = policy.licence_decision({
            "id": model_id,
            "license": fam.get("license", ""),
            "commercial_use": fam.get("commercial_use", ""),
            "license_class": fam.get("license_class", ""),
        })
        if not ok:
            return False, (
                f"Model '{model_id}' belongs to the {fam.get('name', 'listed')} family, whose licence "
                f"'{fam.get('license', 'unknown')}' does not allow business use; policy '{policy.id}' does not "
                "permit it."
            )
    if bool(policy.prohibited_origins) or bool(policy.required_tags):
        return False, (
            f"Model '{model_id}' is not in Axoltek's model catalogue, so its origin and licence are not recorded; "
            f"policy '{policy.id}' only permits catalogue models (origin and licence label taken from each maker's "
            "published terms; self-assessed, not legal advice)."
        )
    ok, _why = policy.licence_decision({"id": model_id})
    if not ok:
        return False, (
            f"Model '{model_id}' is not in Axoltek's model catalogue, so its licence is not recorded; policy "
            f"'{policy.id}' only permits models whose licence allows business use according to the catalogue."
        )
    return True, (
        f"Model '{model_id}' is not in Axoltek's model catalogue, so its origin and licence are not recorded; policy "
        f"'{policy.id}' allows it, but check the maker's licence before any business use."
    )


def can_pull_model(
    policy_id: str,
    model_id: str,
    catalog: Optional[List[Dict[str, Any]]] = None,
    policy_path: Optional[str] = None,
    catalog_path: Optional[str] = None,
) -> tuple[bool, str]:
    """Decide whether ``model_id`` may be downloaded (an Ollama registry pull) under ``policy_id``.

    Server-side gate for ``/api/bootstrap/pull``. Fails closed on unknown policy IDs, zero-egress
    air-gapped profiles, prohibited national origins, missing alignment tags, and unvetted models.
    """
    policy = resolve_policy_profile(policy_id, policy_path=policy_path)
    if policy is None:
        return False, f"Unknown AI policy '{policy_id}'; refusing the download (fail closed)."

    if not policy.allow_model_pull:
        return False, (
            f"Policy '{policy.id}' forbids downloading models (zero-egress). "
            "Import model weights offline and load them into the local Ollama instance instead."
        )

    if catalog is None:
        from axoltek.router.recommender import load_model_catalog
        catalog = load_model_catalog(catalog_path)

    match = find_catalog_model(model_id, catalog, match_variants=True)
    if match is not None:
        ok, reason = policy.meets_profile(match, backend="ollama")
        return ok, (POLICY_OK_REASON if ok else reason)

    return _uncatalogued_decision(policy, model_id, catalog_path)


def can_select_model(
    policy_id: str,
    model_id: str,
    *,
    provider: str = "ollama",
    endpoint_url: Optional[str] = None,
    allowlisted_hosts: Optional[Sequence[str]] = None,
    catalog: Optional[List[Dict[str, Any]]] = None,
    policy_path: Optional[str] = None,
    catalog_path: Optional[str] = None,
    allow_cgnat: bool = False,
) -> Tuple[bool, str]:
    """Server-side jurisdiction & SSRF validation for selecting a model on ``ollama`` or ``openai_compat``.

    ``allow_cgnat`` is only True when the operator explicitly opted the cluster's 100.64.0.0/10 address in (GUI).
    """
    from axoltek.llm.providers import normalize_provider_name

    policy = resolve_policy_profile(policy_id, policy_path=policy_path)
    if policy is None:
        return False, f"Unknown AI policy '{policy_id}'; refusing model selection (fail closed)."

    mid = str(model_id or "").strip()
    if not mid:
        return False, "No model identifier provided."

    prov = normalize_provider_name(provider or "ollama")
    if policy.allowed_providers and prov not in [p.lower() for p in policy.allowed_providers]:
        return False, f"Provider '{prov}' is not permitted by policy '{policy.id}'"

    if prov == "openai_compat" and endpoint_url is not None:
        from axoltek.llm.openai_compat import validate_onprem_endpoint
        ep_ok, _norm, ep_reason = validate_onprem_endpoint(
            endpoint_url,
            policy_id=policy.id,
            allowlisted_hosts=allowlisted_hosts,
            resolve_dns=False,
            allow_cgnat=allow_cgnat,
        )
        if not ep_ok:
            return False, ep_reason
    elif prov == "ollama" and endpoint_url is not None:
        from axoltek.llm.ollama_url import loopback_ollama_url
        if not loopback_ollama_url(endpoint_url):
            return False, "Local Ollama endpoint must be a loopback address on this computer."

    if catalog is None:
        from axoltek.router.recommender import load_model_catalog
        catalog = load_model_catalog(catalog_path)

    match = find_catalog_model(mid, catalog, match_variants=True)
    if match is not None:
        ok, reason = policy.meets_profile(match, backend=prov)
        return ok, (POLICY_OK_REASON if ok else reason)

    return _uncatalogued_decision(policy, model_id, catalog_path)
