# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Fixed action registry: the only things the adaptive defence swarm can ever do.

Every entry has a base tier, a risk class (R0 local read / file, R1 passive in-scope network,
R2 active check, R3 drastic), what it does, why it exists and how to undo it. An action id that is
not in :data:`REGISTRY` cannot be proposed (``swarm.refuse.unknown_action``). The registry holds no
command text: remediation commands only ever come from the audited catalogue, never from here and
never from a model.

Tier is always computed by code (:func:`computed_tier`) and can only go up:
``max(base tier, never-touch escalation, broker risk class)``.

Wave 1 executes only actions whose computed tier is 1 or lower. Tier 2 and Tier 3 ids exist so they
can be written down as recommendations for a person.
"""

from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Dict, Mapping

RISK_TIER = {"R0": 1, "R1": 1, "R2": 2, "R3": 3}


@dataclass(frozen=True)
class ActionSpec:
    action_id: str
    tier: int                 # base tier 1..3
    risk: str                 # R0..R3
    touches_systems: bool     # changes a device's settings (never automatic in Wave 1)
    network: bool             # contacts a device on the network
    what: str                 # plain description (developer reference; the GUI uses label_key)
    why: str
    undo: str
    check_key: str = ""       # swarm.check.* for checks
    file_key: str = ""        # swarm.file.* for file writers

    @property
    def label_key(self) -> str:
        return "swarm.action." + self.action_id.lower().replace("-", "_")


def _spec(action_id: str, tier: int, risk: str, *, touches: bool = False, network: bool = False,
          what: str, why: str, undo: str, check_key: str = "", file_key: str = "") -> ActionSpec:
    return ActionSpec(action_id, tier, risk, touches, network, what, why, undo, check_key, file_key)


_ALL = (
    # --- Tier 1: may run automatically -----------------------------------------------------------
    _spec("KEV-FASTLANE", 1, "R0", what="Match the known-exploited list against the device list (offline).",
          why="Known-exploited flaws are what attack tools try first.",
          undo="Nothing to undo: it only writes intel/kev-emergency.json.", check_key="swarm.check.kev_version"),
    _spec("TEMPO-CORRELATE", 1, "R0", what="Measure how fast each account acted in imported logs (offline).",
          why="Automated attackers act much faster than people.",
          undo="Nothing to undo: it only writes findings/tempo.json."),
    _spec("DRIFT-COMPARE", 1, "R0", what="Compare the device list with the previous run (offline).",
          why="New devices and new open ports are new ways in.",
          undo="Nothing to undo: it only writes swarm/inventory-snapshot.json.", check_key="swarm.check.drift_compare"),
    _spec("PROBE-BANNER", 1, "R1", network=True, what="Read the greeting a service sends (read-only).",
          why="Confirms what is listening and spots plain-text services.",
          undo="Nothing to undo: no setting is changed.", check_key="swarm.check.banner"),
    _spec("PROBE-TLS-CERT", 1, "R1", network=True, what="Read the encryption settings a service offers (read-only).",
          why="Old encryption versions can be broken.",
          undo="Nothing to undo: no setting is changed.", check_key="swarm.check.tls_cert"),
    _spec("PROBE-HTTP-HEAD", 1, "R1", network=True, what="Ask a web page for its headers only (read-only).",
          why="Confirms a web service answers without downloading pages.",
          undo="Nothing to undo: no setting is changed.", check_key="swarm.check.http_head"),
    _spec("SAFESCAN-T1-PROFILE", 1, "R1", network=True,
          what="Run a fixed Tier-1 service check through the scope guard (Invoke-SafeScan.ps1).",
          why="Confirms the service version with the same guarded tool the main scan uses.",
          undo="Nothing to undo: no setting is changed.", check_key="swarm.check.safescan_profile"),
    _spec("HARDEN-PLAN-FILE", 1, "R0", what="Write a fix plan as a file.", why="Gives a person clear steps.",
          undo="Delete the plan file.", file_key="swarm.file.plan"),
    _spec("HARDEN-EXPORT-FILE", 1, "R0", what="Write the list of fix plans as a spreadsheet file.",
          why="Lets a person hand the fixes to whoever does them.", undo="Delete the export file.",
          file_key="swarm.file.export"),
    _spec("HARDEN-TICKET-FILE", 1, "R0", what="Write a change ticket as a file.",
          why="Lets a person track the fix.", undo="Delete the ticket file.", file_key="swarm.file.ticket"),
    _spec("DETECTION-RULE-FILE", 1, "R0", what="Write a detection rule as a file (not installed anywhere).",
          why="Helps spot the same behaviour again.", undo="Delete the rule file.",
          file_key="swarm.file.detection_rule"),
    _spec("SCOPE-PROPOSAL", 1, "R0", what="Suggest a scope change for a person to accept or reject.",
          why="A device was seen that is not in the signed scope.",
          undo="Reject the suggestion in the app.", file_key="swarm.file.scope_proposal"),
    _spec("REPORT-TIMELINE", 1, "R0", what="Write the run's timeline as a file for the report.",
          why="The report shows what was done and why.", undo="Delete swarm/timeline.json."),
    # --- Wave 4 (docs/dev/SWARM-WAVE4-CONTRACT.md section 2.5): predictions, watching, log import -------
    _spec("PATHFINDER-ROUTES", 1, "R0", what="Work out likely attacker routes from what was seen (offline).",
          why="Shows which weak spots an attacker would most likely chain together, so they are fixed first.",
          undo="Nothing to undo: it only writes swarm/routes.json.", file_key="swarm.file.routes"),
    _spec("COVERAGE-MATRIX", 1, "R0", what="Compare the likely routes with the detections, fixes and decoys in place.",
          why="Shows which attacker phases nothing watches or blocks yet.",
          undo="Nothing to undo: it only writes swarm/coverage.json.", file_key="swarm.file.coverage"),
    _spec("WATCH-AGENTIC-PACK", 1, "R0", what="Look for automated-attacker patterns in imported logs (offline).",
          why="Automated attackers leave recognisable bursts in sign-in and system logs.",
          undo="Nothing to undo: it only reads imported logs.", check_key="swarm.check.agentic_pack"),
    _spec("WATCH-SCANNER-FP", 1, "R0", what="Look for AI scanning tools in imported web logs (offline).",
          why="AI scanners ask for pages much faster and more evenly than people.",
          undo="Nothing to undo: it only reads imported logs.", check_key="swarm.check.scanner_fp"),
    _spec("WATCH-BEACON", 1, "R0", what="Look for regular call-home traffic in imported network logs (offline).",
          why="Malware often contacts its controller at very regular intervals.",
          undo="Nothing to undo: it only reads imported logs.", check_key="swarm.check.beacon"),
    _spec("LOG-IMPORT-PARSE", 1, "R0", what="Read an imported log file with a fixed parser (offline).",
          why="Imported logs let the watcher see what happened on devices it cannot reach.",
          undo="Remove the import in the app.", check_key="swarm.check.log_import"),
    _spec("TARPIT-CONFIG-FILE", 1, "R0", what="Write a slow-down (rate limit) setting for a web service as a file.",
          why="Slowing automated scanners gives people time to react.",
          undo="Delete the file; nothing was applied.", file_key="swarm.file.tarpit"),
    # Wave 5 (docs/dev/SWARM-WAVE5-CONTRACT.md 2.6): drafts, proposals, replay and the spend watcher (files only)
    _spec("RESPOND-DRAFT", 1, "R0", what="Write a response package (containment steps, evidence list, deadlines).",
          why="When an attack is seen, a ready plan saves time.",
          undo="Nothing to undo: it only writes files under swarm/response/.", file_key="swarm.file.response"),
    _spec("DECOY-PROPOSE", 1, "R0", what="Suggest where a decoy would catch an attacker early.",
          why="Decoys near likely attack routes raise an alarm before damage is done.",
          undo="Nothing to undo: it only writes swarm/decoys.json.", file_key="swarm.file.decoys"),
    _spec("DECOY-SWEEP", 1, "R0", what="Check which placed decoys expire soon (offline).",
          why="An expired decoy no longer protects anything.", undo="Nothing to undo: it only reads the register."),
    _spec("REPLAY-BENIGN", 1, "R0", what="Replay harmless sample events through the detection rules (offline).",
          why="Shows that the rules still fire on the patterns they were written for.",
          undo="Nothing to undo: it only writes swarm/replay.json.", check_key="swarm.check.replay"),
    _spec("WATCH-LLM-SPEND", 1, "R0", what="Look for sudden AI-service spending spikes in an imported usage file.",
          why="A stolen AI key often shows up as a sudden spending spike.",
          undo="Nothing to undo: it only reads imported files.", check_key="swarm.check.llm_spend"),
    # --- Tier 2: recommendation only in Wave 1 ---------------------------------------------------
    _spec("PROBE-HTTP-GET", 2, "R2", network=True, what="Download a web page to check it.",
          why="Shows what a web page exposes.", undo="Nothing to undo: no setting is changed."),
    _spec("PROBE-SMB-NEGOTIATE", 2, "R2", network=True, what="Ask a file-sharing service which options it supports.",
          why="Shows whether file-sharing signing is required.", undo="Nothing to undo: no setting is changed."),
    _spec("CRED-AUDIT", 2, "R2", network=True, what="Check password and account hygiene on a sign-in server.",
          why="Weak or reused passwords are the most common way in.",
          undo="Nothing to undo: read-only checks through the guarded Tier-2 flow."),
    _spec("CATALOGUE-T2-COMMAND", 2, "R2", touches=True, network=True,
          what="Run a fix from the signed, audited fix catalogue.", why="Closes the weakness on the device.",
          undo="The catalogue entry's own rollback."),
    # Wave 4: recommendation only (not a Tier-2 policy class, so it never runs; no Approve button).
    _spec("TARPIT-APPLY", 2, "R2", touches=True, network=True,
          what="Put a reviewed slow-down setting on a web service you own.",
          why="Slows automated scanners on that service.", undo="Remove the setting from the service."),
    _spec("AUTO-PATCH", 2, "R2", touches=True, network=True, what="Install a vendor update in rings.",
          why="Known-exploited flaws need patching quickly.", undo="The patch ring's rollback."),
    # Wave 5: the undo step of an executed catalogue fix (tier of the original result; Tier 3 stays Tier 3)
    _spec("CATALOGUE-ROLLBACK", 2, "R2", touches=True, network=True,
          what="Undo a fix that ran, with the catalogue's own approved undo step.",
          why="Puts the setting back if the fix caused a problem.", undo="Run the fix again (new approval)."),
    # --- Tier 3: two named people; recommendation only in Wave 1 ---------------------------------
    _spec("CATALOGUE-T3-COMMAND", 3, "R3", touches=True, network=True,
          what="Run a high-impact fix from the signed catalogue.", why="Closes a weakness on a protected device.",
          undo="The catalogue entry's own rollback."),
    _spec("CONTAINMENT", 3, "R3", touches=True, network=True, what="Isolate a device from the network.",
          why="Stops an attacker spreading.", undo="Remove the isolation."),
    _spec("DECOY-DEPLOY", 3, "R3", touches=True, network=True, what="Place a decoy that alerts when touched.",
          why="Catches an attacker exploring.", undo="Remove the decoy (it also expires on its own)."),
)

#: Wave C live actions, kept apart so the Wave 1-5 tier tuples below keep their meaning (additive rule of the
#: Wave C contract); they are in REGISTRY like every other action.
_LIVE = (
    # Wave C (docs/dev/MILESTONE2-WAVE-C-CONTRACT.md 3.8): live containment plans. Tier 3 always: two distinct
    # named people on two enrolled devices inside an active war-room seal; dry run unless live mode is on.
    _spec("LIVE-CONTAINMENT", 3, "R3", touches=True, network=True,
          what="Run an approved containment plan through the configured connectors (fixed verbs only).",
          why="Stops an attacker who is active right now.", undo="Each reversible step has its own undo plan."),
    _spec("LIVE-ROLLBACK", 3, "R3", touches=True, network=True,
          what="Undo steps of an earlier containment run (fixed undo verbs only).",
          why="Restores access once the incident is handled.", undo="Run the containment plan again."),
)

#: Milestone 3 Wave D (docs/dev/MILESTONE3-WAVE-DE-CONTRACT.md 1.2): the Watcher runs the live detectors over
#: newly imported logs and signed alerts. Kept apart (like _LIVE) so the Wave 1-5 tier tuples keep their meaning.
#: It only reads; a plan it proposes still needs two people on two enrolled devices (nothing runs from here).
_DETECT = (
    _spec("WATCH-LIVE-DETECT", 1, "R0", what="Look for known attack patterns in imported logs and signed alerts.",
          why="Attackers who sign in with stolen sessions, hide mail rules or switch off alarms leave these traces.",
          undo="Nothing to undo: it only reads logs and alerts and suggests steps for people to decide.",
          check_key="swarm.check.live_detect"),
)

REGISTRY: Mapping[str, ActionSpec] = MappingProxyType({a.action_id: a for a in _ALL + _LIVE + _DETECT})

#: The Wave D detector action ids.
DETECT_IDS = tuple(a.action_id for a in _DETECT)

#: The Wave C live action ids (both Tier 3, two people).
LIVE_IDS = tuple(a.action_id for a in _LIVE)

TIER1_IDS = tuple(a.action_id for a in _ALL if a.tier == 1)
TIER2_IDS = tuple(a.action_id for a in _ALL if a.tier == 2)
TIER3_IDS = tuple(a.action_id for a in _ALL if a.tier == 3)


def get(action_id: Any) -> ActionSpec:
    """The spec for ``action_id``; raises KeyError for anything not in the registry."""
    if not isinstance(action_id, str) or action_id not in REGISTRY:
        raise KeyError("unknown action")
    return REGISTRY[action_id]


def label_key(action_id: str) -> str:
    return "swarm.action." + str(action_id).lower().replace("-", "_")


def computed_tier(spec: ActionSpec, *, never_touch: bool = False, broker_risk: str = "") -> int:
    """Tier computed by code. It can only go up, never down.

    * base tier of the registry entry;
    * anything that contacts or changes a never-touch device (domain controller, backup server,
      hypervisor, industrial device) is Tier 3;
    * the broker's risk class (R2 -> 2, R3 -> 3).
    """
    tier = int(spec.tier)
    tier = max(tier, RISK_TIER.get(spec.risk, 3))
    if never_touch and (spec.network or spec.touches_systems):
        tier = 3
    if broker_risk:
        tier = max(tier, RISK_TIER.get(str(broker_risk), 3))
    return min(max(tier, 1), 3)


def registry_summary() -> Dict[str, Dict[str, Any]]:
    """Plain data view (labels and tiers) for the GUI and tests."""
    return {k: {"tier": v.tier, "risk": v.risk, "touches_systems": v.touches_systems,
                "network": v.network, "label_key": v.label_key} for k, v in REGISTRY.items()}
