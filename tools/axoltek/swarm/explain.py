# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Plain-language messages of the adaptive defence swarm (catalogue keys ``swarm.*``).

Every blackboard record carries ``msg`` / ``why`` as ``{"key": <catalogue key>, "params": {...}}``.
The GUI and the report translate the key (lane B owns the translations in all 9 languages) and
HTML-escape every parameter. This module is the single list of keys the swarm may emit
(:data:`MESSAGE_KEYS`, docs/dev/SWARM-WAVE1-CONTRACT.md section 5) and the one place parameters are
cleaned: plain strings, no control or hidden characters, secrets masked, at most 200 characters.

The text comes from fixed templates only, never from a model. Wave 2 model notes (Scribe) are stored as
data, cited and redacted, and shown separately with an "AI-assisted" label; they are never a message.
"""

from __future__ import annotations

import re
import unicodedata
from typing import Any, Dict, Optional

from axoltek.swarm import STOP_REASONS, VIEW_STATES
from axoltek.swarm.actions import REGISTRY

MAX_PARAM_CHARS = 200

_MSG = (
    "run_started", "run_finished", "cycle_started", "fact_open_service", "fact_finding",
    "fact_kev_match", "fact_tempo", "triage_ranked", "check_done", "file_written", "recommend",
    "verified_fixed", "still_open", "refused", "injection_quarantined", "paused", "resumed",
    "stopped", "no_progress", "lesson_cooldown", "more_recommendations",
    # Wave 2: AI in the loop
    "ai_ranked", "ai_fallback", "ai_note", "ai_unavailable", "source_capped", "script_written", "script_done",
    "script_refused",
    # Wave 3: approvals and Tier 2 (docs/dev/SWARM-WAVE3-CONTRACT.md section 6)
    "queued", "batch_queued", "queue_full", "approved_done", "policy_done", "approved_verified", "ticket_refused",
    "expired", "no_ticket_key", "policy_loaded", "policy_refused", "waiting_second", "reapproval_needed",
    "approved_later", "approved_waiting",
)
_WHY = ("open_service", "kev_listed", "finding", "verify_previous", "scope_gap")
_CHECK = ("banner", "tls_cert", "http_head", "safescan_profile", "kev_version", "drift_compare")
_RESULT = ("ok", "issue_found", "no_answer", "refused", "not_seen")
_FILE = ("plan", "export", "ticket", "detection_rule", "scope_proposal")
_REFUSE = ("unknown_action", "out_of_scope", "not_owned", "never_touch", "needs_person",
           "no_signed_policy", "quarantined", "stop", "paused", "budget", "lock_held",
           "chain_broken", "no_network", "outside_window", "retention_ended",
           # Wave 2
           "script_not_attended", "ast_gate", "source_cap",
           # Wave 3
           "unattended", "owner_away", "ceremony_pending", "later_wave", "policy_limit", "policy_class",
           "policy_target", "ticket_invalid", "queue_full", "not_executable", "no_ticket_key")
_SPEED = ("gentle", "normal", "fast")
# Wave 2 (docs/dev/SWARM-WAVE2-CONTRACT.md section 6)
_FALLBACK = ("invalid_output", "unknown_id", "unknown_citation", "timeout", "budget", "quarantined",
             "model_missing", "not_evaluated", "policy_blocked", "policy_unreadable", "not_loopback", "error",
             "resident_limit")
_SCRIPTS = ("on", "off_setting", "off_gentle", "not_attended", "owner_away", "ast_refused", "retries_used", "no_model")
_AI = ("off", "local")
_ROLE = ("triage", "scout", "scribe", "scripter")
_EVAL = ("untested", "running", "passed", "safe_only", "failed", "error", "gate_missing", "gate_failed")
# Wave 3 (docs/dev/SWARM-WAVE3-CONTRACT.md section 6)
_TICKET = ("malformed", "unknown_key", "bad_signature", "args_mismatch", "run_mismatch", "item_mismatch",
           "tier_mismatch", "expired", "used", "rejected", "one_approver", "same_person", "no_phone_confirm")
#: Tier-2/3 registry ids that get a "Needs your OK" card (What / If no / Undo per action).
CARD_ACTIONS = tuple(spec.action_id for spec in REGISTRY.values() if spec.tier >= 2)
_CARD_WHY = ("open_service", "kev_listed", "auth_service", "agent_proposal", "never_touch")
_CARD_WHO = ("policy_ask", "person", "two_people", "recommendation")
_POLICY = (["state." + s for s in ("none", "valid", "expired", "invalid")]
           + ["mode." + m for m in ("auto", "ask")]
           + ["err." + e for e in ("bad_value", "name_required", "no_classes", "unknown_class", "not_executable_yet",
                                   "unattended_not_available", "target_not_in_scope", "expiry_too_long",
                                   "no_operator_key", "key_mismatch", "io_error")]
           + ["refused." + r for r in ("unreadable", "bad_signature", "no_operator_key", "wrong_key", "expired",
                                       "other_engagement", "unknown_class", "target_outside_scope", "bad_value")]
           + ["describe." + d for d in ("header", "class_auto", "class_ask", "targets", "attended_only",
                                        "engagement", "no_unattended")]
           + ["unattended_off"])
_COSIGN = (["state." + s for s in ("none", "sent", "confirmed", "expired", "refused")]
           + ["err." + e for e in ("not_found", "not_tier3", "not_waiting", "no_second_approver", "same_person",
                                   "service_not_set_up", "send_failed", "expired")]
           + ["page." + k for k in ("title", "intro", "what", "asset", "first", "expires", "name_label", "button",
                                    "done", "invalid", "used", "expired", "wrong_name", "two_people",
                                    "no_approve_on_open", "csrf")])


# Wave 4 (docs/dev/SWARM-WAVE4-CONTRACT.md section 6): predicted routes, coverage, watch mode, triggers, log import.
#: Attacker phases (Pathfinder ``PHASES``; the coverage grid rows, in this order).
PHASES = ("recon", "foothold", "privilege_escalation", "internal_recon", "lateral_movement", "persistence",
          "objectives")
#: Route template keys (``data/swarm/attack-chains.json`` ``key``); a template with another key is invalid.
ROUTE_TEMPLATE_KEYS = ("exposed_admin", "cleartext_creds", "known_exploited", "directory_takeover",
                       "exposed_database")
#: The only (phase, pattern) step pairs a template may use (each has its own plain sentence).
ROUTE_STEPS = (
    ("recon", "open_service"), ("recon", "web_service"),
    ("foothold", "admin_plane"), ("foothold", "cleartext_login"), ("foothold", "kev_match"),
    ("foothold", "smb_share"), ("foothold", "web_service"),
    ("privilege_escalation", "cleartext_login"), ("privilege_escalation", "smb_share"),
    ("internal_recon", "open_service"),
    ("lateral_movement", "admin_plane"), ("lateral_movement", "smb_share"), ("lateral_movement", "directory"),
    ("lateral_movement", "database"),
    ("persistence", "kev_match"),
    ("objectives", "crown_data"), ("objectives", "directory"), ("objectives", "database"),
)
ROUTE_STATES = ("open", "being_closed", "closed")
COVERAGE_STATES = ("covered", "partial", "gap")
TRIGGER_KINDS = ("alert", "decoy_trip", "kev_delta", "new_device", "new_port", "log_import", "agent_tempo",
                 "decision", "llm_spend")
#: Parameter each trigger message uses (contract 6: {asset|count|cve}).
TRIGGER_PARAM = {"alert": "count", "decoy_trip": "count", "kev_delta": "cve", "new_device": "asset",
                 "new_port": "asset", "log_import": "count", "agent_tempo": "count", "decision": "count",
                 "llm_spend": "count"}
WATCH_STOP_REASONS = ("requested", "stop", "watchdog", "error")
IMPORT_STATUSES = ("ok", "unrecognised", "parse_error", "empty")
#: ``alerting.config.validate`` / ``blocking_problems`` reasons, mapped to plain codes by alert_setup.
ALERTSETUP_PROBLEMS = ("no_approvers", "one_approver", "approver_name", "approver_id", "same_person",
                       "shared_channel", "unknown_channel", "channel_type", "public_url", "service_setting",
                       "source_setting", "device_key", "block_adapter", "other")
_W4_MSG = ("route_closed", "routes_fewer")
_W4_CHECK = ("agentic_pack", "scanner_fp", "beacon", "log_import")
_W4_FILE = ("routes", "coverage", "tarpit")

# Wave 5 (docs/dev/SWARM-WAVE5-CONTRACT.md section 6)
CEREMONY_KEYS = ("not_done", "active", "catalogue_changed", "revoked", "damaged", "performed", "resigned")
EXEC_OUTCOMES = ("succeeded", "precheck_failed", "failed_rolled_back", "failed_manual_rollback", "refused", "stopped")
EXEC_STEPS = ("precheck", "command", "postcheck", "rollback")
_W5_REFUSE = ("remote_target", "ceremony_changed", "ceremony_revoked", "ceremony_damaged", "maintenance_window",
              "audit_stage", "rollback_missing", "approval_mismatch", "head_changed",
              # update-ring gate for AUTO-PATCH (patch.rings.decide_auto_patch / promotion_decision)
              "patch_not_eligible", "ring_order")
_W5_RESPOND = ("drafted", "one_signal", "never_isolate", "released", "expired", "card_declined")
_W5_DECOY = ("proposed", "released", "placed", "expiring", "expired", "retired")
TOKEN_TYPE_KEYS = ("canary_cloud_key", "honey_spn", "decoy_tier0_account", "canary_file", "canary_db_row", "decoy_url")
#: Replay scenario ids (``data/swarm/replay/*.json``); a scenario with another id is invalid.
REPLAY_SCENARIOS = ("tool_download", "webshell_drop", "directory_copy",
                    # added after review: one scenario for each further attacker stage
                    "cloud_identity_probe", "directory_enumeration", "admin_group_add", "service_ticket_rc4")
_W5_REPLAY = ("fired", "partial", "missed", "scenarios_invalid")
SANDBOX_STATES = ("never", "verified", "partial", "unavailable", "stale")
SANDBOX_CHECKS = ("job_object", "restricted_token", "network_broker_only", "no_write_outside")
_W5_SCRIPTS = ("gentle_off", "attended_only", "sandbox_unverified", "opt_in_off", "gate_off", "allowed")
#: Actions whose card also gets its own "why" key (Wave 5 new cards).
W5_CARD_ACTIONS = ("CATALOGUE-ROLLBACK", "RESPOND-DRAFT", "DECOY-PROPOSE")
_W5_CHECK = ("replay", "llm_spend")
_W5_FILE = ("response", "decoys")


def _card_suffix(action_id: str) -> str:
    return action_id.lower().replace("-", "_")


# Wave C (docs/dev/MILESTONE2-WAVE-C-CONTRACT.md 6.1): live containment. Kept as literal tuples here (the explain
# module must not import the connector layer); a lane-EXEC test pins them to alerting.executor.VERBS / WATCH_KINDS
# and swarm.live_executor.OUTCOMES.
WC_CARD_ACTIONS = ("LIVE-CONTAINMENT", "LIVE-ROLLBACK")
_WC_REFUSE = ("recommendation_only",)
_WC_LIVE = ("plan_proposed", "rollback_proposed", "dry_run_recorded", "run_started", "edr_silent_fallback",
            "review_due", "connector_tested")
LIVE_STEP_KEYS = ("precheck_ok", "precheck_failed", "snapshot_saved", "executed", "failed", "verified",
                  "verify_failed", "rolled_back", "rollback_failed", "skipped", "dry_run")
LIVE_OUTCOMES = ("dry_run_recorded", "verified_success", "precheck_failed", "verify_failed", "held_partial",
                 "auto_rolled_back_step", "manual_intervention", "stopped", "refused")
LIVE_REFUSE_KEYS = ("seal_missing", "seal_expired", "seal_invalid", "seal_revoked", "approvals_invalid",
                    "same_person", "same_device", "in_blast_radius", "scope_changed", "permission_missing",
                    "host_not_allowed", "ssrf_refused", "connector_missing", "vault_unavailable", "ttl_required",
                    "never_isolate", "override_missing", "plan_changed", "live_off", "stopped", "bad_params",
                    "unknown_verb", "not_attacker_added")
LIVE_WATCH_KINDS = ("account_reenabled", "new_mfa_method", "new_inbox_rule", "key_reactivated", "sp_reenabled",
                    "grant_recreated", "block_missing", "isolation_lifted")
LIVE_VERBS = ("ad.disable_account", "ad.enable_account", "entra.disable_user", "entra.enable_user",
              "entra.revoke_sessions", "entra.remove_mfa_methods", "entra.restore_mfa_methods",
              "exchange.delete_inbox_rule", "exchange.restore_inbox_rule", "entra.revoke_oauth_grant",
              "entra.restore_oauth_grant", "entra.disable_service_principal", "entra.enable_service_principal",
              "aws.deactivate_access_key", "aws.activate_access_key", "windows_firewall.block_ip",
              "windows_firewall.unblock_ip", "linux_firewall.block_ip", "linux_firewall.unblock_ip",
              "opnsense.block_ip", "opnsense.unblock_ip", "defender.isolate_machine", "defender.unisolate_machine",
              "network.isolate_host", "network.release_host", "vpn.terminate_sessions", "webhook.contain",
              "webhook.rollback")


def _verb_suffix(verb_id: str) -> str:
    return verb_id.replace(".", "_")

#: Every catalogue key the swarm may emit. Lane B translates all of them (parity test imports this).
MESSAGE_KEYS = tuple(
    ["swarm.msg." + k for k in _MSG]
    + ["swarm.why." + k for k in _WHY]
    + ["swarm.check." + k for k in _CHECK]
    + ["swarm.result." + k for k in _RESULT]
    + ["swarm.file." + k for k in _FILE]
    + ["swarm.refuse." + k for k in _REFUSE]
    + ["swarm.speed." + k for k in _SPEED]
    + ["swarm.stop." + r for r in STOP_REASONS]
    + ["swarm.state." + s for s in VIEW_STATES]
    + [spec.label_key for spec in REGISTRY.values()]
    + ["swarm.fallback." + k for k in _FALLBACK]
    + ["swarm.scripts." + k for k in _SCRIPTS]
    + ["swarm.ai." + k for k in _AI]
    + ["swarm.role." + k for k in _ROLE]
    + ["swarm.eval." + k for k in _EVAL]
    + ["swarm.ticket." + k for k in _TICKET]
    + ["swarm.card." + part + "." + _card_suffix(a) for a in CARD_ACTIONS for part in ("what", "if_no", "undo")]
    + ["swarm.card.why." + k for k in _CARD_WHY]
    + ["swarm.card.who." + k for k in _CARD_WHO]
    + ["swarm.policy." + k for k in _POLICY]
    + ["swarm.cosign." + k for k in _COSIGN]
    # Wave 4
    + ["swarm.msg." + k for k in _W4_MSG]
    + ["swarm.check." + k for k in _W4_CHECK]
    + ["swarm.file." + k for k in _W4_FILE]
    + ["swarm.route.title." + k for k in ROUTE_TEMPLATE_KEYS]
    + ["swarm.route.counter." + k for k in ROUTE_TEMPLATE_KEYS]
    + ["swarm.route.step." + p + "." + q for p, q in ROUTE_STEPS]
    + ["swarm.route.state." + s for s in ROUTE_STATES]
    + ["swarm.route.templates_invalid", "swarm.route.none"]
    + ["swarm.phase." + p for p in PHASES]
    + ["swarm.coverage." + s for s in COVERAGE_STATES]
    + ["swarm.trigger." + k for k in TRIGGER_KINDS]
    + ["swarm.trigger.label." + k for k in TRIGGER_KINDS]
    + ["swarm.watch." + k for k in ("started", "stopped", "busy", "pass_light", "pass_sweep", "pass_full",
                                    "pass_event", "killed")]
    + ["swarm.watch.reason." + r for r in WATCH_STOP_REASONS]
    + ["swarm.watcher." + k for k in ("agentic_alert", "scanner_client", "beacon", "tarpit_file", "agent_tempo")]
    + ["swarm.ingest.imported"] + ["swarm.ingest.status." + s for s in IMPORT_STATUSES]
    + ["swarm.alertsetup.problem." + p for p in ALERTSETUP_PROBLEMS]
    # Wave 5
    + ["swarm.ceremony." + k for k in CEREMONY_KEYS]
    + ["swarm.exec.started", "swarm.exec.verified", "swarm.exec.still_open", "swarm.exec.wait_apply",
       "swarm.exec.rollback_queued"]
    + ["swarm.exec.step." + s for s in EXEC_STEPS]
    + ["swarm.exec.outcome." + o for o in EXEC_OUTCOMES]
    + ["swarm.refuse." + k for k in _W5_REFUSE]
    + ["swarm.respond." + k for k in _W5_RESPOND]
    + ["swarm.decoy." + k for k in _W5_DECOY]
    + ["swarm.token." + t for t in TOKEN_TYPE_KEYS]
    + ["swarm.replay.title." + s for s in REPLAY_SCENARIOS]
    + ["swarm.replay." + k for k in _W5_REPLAY]
    + ["swarm.sandbox." + s for s in SANDBOX_STATES]
    + ["swarm.sandbox.check." + c for c in SANDBOX_CHECKS]
    + ["swarm.scripts." + k for k in _W5_SCRIPTS]
    + ["swarm.watcher.llm_spend", "swarm.ingest.kind.llm-usage"]
    + ["swarm.card." + part + "." + _card_suffix(a) for a in W5_CARD_ACTIONS if a not in CARD_ACTIONS
       for part in ("what", "if_no", "undo")]
    + ["swarm.card.why." + _card_suffix(a) for a in W5_CARD_ACTIONS]
    + ["swarm.card.who.catalogue_signed"]
    + ["swarm.check." + k for k in _W5_CHECK]
    + ["swarm.file." + k for k in _W5_FILE]
    # Wave C (docs/dev/MILESTONE2-WAVE-C-CONTRACT.md 6.1)
    + ["swarm.card.why." + _card_suffix(a) for a in WC_CARD_ACTIONS]
    + ["swarm.refuse." + k for k in _WC_REFUSE]
    + ["swarm.live." + k for k in _WC_LIVE]
    + ["swarm.live.step." + k for k in LIVE_STEP_KEYS]
    + ["swarm.live.outcome." + o for o in LIVE_OUTCOMES]
    + ["swarm.live.refuse." + r for r in LIVE_REFUSE_KEYS]
    + ["swarm.live.expiry." + k for k in ("done", "needs_people", "failed")]
    + ["swarm.live.watch." + k for k in ("started", "ended", "alert_raised")]
    + ["swarm.live.watch.counter_move." + k for k in LIVE_WATCH_KINDS]
    + ["swarm.live.bundle.identity_kill_chain"]
    + ["swarm.verb." + _verb_suffix(v) + "." + part for v in LIVE_VERBS for part in ("label", "impact", "undo")]
    # Milestone 3 Wave D (docs/dev/MILESTONE3-WAVE-DE-CONTRACT.md 1.2): the live detectors' Watcher action
    + ["swarm.check.live_detect", "swarm.watcher.live_detect"]
)
_KEYSET = frozenset(MESSAGE_KEYS)

#: Parameter names each message uses (the English catalogue text uses exactly these placeholders).
MESSAGE_PARAMS: Dict[str, tuple] = {
    "swarm.msg.run_started": ("speed_key",),
    "swarm.msg.run_finished": ("cycles", "reason_key"),
    "swarm.msg.cycle_started": ("cycle",),
    "swarm.msg.fact_open_service": ("asset", "port", "service"),
    "swarm.msg.fact_finding": ("asset", "title"),
    "swarm.msg.fact_kev_match": ("asset", "cve"),
    "swarm.msg.fact_tempo": ("identity", "score"),
    "swarm.msg.triage_ranked": ("count",),
    "swarm.msg.check_done": ("asset", "check_key", "result_key"),
    "swarm.msg.file_written": ("asset", "file_key"),
    "swarm.msg.recommend": ("asset", "action_key", "tier"),
    "swarm.msg.verified_fixed": ("asset", "check_key"),
    "swarm.msg.still_open": ("asset", "check_key"),
    "swarm.msg.refused": ("asset", "action_key", "reason_key"),
    "swarm.msg.injection_quarantined": ("asset",),
    "swarm.msg.paused": (),
    "swarm.msg.resumed": (),
    "swarm.msg.stopped": (),
    "swarm.msg.no_progress": (),
    "swarm.msg.lesson_cooldown": ("asset", "action_key"),
    "swarm.msg.more_recommendations": ("count",),
    "swarm.msg.ai_ranked": ("count", "model"),
    "swarm.msg.ai_fallback": ("reason_key",),
    "swarm.msg.ai_note": ("asset",),
    "swarm.msg.ai_unavailable": ("reason_key",),
    "swarm.msg.source_capped": ("asset",),
    "swarm.msg.script_written": ("asset",),
    "swarm.msg.script_done": ("asset", "result_key"),
    "swarm.msg.script_refused": ("asset", "reason_key"),
    # Wave 3
    "swarm.msg.queued": ("asset", "action_key", "tier"),
    "swarm.msg.batch_queued": ("count", "action_key"),
    "swarm.msg.queue_full": (),
    "swarm.msg.approved_done": ("asset", "action_key", "names"),
    "swarm.msg.policy_done": ("asset", "action_key"),
    "swarm.msg.approved_verified": ("asset", "action_key"),
    "swarm.msg.ticket_refused": ("asset", "reason_key"),
    "swarm.msg.expired": ("asset", "action_key"),
    "swarm.msg.no_ticket_key": (),
    "swarm.msg.policy_loaded": ("expires",),
    "swarm.msg.policy_refused": ("reason_key",),
    "swarm.msg.waiting_second": ("asset", "action_key"),
    "swarm.msg.reapproval_needed": ("asset",),
    "swarm.msg.approved_later": ("asset", "action_key", "names"),
    "swarm.msg.approved_waiting": ("asset", "reason_key"),
    "swarm.policy.describe.header": ("operator", "expires"),
    "swarm.policy.describe.class_auto": ("action_key", "limit"),
    "swarm.policy.describe.class_ask": ("action_key", "limit"),
    "swarm.policy.describe.targets": ("count", "targets"),
    "swarm.policy.describe.attended_only": (),
    "swarm.policy.describe.no_unattended": (),
    "swarm.policy.describe.engagement": ("engagement",),
    "swarm.card.who.policy_ask": (),
    "swarm.card.who.person": (),
    "swarm.card.who.two_people": (),
    "swarm.card.who.recommendation": (),
    "swarm.card.why.open_service": ("asset", "port"),
    "swarm.card.why.kev_listed": ("cve",),
    "swarm.card.why.auth_service": ("asset", "port"),
    "swarm.card.why.agent_proposal": ("asset",),
    "swarm.card.why.never_touch": ("asset",),
    "swarm.why.open_service": ("asset", "port"),
    "swarm.why.kev_listed": ("cve",),
    "swarm.why.finding": ("title",),
    "swarm.why.verify_previous": ("action_key",),
    "swarm.why.scope_gap": ("asset",),
}
for _a in CARD_ACTIONS:
    MESSAGE_PARAMS["swarm.card.what." + _card_suffix(_a)] = ("asset", "port")
    MESSAGE_PARAMS["swarm.card.if_no." + _card_suffix(_a)] = ("asset",)
    MESSAGE_PARAMS["swarm.card.undo." + _card_suffix(_a)] = ()
MESSAGE_PARAMS.update({
    "swarm.cosign.page.what": ("action_key",),
    "swarm.cosign.page.asset": ("asset",),
    "swarm.cosign.page.first": ("name",),
    "swarm.cosign.page.expires": ("expires",),
})
# Wave 4
for _k in ROUTE_TEMPLATE_KEYS:
    MESSAGE_PARAMS["swarm.route.title." + _k] = ("asset",)
    MESSAGE_PARAMS["swarm.route.counter." + _k] = ()
for _p, _q in ROUTE_STEPS:
    MESSAGE_PARAMS["swarm.route.step." + _p + "." + _q] = ("asset", "port", "service")
for _k in TRIGGER_KINDS:
    MESSAGE_PARAMS["swarm.trigger." + _k] = (TRIGGER_PARAM[_k],)
MESSAGE_PARAMS.update({
    "swarm.msg.route_closed": ("route",),
    "swarm.msg.routes_fewer": ("before", "now"),
    "swarm.watch.started": ("speed_key",),
    "swarm.watch.stopped": ("reason_key",),
    "swarm.watch.busy": (),
    "swarm.watch.pass_light": (),
    "swarm.watch.pass_sweep": (),
    "swarm.watch.pass_full": (),
    "swarm.watch.pass_event": ("kind_key",),
    "swarm.watch.killed": (),
    "swarm.watcher.agentic_alert": ("rule", "count"),
    "swarm.watcher.scanner_client": ("count",),
    "swarm.watcher.beacon": ("asset", "port"),
    "swarm.watcher.tarpit_file": ("asset",),
    "swarm.watcher.agent_tempo": ("count",),
    "swarm.ingest.imported": ("kind", "records"),
})
# Wave 5
MESSAGE_PARAMS.update({
    "swarm.exec.started": ("entry", "asset"),
    "swarm.respond.drafted": ("asset", "signals"),
    "swarm.decoy.proposed": ("type", "asset"),
    "swarm.decoy.expiring": ("date",),
    "swarm.watcher.llm_spend": ("count",),
    "swarm.card.who.catalogue_signed": (),
})
# Milestone 3 Wave D: live detectors (what = the detector ids that found something, e.g. "D1, D6")
MESSAGE_PARAMS.update({
    "swarm.check.live_detect": (),
    "swarm.watcher.live_detect": ("count", "what"),
})
for _s in EXEC_STEPS:
    MESSAGE_PARAMS["swarm.exec.step." + _s] = ("rc",)
# Wave C
MESSAGE_PARAMS.update({
    "swarm.live.plan_proposed": ("steps",),
    "swarm.live.run_started": ("plan",),
    "swarm.live.step.dry_run": ("method", "host"),
    "swarm.live.expiry.done": ("ip",),
    "swarm.live.expiry.needs_people": ("ip",),
    "swarm.live.expiry.failed": ("ip",),
    "swarm.live.review_due": ("target",),
    "swarm.live.watch.started": ("minutes",),
    "swarm.live.watch.alert_raised": ("what",),
    "swarm.live.connector_tested": ("result",),
})
for _a in WC_CARD_ACTIONS:
    MESSAGE_PARAMS["swarm.card.why." + _card_suffix(_a)] = ("steps",)
for _a in W5_CARD_ACTIONS:
    MESSAGE_PARAMS["swarm.card.what." + _card_suffix(_a)] = ("asset", "port")
    MESSAGE_PARAMS["swarm.card.if_no." + _card_suffix(_a)] = ("asset",)
    MESSAGE_PARAMS["swarm.card.undo." + _card_suffix(_a)] = ()
    MESSAGE_PARAMS["swarm.card.why." + _card_suffix(_a)] = ("asset",)


def card_key(part: str, action_id: str) -> str:
    """``swarm.card.<what|if_no|undo>.<action>`` for a Tier-2/3 registry id."""
    return "swarm.card." + part + "." + _card_suffix(action_id)

_SECRET_RES = (
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(-----END [A-Z ]*PRIVATE KEY-----|$)"),
    # Authorization / Proxy-Authorization headers (Bearer, Basic, Digest, NTLM, Negotiate, any scheme)
    re.compile(r"(?i)\b(proxy-)?authorization\s*[:=]\s*\S+(\s+[^\s,;]+)?"),
    re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}"),
    # Cookies and session ids
    re.compile(r"(?i)\b(set-)?cookie\s*[:=]\s*[^\n]*"),
    re.compile(r"(?i)\b(session[_-]?id|sessionid|sid|phpsessid|jsessionid|asp\.net_sessionid)\s*[:=]\s*[^\s;,]+"),
    # Well-known token shapes
    re.compile(r"\b(sk-[A-Za-z0-9_-]{20,}|sk_(live|test)_[A-Za-z0-9]{16,}|AIza[0-9A-Za-z\-_]{35}|gh[pousr]_[0-9A-Za-z]{36,}"
               r"|github_pat_[0-9A-Za-z_]{22,}|glpat-[0-9A-Za-z_-]{20,}|xox[abprs]-[0-9A-Za-z-]{10,}"
               r"|(AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA|AIPA)[0-9A-Z]{16})\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*"),          # JWT
    re.compile(r"(?i)\b(aws_secret_access_key|aws_session_token)\s*[:=]?\s*\S+"),
    # key=value / key: value
    re.compile(r"(?i)\b(password|passwd|passphrase|pwd|secret|client_secret|token|access_token|refresh_token"
               r"|apikey|api_key|api-key|x-api-key|private_key)\s*[:=]\s*\S+"),
    # "password hunter2" / "password is hunter2" (ordinary words after "password" are left alone)
    re.compile(r"(?i)\b(password|passwd|passphrase|pwd)\s+(is\s+)?(?!(?:policy|policies|reset|resets|change|changes|"
               r"changed|expiry|expires|expired|expiration|length|complexity|history|age|spray|spraying|guessing|"
               r"manager|managers|hash|hashes|reuse|reused|field|protected|protection|authentication|auth|login|"
               r"required|requirement|requirements|never|not|must|should|for|of|and|or|the|a|an|on|in|to|with|"
               r"was|were|set|sets|rule|rules|audit|check|checks|strength|weak|strong|lockout|based|less|"
               r"prompt|storage|stored|file|files|list|lists|found|missing|empty|blank|default|defaults)\b)\S{3,}"),
    re.compile(r"(?i)(?<=://)[^/\s:@]+:[^@\s/]+(?=@)"),                                 # user:pass@ in URLs
)


def clean_text(value: Any, limit: int = MAX_PARAM_CHARS) -> str:
    """A plain, single-line, length-capped string with control / hidden characters removed and
    secret-looking values masked. Never raises."""
    try:
        s = value if isinstance(value, str) else ("" if value is None else str(value))
    except Exception:
        return ""
    s = unicodedata.normalize("NFKC", s)
    out = []
    for ch in s:
        cat = unicodedata.category(ch)
        if ch in "\r\n\t":
            out.append(" ")
        elif cat in ("Cc", "Cf", "Co", "Cs", "Cn") or 0xE0000 <= ord(ch) <= 0xE007F:
            continue           # control, format (zero-width, bidi), private use, tag characters
        else:
            out.append(ch)
    s = " ".join("".join(out).split())
    for rx in _SECRET_RES:
        s = rx.sub("[hidden]", s)
    if len(s) > limit:
        s = s[: max(0, limit - 1)] + "…"
    return s


def is_message_key(key: Any) -> bool:
    return isinstance(key, str) and key in _KEYSET


def message(key: str, **params: Any) -> Dict[str, Any]:
    """Build a ``{"key", "params"}`` message. Raises ValueError for a key outside MESSAGE_KEYS or a
    ``*_key`` parameter that is not itself a message key (fail closed: nothing untranslatable is
    ever emitted)."""
    if not is_message_key(key):
        raise ValueError(f"not a swarm message key: {key!r}")
    out: Dict[str, str] = {}
    for name, val in params.items():
        if not re.fullmatch(r"[a-z][a-z0-9_]{0,31}", name):
            raise ValueError(f"bad parameter name {name!r}")
        if name.endswith("_key"):
            if not is_message_key(val):
                raise ValueError(f"parameter {name} must be a swarm message key")
            out[name] = str(val)
        else:
            out[name] = clean_text(val)
    return {"key": key, "params": out}


def validate_message(obj: Any) -> Optional[str]:
    """None when ``obj`` is a valid stored message (or None), else a short problem code."""
    if obj is None:
        return None
    if not isinstance(obj, dict) or set(obj) - {"key", "params"}:
        return "shape"
    if not is_message_key(obj.get("key")):
        return "key"
    params = obj.get("params", {})
    if not isinstance(params, dict):
        return "params"
    for name, val in params.items():
        if not isinstance(name, str) or not isinstance(val, str) or len(val) > MAX_PARAM_CHARS:
            return "params"
        if name.endswith("_key") and not is_message_key(val):
            return "param_key"
    return None


def stop_key(reason: str) -> str:
    return "swarm.stop." + (reason if reason in STOP_REASONS else "error")


def refuse_key(reason: str) -> str:
    k = "swarm.refuse." + str(reason)
    return k if k in _KEYSET else "swarm.refuse.needs_person"


def english(msg: Optional[Dict[str, Any]]) -> str:
    """A short English rendering for console output and logs (the GUI/report use the catalogue)."""
    if not msg:
        return ""
    params = dict(msg.get("params") or {})
    for k, v in list(params.items()):
        if k.endswith("_key"):
            params[k] = v.rsplit(".", 1)[-1].replace("_", " ")
    body = ", ".join(f"{k}={v}" for k, v in params.items())
    return f"{msg.get('key', '')}" + (f" ({body})" if body else "")
