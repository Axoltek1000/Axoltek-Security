# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Wave 5 demo data and test doubles (docs/dev/SWARM-WAVE5-CONTRACT.md 3.8).

Synthetic only: RFC 5737 addresses, example names, the harmless ``example-tool`` fixture catalogue. Writes inside the
given folders only. Nothing here runs a program, opens a connection or changes the operating system:

* :class:`FakeExecBackend` records the argv it is given and returns the configured exit codes;
* :func:`FakeSandboxBackends` / :class:`FakeCanaryLauncher` stand in for the OS sandbox and its canary child;
* :func:`make_demo_ceremony` performs the key ceremony with a throwaway key and a random synthetic passphrase, and
  refuses any folder outside the system temp folder (never the owner's real key store).
"""

from __future__ import annotations

import json
import secrets
import shutil
import tempfile
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

from axoltek.swarm import SWARM_DIRNAME

REPO_ROOT = Path(__file__).resolve().parents[3]
FIXTURE_CATALOGUE = REPO_ROOT / "tools" / "tests" / "fixtures" / "swarm" / "catalogue" / "remediation-commands.json"
FIXTURE_USAGE = REPO_ROOT / "tools" / "tests" / "fixtures" / "swarm" / "usage" / "llm-usage.csv"
DEMO_OWNER = "Alex Example"
DEMO_SECOND = "Sam Example"
LOCAL = "127.0.0.1"
WEB = "192.0.2.10"
FILES = "192.0.2.20"

_ROLLBACK_VERBS = ("disable", "install", "restore", "revert")


# ------------------------------------------------------------------------------------------- doubles ---
class FakeExecBackend:
    """``ExecBackend`` double: records every argv (and appends it to ``outbox_path`` as JSON lines) and returns
    ``rc[step]``. The step is read from the ``example-tool`` verb (``show`` = pre-check, ``verify`` = post-check,
    ``disable / install / restore / revert`` = undo, anything else = the command). An rc of ``"timeout"`` returns
    what the real backend returns on a time-out. Runs nothing; its results are stamped ``simulated``."""

    simulated = True

    def __init__(self, outbox_path: Optional[Union[str, Path]] = None, rc: Optional[Dict[str, Any]] = None,
                 on_call: Any = None):
        self.outbox = Path(outbox_path) if outbox_path else None
        self.rc = {"precheck": 0, "command": 0, "postcheck": 0, "rollback": 0, **(rc or {})}
        self.calls: List[Dict[str, Any]] = []
        self.on_call = on_call
        self._lock = threading.Lock()

    @staticmethod
    def step_of(argv: List[str]) -> str:
        verb = argv[2] if len(argv) > 2 else ""
        if verb == "show":
            return "precheck"
        if verb == "verify":
            return "postcheck"
        if verb in _ROLLBACK_VERBS:
            return "rollback"
        return "command"

    def __call__(self, argv: List[str], stdin: Optional[str], timeout_s: float) -> Tuple[int, str, str]:
        if not isinstance(argv, list) or not all(isinstance(a, str) for a in argv):
            return -1, "", "bad argv"
        step = self.step_of(argv)
        call = {"step": step, "argv": list(argv), "stdin": stdin is not None, "timeout_s": timeout_s}
        with self._lock:
            self.calls.append(call)
            if self.outbox is not None:
                self.outbox.parent.mkdir(parents=True, exist_ok=True)
                with open(self.outbox, "a", encoding="utf-8", newline="\n") as fh:
                    fh.write(json.dumps(call, sort_keys=True) + "\n")
        if callable(self.on_call):
            self.on_call(call)
        rc = self.rc.get(step, 0)
        if rc == "timeout":
            return -1, "", "timeout"
        return int(rc), f"example-tool {step} done\n", ""


class _FakeBackend:
    def __init__(self, name: str, available: bool = True):
        self.name = name
        self._available = available
        self.wrapped = 0

    def available(self) -> bool:
        return self._available

    def wrap(self, popen_kwargs: Dict[str, Any]) -> Dict[str, Any]:
        self.wrapped += 1
        kw = dict(popen_kwargs)
        env = dict(kw.get("env") or {})
        env["FAKE_OS_SANDBOX_" + self.name.upper()] = "1"
        kw["env"] = env
        return kw


def FakeSandboxBackends(result: str = "verified") -> Dict[str, Any]:   # noqa: N802 - contract name
    """``verified``: every backend available. ``partial``: no backend for the network limit (the honest Wave 5
    situation when no firewall rule is in place). ``unavailable``: none available."""
    from axoltek.swarm.os_sandbox import CHECKS
    out: Dict[str, Any] = {}
    for c in CHECKS:
        avail = result == "verified" or (result == "partial" and c != "network_broker_only")
        out[c] = _FakeBackend(c, available=avail)
    return out


class FakeCanaryLauncher:
    """Canary double: a limit counts as "blocked" when its fake backend wrapped the launch (or when ``blocked``
    names it explicitly). Records the kwargs; starts nothing."""

    def __init__(self, blocked: Optional[Dict[str, bool]] = None, raise_error: bool = False):
        self.blocked = blocked
        self.raise_error = raise_error
        self.calls: List[Dict[str, Any]] = []

    def __call__(self, popen_kwargs: Dict[str, Any], *, work_dir: Path, broker_port: int) -> Dict[str, bool]:
        from axoltek.swarm.os_sandbox import CHECKS
        self.calls.append({"kwargs": dict(popen_kwargs), "work_dir": str(work_dir), "broker_port": broker_port})
        if self.raise_error:
            raise RuntimeError("canary could not start")
        if self.blocked is not None:
            return {c: bool(self.blocked.get(c)) for c in CHECKS}
        env = popen_kwargs.get("env") or {}
        return {c: env.get("FAKE_OS_SANDBOX_" + c.upper()) == "1" for c in CHECKS}


# -------------------------------------------------------------------------------------------- ceremony ---
def _inside_temp(root: Path) -> bool:
    try:
        t = Path(tempfile.gettempdir()).resolve()
        r = Path(root).resolve()
        return t in r.parents
    except Exception:
        return False


def make_demo_ceremony(root: Union[str, Path], *, state: str = "active",
                       catalogue_path: Optional[Union[str, Path]] = None,
                       now: Optional[datetime] = None) -> Dict[str, Any]:
    """Perform the ceremony in a throwaway folder (tests and the GUI sandbox only).

    The catalogue is copied next to ``root`` first (``<root>/../catalogue/remediation-commands.json``) so
    ``catalogue_changed`` can edit the copy. Returns ``{"ok", "state", "catalogue_path", "passphrase"}``; the
    passphrase is random and synthetic. Refuses a root outside the system temp folder."""
    from axoltek.trust import ceremony
    r = Path(root)
    if not _inside_temp(r):
        return {"ok": False, "error": "not_temp"}
    if state not in ("active", "catalogue_changed", "revoked"):
        return {"ok": False, "error": "bad_value"}
    src = Path(catalogue_path) if catalogue_path else FIXTURE_CATALOGUE
    cat_dir = r.parent / (r.name + "-catalogue")
    cat_dir.mkdir(parents=True, exist_ok=True)
    cat = cat_dir / "remediation-commands.json"
    shutil.copyfile(src, cat)
    r.mkdir(parents=True, exist_ok=True)
    pw = "demo-" + secrets.token_urlsafe(18)
    rev = ceremony.review_list(catalogue_path=cat)
    if not rev.get("ok"):
        return {"ok": False, "error": "catalogue_invalid"}
    res = ceremony.perform(r, owner_name=DEMO_OWNER, passphrase=pw, passphrase_again=pw,
                           reviewed_sha256=rev["catalogue_sha256"], confirm=True, catalogue_path=cat, now=now)
    if not res.get("ok"):
        return res
    if state == "catalogue_changed":
        doc = json.loads(cat.read_text(encoding="utf-8"))
        doc["description"] = str(doc.get("description") or "") + " (edited after the ceremony)"
        cat.write_text(json.dumps(doc, indent=2), encoding="utf-8")
    elif state == "revoked":
        rv = ceremony.revoke(r, by=DEMO_OWNER, confirm=True, now=now)
        if not rv.get("ok"):
            return rv
    st = ceremony.status(r, catalogue_path=cat)
    return {"ok": st.get("state") == state, "state": st.get("state"), "catalogue_path": str(cat), "passphrase": pw}


# ---------------------------------------------------------------------------------------- demo run ---
def make_respond_run(eng: Union[str, Path]) -> Dict[str, Any]:
    """The ``respond`` scenario of :func:`axoltek.swarm.fixtures.make_demo_run` (contract 3.8)."""
    from axoltek.remediation import executor
    from axoltek.swarm import decoy_keeper, exec_results, replay, responder
    from axoltek.swarm.fixtures import make_demo_run
    from axoltek.swarm.fixtures_approvals import _ensure_scope
    from axoltek.swarm.ingest import import_path
    e = Path(eng)
    base = make_demo_run(e, "basic")
    if not base.get("ok"):
        return base
    _ensure_scope(e)
    n = datetime.now(timezone.utc).replace(microsecond=0)
    run_id = secrets.token_hex(16)
    out: Dict[str, Any] = {"ok": True, "run_id": run_id}

    # --- executions: succeeded + verified, failed and rolled back, refused (remote target) -------------------
    def result(outcome: str, asset: str, entry: str, refuse_key: Optional[str] = None,
               steps: Optional[List[str]] = None) -> Dict[str, Any]:
        rid = exec_results.new_result_id()
        at = n.strftime("%Y-%m-%dT%H:%M:%SZ")
        st = [{"step": s, "rc": 0 if not (outcome == "failed_rolled_back" and s == "postcheck") else 1,
               "timed_out": False, "started_at": at, "ended_at": at, "output_evidence_id": None,
               "stdout_sha256": "0" * 64, "stderr_sha256": "0" * 64} for s in (steps or [])]
        return exec_results.append_result(e, {
            "result_id": rid, "run_id": run_id, "item_id": None, "card_id": None, "ticket_ids": [],
            "action_id": "CATALOGUE-T2-COMMAND", "entry_id": entry, "asset": asset, "tier": 2,
            "human_action": f"APPROVED_BY:[{DEMO_OWNER}]", "argv_sha256": "1" * 64,
            "rollback_sha256": "2" * 64 if outcome != "refused" else None, "catalogue_sha256": "3" * 64,
            "ceremony_key": "sha256:" + "4" * 64, "ring": None, "rollback_of": None, "steps": st,
            "outcome": outcome, "refuse_key": refuse_key, "verified": None, "at": at})
    ok_rec = result("succeeded", LOCAL, "example-hardening-enforce", steps=["precheck", "command", "postcheck"])
    exec_results.append_verify(e, ok_rec["result_id"], "VERIFIED_FIXED", at=n.strftime("%Y-%m-%dT%H:%M:%SZ"))
    result("failed_rolled_back", LOCAL, "example-window-change",
           steps=["precheck", "command", "postcheck", "rollback"])
    result("refused", FILES, "example-hardening-enforce", refuse_key="swarm.refuse.remote_target")
    out["exec_ok"] = ok_rec["result_id"]

    # --- containment: one released, one waiting for two people, one one-signal draft (no card) ---------------
    two = [{"source": "alert", "evidence_id": None}, {"source": "decoy", "evidence_id": None}]
    at = (n - timedelta(seconds=40)).strftime("%Y-%m-%dT%H:%M:%SZ")
    r1 = responder.draft(e, trigger={"kind": "alert", "at": at, "assets": [WEB], "signals": two}, run_id=run_id,
                         now=n)
    r2 = responder.draft(e, trigger={"kind": "decoy_trip", "at": at, "assets": [FILES], "signals": two},
                         run_id=run_id, now=n)
    rel = responder.release(e, r1.get("response_id", ""), names=[DEMO_OWNER, DEMO_SECOND], now=n)
    # A later single alert on the web server (its earlier package was released, so this is a new one-signal draft;
    # one on the file server would join the package still waiting there).
    r3 = responder.draft(e, trigger={"kind": "alert", "at": at, "assets": [WEB]}, run_id=run_id, now=n)
    out["response"] = {"released": r1.get("response_id"), "waiting": r2.get("response_id"),
                       "one_signal": r3.get("response_id"), "release_ok": rel.get("ok")}

    # --- decoys: proposed, released, placed (with expiry) ---------------------------------------------------
    doc = decoy_keeper.load(e)
    exp = (n + timedelta(days=90)).strftime("%Y-%m-%d")
    props = []
    for i, (tt, asset) in enumerate((("canary_file", FILES), ("honey_spn", WEB), ("canary_db_row", FILES))):
        p = {"proposal_id": "DP-" + secrets.token_hex(4), "token_type": tt,
             "near": {"asset": asset, "route_id": None, "choke_score": 0}, "expires": exp,
             "state": "proposed" if i == 0 else "waiting_two_people", "card_id": None, "register_entry_id": None,
             "created_at": n.strftime("%Y-%m-%dT%H:%M:%SZ")}
        if i > 0:
            p["card_id"] = decoy_keeper._queue_card(e, p, run_id, n)
        props.append(p)
    doc["proposals"].extend(props)
    decoy_keeper._save(e, doc)
    rel1 = decoy_keeper.release(e, props[1]["proposal_id"], names=[DEMO_OWNER, DEMO_SECOND], now=n)
    rel2 = decoy_keeper.release(e, props[2]["proposal_id"], names=[DEMO_OWNER, DEMO_SECOND], now=n)
    placed = decoy_keeper.mark_placed(e, props[2]["proposal_id"], by=DEMO_OWNER, now=n)
    decoy_keeper.sweep(e, now=n)
    out["decoys"] = {"released": rel1.get("ok"), "released2": rel2.get("ok"), "placed": placed.get("ok")}

    # --- replay: fired, partial and missed (a missed / partial pair from deliberately reduced copies) ---------
    rp_dir = e / SWARM_DIRNAME / "replay-demo-scenarios"
    rp_dir.mkdir(parents=True, exist_ok=True)
    for f in sorted(replay.SCENARIOS_DIR.glob("*.json")):
        d = json.loads(f.read_text(encoding="utf-8"))
        if d["scenario_id"] == "webshell_drop":
            d["events"] = [{"EventID": 1, "Computer": "web-01.example.test", "Image": "C:\\Tools\\example.exe"}]
        if d["scenario_id"] == "directory_copy":
            d["expected"] = list(d["expected"]) + ["agentic_shell_spawns_downloader"]
        (rp_dir / f.name).write_text(json.dumps(d), encoding="utf-8")
    out["replay"] = replay.run(e, now=n, scenarios_dir=rp_dir)
    shutil.rmtree(rp_dir, ignore_errors=True)

    # --- AI-service usage file with one spending spike ------------------------------------------------------
    imp = import_path(e, FIXTURE_USAGE, kind="llm-usage", by="demo")
    out["usage_import"] = imp.get("import_id")
    wdoc = {"schema": "axoltek.swarm.watcher/1", "run_id": run_id, "generated_at": n.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "agentic_alerts": 0, "scanner_clients": 0, "agent_like_identities": 0, "beacons": 0,
            "llm_spend_spikes": 1, "tarpit_files": [], "imports_used": [imp.get("import_id")] if imp.get("ok") else []}
    from axoltek.swarm import watcher
    watcher.save(e, wdoc)

    # --- one catalogue card (no ceremony here: a recommendation that still shows its exact command) ----------
    cat = executor.propose_catalogue(e, "example-hardening-enforce", asset=LOCAL, run_id=run_id,
                                     catalogue_path=FIXTURE_CATALOGUE, ceremony_root=e / "no-ceremony",
                                     local_addresses=[LOCAL], now=n)
    out["catalogue_card"] = cat.get("card_id")
    out["ok"] = bool(r1.get("ok") and r2.get("ok") and r3.get("ok") and rel.get("ok") and rel1.get("ok")
                     and placed.get("ok") and out["replay"].get("ok") and imp.get("ok") and cat.get("ok"))
    return out
