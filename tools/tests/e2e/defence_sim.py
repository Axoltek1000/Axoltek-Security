# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""TEST-ONLY helper for the Wave C (active defence) GUI scenario S20, the Milestone 3 war-room scenario S21, the D1
incident scenario S22 and the defence-* screenshots.

It plays the parts that are NOT the desktop app: the engagement's setup files, the approvers' simulated phones (an
authenticator app and the phone pages) and the alert that proposes a plan. The desktop app itself is driven in the
browser by tools/tests/test-gui-e2e.mjs / capture-gui-screenshots.mjs. Everything happens inside the E2E sandbox
(the system temp folder): the vault uses the fixed TEST key of axoltek.swarm.fixtures_seal, the phone links are read
from the sandbox outbox files the launcher's seams write, and every connector call goes to the offline fake estate.
Nothing leaves the computer; no real person, address or account is used (example.com, RFC 5737 / 5735 addresses).

Usage (cwd = tools/, AXOLTEK_E2E_SANDBOX set): ``python tests/e2e/defence_sim.py <command> <engagement> <sandbox> ...``

  seed                       scope, approvers (Approver A/B + one backup) with phone channels, the test vault with
                             demo connectors (webhook left out: the person adds it in the app), edge = opnsense
  enrol <aid> <code> <eid>   the approver's phone opens the enrolment link it received and finishes enrolment
  code <aid>                 the next unused code of that approver's authenticator app
  plan <incident>            an alert proposes a containment plan (block an outside attacker address)
  cosign <aid> <name>        the second approver's phone opens the link it received and confirms with its code
  d1detect <incident>        S22: the D1 detector reports a suspicious sign-in followed by a hidden inbox rule for the
                             incident and an alert proposes the matching account containment plan (turn sign-in off,
                             remove the attacker's sign-in method and the inbox rule); the war room shows its card
  calls                      how many calls reached the fake estate (connector mock of the apply child) and the
                             changing HTTP calls (method and path only, no host, no body)
  wrdetect <incident>        Milestone 3 (S21): a warning check reports a finding for the incident and an alert
                             proposes the matching plan; the war room shows its decision card
  wrphone <aid> <name> <go|no_go>
                             Milestone 3 (S21): the approver's enrolled phone opens the war-room link it received
                             (read from the sandbox outbox), reads the war room as that phone and decides with its
                             own code, through the same functions the alert service's phone page calls
  demo                       a complete picture for the screenshots: all of the above, a run with its timeline,
                             an undo plan waiting for two people and a second plan waiting for approval

Prints one JSON line. Exit 0 = the command ran (see "ok"), 2 = refused (not in the sandbox).
"""
from __future__ import annotations

import base64
import html
import importlib.util
import json
import re
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List
from urllib.parse import unquote

HERE = Path(__file__).resolve().parent
_CSRF = re.compile(r'name="csrf" value="([0-9a-f]{64})"')
_SECRET = re.compile(r"secret=([A-Z2-7]+)")
RESPONSE_ID = "RSP-0000e2e0"


def _launcher() -> Any:
    spec = importlib.util.spec_from_file_location("gui_sim_launcher_defence", str(HERE / "gui_sim_launcher.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
    return mod


def _in_temp(p: Path) -> bool:
    try:
        t = Path(tempfile.gettempdir()).resolve()
        return t in p.resolve().parents
    except Exception:
        return False


class Sim:
    def __init__(self, eng: Path, sandbox: Path) -> None:
        self.L = _launcher()
        self.L.install_sim_clock(start=self.L.sim_clock_start(sandbox))   # the GUI's simulated clock
        self.eng, self.sb = eng, sandbox
        self.L.install_defence_child_seams(sandbox)                        # test vault key + phone outbox
        from axoltek.swarm import approver_devices as ad
        self.ad = ad
        self.phones = sandbox / "defence-phones"

    # ---------------------------------------------------------------------------------------------- helpers
    @staticmethod
    def now() -> Any:
        from datetime import datetime, timezone
        return datetime.now(timezone.utc).replace(microsecond=0)

    def _messages(self, name: str) -> List[Dict[str, Any]]:
        f = self.sb / name
        if not f.is_file():
            return []
        return [json.loads(x) for x in f.read_text(encoding="utf-8").splitlines() if x.strip()]

    def _last_link(self, name: str, aid: str, part: str) -> str:
        for m in reversed(self._messages(name)):
            link = str((m.get("message") or {}).get("link") or "")
            if m.get("to") == aid and part in link:
                return link
        raise RuntimeError(f"no {part} link was sent to {aid}")

    def _phone(self, aid: str) -> Dict[str, Any]:
        return json.loads((self.phones / f"{aid}.json").read_text(encoding="utf-8"))

    def _save_phone(self, aid: str, p: Dict[str, Any]) -> None:
        self.phones.mkdir(parents=True, exist_ok=True)
        (self.phones / f"{aid}.json").write_text(json.dumps(p), encoding="utf-8")

    # ---------------------------------------------------------------------------------------------- commands
    def seed(self) -> Dict[str, Any]:
        from axoltek.alerting import vault_bridge as vb
        from axoltek.swarm import fixtures_live as fl
        from axoltek.swarm import fixtures_seal as fs
        self.eng.mkdir(parents=True, exist_ok=True)
        n = self.now()
        fl.write_live_scope(self.eng, now=n)
        approvers = fs.make_demo_approvers(self.eng, backups=1, now=n)
        connectors = fs.make_demo_vault(self.eng, now=n)
        # The webhook connector is added by the person in the app (S20); the demo one is removed here.
        if connectors.get("webhook"):
            vb.remove_connector(self.eng, connectors.pop("webhook"), by=fs.DEMO_NAMES["first"], confirm=True, now=n)
        fl.write_live_scope(self.eng, now=n, edge_connector=connectors.get("opnsense"))
        return {"ok": True, "approvers": approvers, "connectors": sorted(connectors)}

    def enrol(self, aid: str, pairing: str, enrolment_id: str) -> Dict[str, Any]:
        ad = self.ad
        token = self._last_link(self.L.ENROL_OUTBOX, aid, "/v1/enrol/").rsplit("/", 1)[1]
        name = ad.registered_approvers(self.eng)[aid]["name"]
        n = self.now()
        page = ad.render_enrol_get(self.eng, token, now=n)
        m = _CSRF.search(page)
        if not m:
            return {"ok": False, "error": "no_form"}
        res = ad.enrol_post(self.eng, token, {"csrf": m.group(1), "typed_name": name, "pairing_code": pairing},
                            device_cookie=None, client={"gui_session": False}, now=n)
        if not res.set_cookie:
            return {"ok": False, "error": "step1_refused"}
        cookie = res.set_cookie.split(";", 1)[0].split("=", 1)[1]
        sm, cm = _SECRET.search(unquote(res.html)), _CSRF.search(res.html)
        if not sm or not cm:
            return {"ok": False, "error": "step2_page"}
        b32 = sm.group(1)
        seed = base64.b32decode(b32 + "=" * (-len(b32) % 8))
        ad.enrol_post(self.eng, token, {"csrf": cm.group(1), "totp_code": ad.totp(seed, n)}, device_cookie=cookie,
                      client={"gui_session": False}, now=n)
        st = ad.enrolment_status(self.eng, enrolment_id, now=n)
        if st.get("state") != "done":
            return {"ok": False, "error": "step2_refused", "state": st.get("state")}
        self._save_phone(aid, {"device_id": st.get("device_id"), "cookie": cookie, "seed": b32,
                               "reserved": [ad.totp_step(n)]})
        return {"ok": True, "device_id": st.get("device_id")}

    def code(self, aid: str) -> str:
        """The authenticator app's code for a time step the app has not used yet (each code works once)."""
        from datetime import datetime, timezone
        ad = self.ad
        p = self._phone(aid)
        seed = base64.b32decode(p["seed"] + "=" * (-len(p["seed"]) % 8))
        for _ in range(60):
            doc, state = ad._load(self.eng)
            dev = (ad._active_devices(doc, aid, self.eng) or {}).get(p["device_id"]) if state == "ok" else None
            used = {int(s) for s in ((dev or {}).get("used_steps") or []) if isinstance(s, int)}
            used |= {int(s) for s in p.get("reserved") or []}
            cur = ad.totp_step(self.now())
            for step in (cur, cur + 1):
                if step not in used:
                    p["reserved"] = (list(p.get("reserved") or []) + [step])[-12:]
                    self._save_phone(aid, p)
                    return ad.totp(seed, datetime.fromtimestamp(step * ad.TOTP_PERIOD_S, timezone.utc))
            time.sleep(2)
        raise RuntimeError("no unused code step")

    def plan(self, incident: str, cls: str = "external_attack_source", response_id: str = RESPONSE_ID,
             event_id: str = "EV-0001") -> Dict[str, Any]:
        from axoltek.swarm import fixtures_live as fl
        from axoltek.swarm import live_executor
        t = dict(fl.default_targets(self.now())[cls])
        t["incident_id"] = incident
        r = live_executor.propose_plan(self.eng, response_id=response_id, detection_class=cls,
                                       targets=t, source_event_ids=[event_id], run_id="run-e2e-wavec", now=self.now())
        return {"ok": bool(r.get("ok")), "plan_id": r.get("plan_id"), "card_id": r.get("card_id"),
                "error": r.get("error")}

    def cosign(self, aid: str, name: str) -> Dict[str, Any]:
        from axoltek.swarm import cosign
        token = self._last_link(self.L.COSIGN_OUTBOX, aid, "/v1/cosign/").rsplit("/", 1)[1]
        p = self._phone(aid)
        page = cosign.render_get(self.eng, token, now=self.now(), device_cookie=p["cookie"])
        m = _CSRF.search(page)
        if not m:
            return {"ok": False, "error": "no_form", "page": re.sub(r"<[^>]+>", " ", page)[:300]}
        form = {"csrf": m.group(1), "typed_name": name, "device_code": self.code(aid)}
        done = cosign.confirm(self.eng, token, form, now=self.now(),
                              client={"gui_session": False, "device_cookie": p["cookie"]})
        text = html.unescape(str(done))
        return {"ok": cosign.PAGE_EN["swarm.cosign.page.done_live"] in text,
                "shows_plan": "81.2.69.160" in html.unescape(page),
                "page": "" if cosign.PAGE_EN["swarm.cosign.page.done_live"] in text else re.sub(r"<[^>]+>", " ", text)[:300]}

    def wrdetect(self, incident: str) -> Dict[str, Any]:
        from axoltek.swarm import fixtures_live as fl
        from axoltek.swarm import warroom as wr
        from axoltek.swarm.fixtures_warroom import demo_finding
        cls = "external_attack_source"
        wr._ensure_known(self.eng, incident, detection_class=cls, n=self.now())
        pl = self.plan(incident)
        if not pl.get("ok"):
            return {"ok": False, "error": pl.get("error") or "plan_refused"}
        targets = {k: v for k, v in fl.default_targets(self.now())[cls].items() if k != "incident_id"}
        posted = wr.post_detection(self.eng, incident, demo_finding(detection_class=cls, finding_id="DF-0000e2e1",
                                                                     detector="D9", targets=targets),
                                   plan_id=pl["plan_id"], now=self.now())
        return {"ok": bool(posted.get("ok")), "plan_id": pl["plan_id"], "card_id": pl.get("card_id"),
                "wr_card_id": posted.get("card_id"), "error": posted.get("error")}

    def d1detect(self, incident: str) -> Dict[str, Any]:
        """S22: a D1 incident (a suspicious sign-in, then a hidden inbox rule on the same mailbox). The warning check
        reports its finding to the war room and the alert proposes the account containment plan. Example data only
        (user.one@example.com of the fake estate)."""
        from axoltek.swarm import fixtures_live as fl
        from axoltek.swarm import warroom as wr
        from axoltek.swarm.fixtures_warroom import demo_finding
        cls = "risky_signin_inbox_rule"
        wr._ensure_known(self.eng, incident, detection_class=cls, n=self.now())
        pl = self.plan(incident, cls=cls, response_id="RSP-0000e2e2", event_id="EV-0022")
        if not pl.get("ok"):
            return {"ok": False, "error": pl.get("error") or "plan_refused"}
        targets = {k: v for k, v in fl.default_targets(self.now())[cls].items() if k != "incident_id"}
        posted = wr.post_detection(self.eng, incident,
                                   demo_finding(detection_class=cls, finding_id="DF-0000e2e2", detector="D1",
                                                targets=targets, signals=3, sources=2),
                                   plan_id=pl["plan_id"], now=self.now())
        return {"ok": bool(posted.get("ok")), "plan_id": pl["plan_id"], "card_id": pl.get("card_id"),
                "wr_card_id": posted.get("card_id"), "user": fl.USER, "rule_id": fl.RULE_IDS[0],
                "method_id": fl.METHOD_IDS[0], "error": posted.get("error")}

    def wrphone(self, aid: str, name: str, decision: str) -> Dict[str, Any]:
        from axoltek.swarm import warroom as wr
        token = self._last_link(self.L.ENROL_OUTBOX, aid, "/v1/warroom/").rsplit("/", 1)[1]
        p = self._phone(aid)
        access, why = wr.phone_access(self.eng, token, p["cookie"], now=self.now())
        if access is None:
            return {"ok": False, "error": why or "not_found"}
        wrong, _w = wr.phone_access(self.eng, token, "0" * 43, now=self.now())     # another phone: refused
        viewer = wr.Viewer(surface="phone", name=access.name, approver_id=access.approver_id,
                           device_id=access.device_id, lang="en")
        st = wr.state(self.eng, access.incident_id, viewer=viewer, now=self.now())
        cards = [c for c in st.get("cards") or [] if c.get("state") == "waiting_second"]
        if not cards:
            return {"ok": False, "error": "no_waiting_card", "states": [c.get("state") for c in st.get("cards") or []]}
        res = wr.decide_phone(self.eng, access, card_id=cards[0]["card_id"], decision=decision, typed_name=name,
                              device_code=self.code(aid) if decision == "go" else "", device_cookie=p["cookie"],
                              now=self.now())
        return {"ok": bool(res.get("ok")), "error": res.get("error"), "card_id": cards[0]["card_id"],
                "other_phone_refused": wrong is None, "link_in_page": token in json.dumps(st)}

    def calls(self) -> Dict[str, Any]:
        f = self.sb / self.L.CONNECTOR_CALLS_DIR / "connector-calls.jsonl"
        lines = [x for x in (f.read_text(encoding="utf-8").splitlines() if f.is_file() else []) if x.strip()]
        changes: List[str] = []
        for x in lines:
            try:
                c = json.loads(x)
            except ValueError:
                continue
            if c.get("kind") == "http" and str(c.get("method") or "").upper() != "GET":
                path = re.sub(r"^https://[^/]+", "", str(c.get("url") or "")).split("?", 1)[0]
                changes.append(f"{str(c.get('method')).upper()} {unquote(path)}")
        return {"ok": True, "n": len(lines), "changes": changes}

    def demo(self) -> Dict[str, Any]:
        """The screenshot picture: a live-ready engagement with both phones, an active war room, a run that turned off
        a cloud access key (fake estate), an undo plan waiting for two people and a new plan waiting for approval.
        No outside (public) address is used: the screenshot privacy check allows documentation and simulation
        ranges only, so the demo turns off a cloud key and an inbox rule instead of blocking an attacker address."""
        from axoltek.alerting import vault_bridge as vb
        from axoltek.swarm import fixtures_live as fl
        from axoltek.swarm import fixtures_seal as fs
        from axoltek.swarm import live_executor
        self.eng.mkdir(parents=True, exist_ok=True)
        n = self.now()
        h = fl.LiveHarness(self.eng, now=n)
        for cid, ok in ((h.connectors.get("opnsense"), True), (h.connectors.get("graph"), True)):
            if cid:
                vb.record_test(self.eng, cid, ok=ok, error_key=None, now=n)
        first = h.propose("cloud_key_anomaly")
        res, _tr, _rn, _est = h.run(first)
        run_id = res.get("run_id")
        undo = live_executor.propose_rollback(self.eng, run_id, steps=None, by=fs.DEMO_NAMES["first"], now=self.now()) \
            if run_id else {"ok": False}
        second = h.propose("risky_signin_inbox_rule")
        # The live war room (war-room screenshots): the warning check behind the second plan reports its finding for
        # the seal's incident, so the war room lists one open incident with its plain-language decision card.
        # Example data only.
        wr_card = self._demo_warroom(h, second)
        return {"ok": bool(first.get("ok")) and bool(res.get("run_id")) and bool(wr_card.get("ok")), "run": run_id,
                "outcome": res.get("outcome"), "undo": bool(undo.get("ok")), "second": bool(second.get("ok")),
                "seal": bool(h.seal_id), "incident": h.incident_id, "wr_card": wr_card.get("card_id"),
                "wr_error": wr_card.get("error")}

    def _demo_warroom(self, h: Any, plan: Dict[str, Any]) -> Dict[str, Any]:
        from axoltek.swarm import warroom as wr
        from axoltek.swarm.fixtures_warroom import demo_finding
        cls = "risky_signin_inbox_rule"
        wr._ensure_known(self.eng, h.incident_id, detection_class=cls, n=self.now())
        targets = {k: v for k, v in h.targets(cls).items() if k != "incident_id"}
        posted = wr.post_detection(self.eng, h.incident_id,
                                   demo_finding(detection_class=cls, finding_id="DF-0000d3a0", detector="D1",
                                                targets=targets, signals=3, sources=2),
                                   plan_id=plan.get("plan_id") if plan.get("ok") else None, now=self.now())
        if not posted.get("ok") or not plan.get("ok"):
            return {"ok": False, "error": posted.get("error") or plan.get("error") or "plan_refused"}
        # Approver A's Go at this computer (as the GUI records it), so the card waits for a second person and is the
        # first card of the war room in every language (pending cards are sorted waiting_second first).
        first = self._demo_first_go(h, plan["plan_id"])
        wr.sync_sources(self.eng, h.incident_id, now=self.now())
        return {"ok": bool(first.get("ok")), "card_id": posted.get("card_id"), "error": first.get("error")}

    def _demo_first_go(self, h: Any, plan_id: str) -> Dict[str, Any]:
        from datetime import timedelta
        from axoltek.swarm import approver_devices as ad
        from axoltek.swarm import cosign, hitl_queue
        from axoltek.swarm import fixtures_seal as fs
        from axoltek.swarm import live_executor as le
        from axoltek.trust import tickets as tk
        at = self.now() + timedelta(seconds=40)
        cid = (le.get_plan(self.eng, plan_id) or {}).get("card_id")
        r = hitl_queue.decide(self.eng, cid, "APPROVE", approver=fs.DEMO_NAMES["first"],
                              signer=tk.SessionSigner.generate())
        if not r.get("ok"):
            return r
        item = cosign._card(self.eng, cid, at)["items"][0]["item_id"]
        ticket = cosign._first_approval(self.eng, item)["ticket_id"]
        plan = le._load_plan(self.eng, plan_id)
        auth = h.demo["authenticators"]["approver-first"]
        proof = ad.verify_code(self.eng, "approver-first", auth.code(at), purpose=f"plan:{plan_id}",
                               bind=plan["plan_sha256"], now=at)
        if proof is None:
            return {"ok": False, "error": "device_code_invalid"}
        return cosign.record_device_approval(
            self.eng, proof, role="first", card_id=cid, item_id=item, ticket_id=ticket, cosign_id=None,
            plan_id=plan_id, plan_sha256=plan["plan_sha256"], seal_id=h.seal_id, typed_name=fs.DEMO_NAMES["first"],
            surface="desktop-gui", override_never_isolate=False, now=at)


def main(argv: List[str]) -> int:
    if len(argv) < 3:
        print(json.dumps({"ok": False, "error": "usage"}))
        return 2
    cmd, eng, sb = argv[0], Path(argv[1]), Path(argv[2])
    if not _in_temp(eng) or not _in_temp(sb):
        print(json.dumps({"ok": False, "error": "outside_the_sandbox"}))
        return 2
    rest = argv[3:]
    sim = Sim(eng, sb)
    try:
        if cmd == "seed":
            out = sim.seed()
        elif cmd == "enrol":
            out = sim.enrol(rest[0], rest[1], rest[2])
        elif cmd == "code":
            out = {"ok": True, "code": sim.code(rest[0])}
        elif cmd == "plan":
            out = sim.plan(rest[0])
        elif cmd == "cosign":
            out = sim.cosign(rest[0], rest[1])
        elif cmd == "wrdetect":
            out = sim.wrdetect(rest[0])
        elif cmd == "d1detect":
            out = sim.d1detect(rest[0])
        elif cmd == "wrphone":
            out = sim.wrphone(rest[0], rest[1], rest[2])
        elif cmd == "calls":
            out = sim.calls()
        elif cmd == "demo":
            out = sim.demo()
        else:
            out = {"ok": False, "error": "unknown_command"}
    except Exception as exc:  # noqa: BLE001 - reported to the harness as data
        out = {"ok": False, "error": f"{type(exc).__name__}: {str(exc)[:300]}"}
    print(json.dumps(out, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
