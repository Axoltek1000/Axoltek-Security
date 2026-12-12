# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Wave C lane SEAL: approver phone enrolment and device codes (axoltek.swarm.approver_devices).

Temp engagement folders, a fixed test vault key, example names (Approver A / B / C) and example.com identities. The
phone is simulated by fixtures_seal.FakeAuthenticator, which goes through the real enrolment pages."""

import html
import json
import os
import re
import tempfile
from datetime import datetime, timedelta, timezone

import pytest

from axoltek.alerting import vault_bridge as vb
from axoltek.swarm import approver_devices as ad
from axoltek.swarm import fixtures_seal as fx

NOW = datetime(2026, 12, 10, 4, 0, 0, tzinfo=timezone.utc)
_CSRF = re.compile(r'name="csrf" value="([0-9a-f]{64})"')


@pytest.fixture(autouse=True)
def _seal_guards(monkeypatch):
    from axoltek.swarm import cosign, session_seal as ss
    root = os.path.normcase(os.path.realpath(tempfile.gettempdir()))

    def check(p):
        return os.path.normcase(os.path.realpath(str(p))).startswith(root + os.sep)

    def no_dpapi():
        raise RuntimeError("DPAPI refused under pytest")

    monkeypatch.setattr(vb, "KEY_PROVIDER", vb.StaticKeyProvider(bytes(range(32))))
    monkeypatch.setattr(vb, "DPAPI_GUARD", no_dpapi)
    for m in (vb, ad, ss, cosign):
        monkeypatch.setattr(m, "WRITE_ROOT_CHECK", check)


@pytest.fixture
def eng(tmp_path):
    e = tmp_path / "eng"
    fx.make_demo_approvers(e, backups=1, now=NOW)
    return e


def start(e, aid="approver-first", by=None, now=NOW):
    st, token = fx.start_demo_enrolment(e, aid, started_by=by, now=now)
    assert st["ok"] and token, st
    return st, token


def step1(e, token, name="Approver A", code=None, st=None, cookie=None, client=None, now=NOW):
    page = ad.render_enrol_get(e, token, now=now)
    m = _CSRF.search(page)
    csrf = m.group(1) if m else "0" * 64
    return ad.enrol_post(e, token, {"csrf": csrf, "typed_name": name, "pairing_code": code or st["pairing_code"]},
                         device_cookie=cookie, client=client or {"gui_session": False}, now=now)


# ------------------------------------------------------------------------------------------- TOTP ---
@pytest.mark.parametrize("t,code", [(59, "94287082"), (1111111109, "07081804"), (1111111111, "14050471"),
                                    (1234567890, "89005924"), (2000000000, "69279037"), (20000000000, "65353130")])
def test_rfc6238_sha1_vectors(t, code):
    key = b"12345678901234567890"
    assert ad.totp(key, datetime.fromtimestamp(t, tz=timezone.utc), digits=8) == code


def test_rfc4226_hotp_vectors():
    key = b"12345678901234567890"
    want = ["755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871", "520489"]
    assert [ad.hotp(key, i) for i in range(10)] == want


# ------------------------------------------------------------------------------------- enrolment ---
def test_full_enrolment_makes_an_active_device(eng):
    a = fx.enrol_demo_device(eng, "approver-first", now=NOW)
    assert a.device_id.startswith("DEV-") and len(a.cookie) == 43
    lst = ad.list_devices(eng)
    first = next(x for x in lst["approvers"] if x["approver_id"] == "approver-first")
    assert first["ready"] and first["devices"][0]["state"] == "active"
    assert first["identities"] == ["approver.a@example.com"]
    raw = ad.devices_path(eng).read_text(encoding="utf-8")
    assert a.cookie not in raw and "seed" in raw and a.code(NOW) not in raw
    assert ad.cookie_device(eng, a.cookie) == ("approver-first", a.device_id)
    assert ad.approver_ready(eng, "approver-first") and not ad.approver_ready(eng, "approver-second")


def test_link_token_and_pairing_code_are_stored_only_as_hashes(eng):
    st, token = start(eng)
    raw = ad.devices_path(eng).read_text(encoding="utf-8")
    assert token not in raw and f'"{st["pairing_code"]}"' not in raw
    assert ad.enrolment_status(eng, st["enrolment_id"], now=NOW)["state"] == "waiting"
    ad.render_enrol_get(eng, token, now=NOW)
    assert ad.enrolment_status(eng, st["enrolment_id"], now=NOW)["state"] == "opened"


@pytest.mark.parametrize("aid,by,err", [("approver-first", "gpt-4o", "not_real_name"),
                                        ("approver-nobody", "Approver A", "not_found")])
def test_start_enrolment_refusals(eng, aid, by, err):
    assert ad.start_enrolment(eng, aid, started_by=by, now=NOW)["error"] == err


def test_start_enrolment_needs_the_public_address(tmp_path):
    e = tmp_path / "eng"
    fx.make_demo_approvers(e, backups=0, now=NOW)
    cfg = json.loads((e / "alerting.json").read_text(encoding="utf-8"))
    cfg["service"]["publicBaseUrl"] = ""
    (e / "alerting.json").write_text(json.dumps(cfg), encoding="utf-8")
    assert ad.start_enrolment(e, "approver-first", started_by="Approver A", now=NOW)["error"] == "service_not_set_up"


def test_at_most_three_devices(eng):
    prev = None
    for i in range(3):
        prev = fx.enrol_demo_device(eng, "approver-first", now=NOW + timedelta(minutes=i), existing=prev)
    assert ad.start_enrolment(eng, "approver-first", started_by="Approver A", now=NOW)["error"] == "too_many_devices"


def test_desktop_session_is_refused(eng):
    st, token = start(eng)
    res = step1(eng, token, st=st, client={"gui_session": True})
    assert res.set_cookie is None and "own phone, not in the browser" in res.html
    assert ad.enrolment_status(eng, st["enrolment_id"], now=NOW)["state"] in ("waiting", "opened")


def test_three_wrong_tries_burn_the_link(eng):
    st, token = start(eng)
    for name in ("Approver B", "Approver A", "Approver A"):
        code = "000000" if st["pairing_code"] != "000000" else "111111"
        res = step1(eng, token, name=name, code=code)
        assert res.set_cookie is None
    assert ad.enrolment_status(eng, st["enrolment_id"], now=NOW)["state"] == "refused"
    res = step1(eng, token, st=st)
    assert res.set_cookie is None and ad.PAGE_EN["swarm.enrol.page.used"] in res.html


def test_expired_link(eng):
    st, token = start(eng)
    later = NOW + timedelta(seconds=ad.ENROL_TTL_S + 1)
    assert ad.PAGE_EN["swarm.enrol.page.expired"] in ad.render_enrol_get(eng, token, now=later)
    assert step1(eng, token, st=st, now=later).set_cookie is None
    assert ad.enrolment_status(eng, st["enrolment_id"], now=later)["state"] == "expired"


def test_newer_enrolment_replaces_older(eng):
    st1, t1 = start(eng)
    st2, t2 = start(eng)
    assert ad.enrolment_status(eng, st1["enrolment_id"], now=NOW)["state"] == "expired"
    assert ad.PAGE_EN["swarm.enrol.page.expired"] in ad.render_enrol_get(eng, t1, now=NOW)
    assert step1(eng, t2, st=st2).set_cookie


def test_cookie_of_an_enrolled_phone_cannot_enrol_again(eng):
    a = fx.enrol_demo_device(eng, "approver-first", now=NOW)
    st, token = start(eng, aid="approver-second", by="Approver B")
    res = step1(eng, token, name="Approver B", st=st, cookie=a.cookie)
    assert res.set_cookie is None and ad.PAGE_EN["swarm.enrol.page.already"] in res.html


def test_step_two_needs_the_cookie_and_a_correct_code(eng):
    st, token = start(eng)
    res = step1(eng, token, st=st)
    assert res.set_cookie and "HttpOnly" in res.set_cookie and "SameSite=Strict" in res.set_cookie
    assert "Secure" in res.set_cookie and "Path=/v1/" in res.set_cookie
    cookie = res.set_cookie.split(";")[0].split("=", 1)[1]
    csrf2 = _CSRF.search(res.html).group(1)
    # another browser (no cookie): refused, nothing changes
    r2 = ad.enrol_post(eng, token, {"csrf": csrf2, "totp_code": "123456"}, device_cookie=None,
                       client={"gui_session": False}, now=NOW)
    assert html.escape(ad.PAGE_EN["swarm.enrol.page.other_device"]) in r2.html
    # the GET page with the cookie does not show the key again
    again = ad.render_enrol_get(eng, token, device_cookie=cookie, now=NOW)
    assert "otpauth://" not in again and "totp_code" in again
    # wrong code
    r3 = ad.enrol_post(eng, token, {"csrf": csrf2, "totp_code": "000000"}, device_cookie=cookie,
                       client={"gui_session": False}, now=NOW)
    assert ad.PAGE_EN["swarm.enrol.page.code_wrong"] in r3.html
    assert ad.enrolment_status(eng, st["enrolment_id"], now=NOW)["state"] == "code_ok"


def test_damaged_device_file_reads_as_empty(eng):
    a = fx.enrol_demo_device(eng, "approver-first", now=NOW)
    p = ad.devices_path(eng)
    doc = json.loads(p.read_text(encoding="utf-8"))
    doc["approvers"]["approver-first"]["identities"] = []
    p.write_text(json.dumps(doc), encoding="utf-8")
    assert ad.list_devices(eng)["record"] == "damaged"
    assert not ad.approver_ready(eng, "approver-first")
    assert ad.verify_code(eng, "approver-first", a.code(NOW + timedelta(minutes=1)), purpose="seal:HS-00000000",
                          bind="HS-00000000", now=NOW + timedelta(minutes=1)) is None


# ----------------------------------------------------------------------------------- device codes ---
def test_code_is_accepted_once_and_skew_is_one_step(eng):
    a = fx.enrol_demo_device(eng, "approver-first", now=NOW)
    t = NOW + timedelta(minutes=5)
    p = ad.verify_code(eng, "approver-first", a.code(t), purpose="plan:LP-1a2b3c4d", bind="x" * 64, now=t)
    assert p and p.device_id == a.device_id and p.name == "Approver A" and not p.cookie_matched
    assert ad.verify_code(eng, "approver-first", a.code(t), purpose="plan:LP-1a2b3c4d", bind="x" * 64, now=t) is None
    t2 = t + timedelta(minutes=2)
    assert ad.verify_code(eng, "approver-first", a.code(t2 - timedelta(seconds=30)), purpose="plan:LP-1a2b3c4d",
                          bind="x", now=t2)                      # one step of skew is accepted
    t3 = t2 + timedelta(minutes=2)
    assert ad.verify_code(eng, "approver-first", a.code(t3 - timedelta(seconds=90)), purpose="plan:LP-1a2b3c4d",
                          bind="x", now=t3) is None              # three steps old is not
    t4 = t3 + timedelta(minutes=2)
    assert ad.verify_code(eng, "approver-first", a.code(t4 + timedelta(seconds=30)), purpose="plan:LP-1a2b3c4d",
                          bind="x", now=t4)


def test_cookie_binds_the_code_to_that_phone_and_that_approver(eng):
    a = fx.enrol_demo_device(eng, "approver-first", now=NOW)
    b = fx.enrol_demo_device(eng, "approver-second", now=NOW)
    t = NOW + timedelta(minutes=5)
    # B's phone cookie cannot carry A's code, and A's cookie cannot approve as B
    assert ad.verify_code(eng, "approver-first", a.code(t), purpose="seal:HS-00000000", bind="HS-00000000",
                          device_cookie=b.cookie, now=t) is None
    assert ad.verify_code(eng, "approver-second", b.code(t), purpose="seal:HS-00000000", bind="HS-00000000",
                          device_cookie=a.cookie, now=t) is None
    p = ad.verify_code(eng, "approver-second", b.code(t), purpose="seal:HS-00000000", bind="HS-00000000",
                       device_cookie=b.cookie, now=t)
    assert p and p.cookie_matched and p.device_id == b.device_id


@pytest.mark.parametrize("purpose,bind,code", [("bad", "x", "123456"), ("plan:LP-1", "", "123456"),
                                               ("plan:LP-1", "x" * 200, "123456"), ("plan:LP-1", "x", "12345"),
                                               ("plan:LP-1", "x", "abcdef")])
def test_verify_code_rejects_bad_input(eng, purpose, bind, code):
    fx.enrol_demo_device(eng, "approver-first", now=NOW)
    assert ad.verify_code(eng, "approver-first", code, purpose=purpose, bind=bind, now=NOW) is None


def test_revoked_device_cannot_approve(eng):
    a = fx.enrol_demo_device(eng, "approver-first", now=NOW)
    assert ad.revoke_device(eng, "approver-first", a.device_id, by="Approver A", confirm=False)["error"] == \
        "confirm_required"
    assert ad.revoke_device(eng, "approver-first", a.device_id, by="Approver A", confirm=True, now=NOW)["ok"]
    t = NOW + timedelta(minutes=1)
    assert ad.verify_code(eng, "approver-first", a.code(t), purpose="seal:HS-00000000", bind="HS-00000000",
                          now=t) is None
    assert ad.cookie_device(eng, a.cookie) is None
    assert "TOTP-" not in json.dumps(json.loads(vb.vault_path(eng).read_text(encoding="utf-8"))["blobs"])
    assert ad.revoke_device(eng, "approver-first", "DEV-zz", by="Approver A", confirm=True)["error"] == "not_found"


def test_proof_freshness():
    p = ad.DeviceProof(approver_id="approver-first", name="Approver A", device_id="DEV-00000000", totp_step=1,
                       purpose="plan:LP-00000000", bind="x", cookie_matched=False, at=NOW)
    assert ad.proof_fresh(p, NOW + timedelta(seconds=60))
    assert not ad.proof_fresh(p, NOW + timedelta(seconds=ad.PROOF_TTL_S + 1))
    assert not ad.proof_fresh(p, NOW - timedelta(minutes=5))
    assert not ad.proof_fresh({"approver_id": "x"}, NOW)


# ------------------------------------------------------------------------------------- identities ---
def test_set_identities_validation(eng):
    ok = ad.set_identities(eng, "approver-second", ["b.user@example.com", "CORP\\buser", "B.User@Example.com"],
                           by="Approver A", now=NOW)
    assert ok == {"ok": False, "error": "bad_value"}                         # a backslash is not allowed
    ok = ad.set_identities(eng, "approver-second", ["b.user@example.com", "buser", "B.User@example.com"],
                           by="Approver A", now=NOW, confirm=True)
    assert ok["ok"] and ok["identities"] == ["b.user@example.com", "buser"]
    assert ad.approver_identities(eng, "approver-second") == ["b.user@example.com", "buser"]
    assert ad.set_identities(eng, "approver-second", ["x"] * 11, by="Approver A")["error"] == "bad_value"
    assert ad.set_identities(eng, "approver-second", ["<script>"], by="Approver A")["error"] == "bad_value"
    assert ad.set_identities(eng, "approver-nobody", ["x"], by="Approver A")["error"] == "not_found"
    assert ad.set_identities(eng, "approver-second", ["x"], by="llama3.2:3b")["error"] == "not_real_name"


def test_parse_cookie_header():
    c = "A" * 43
    assert ad.parse_cookie_header(f"axoltek_session=1; axo_dev={c}; other=2") == c
    assert ad.parse_cookie_header("axo_dev=short") is None
    assert ad.parse_cookie_header(f"xaxo_dev={c}") is None
    assert ad.parse_cookie_header(None) is None
