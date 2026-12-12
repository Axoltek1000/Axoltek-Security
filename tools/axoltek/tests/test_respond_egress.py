# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""S-6 egress posture test: approval / SOC ticket gate, org-owned canaries only, injected resolver."""

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from axoltek.egress import posture
from axoltek.egress.posture import ResolveError

FIX = Path(__file__).parent / "fixtures" / "respond"
NOW = datetime(2026, 11, 18, 3, 0, tzinfo=timezone.utc)


def _scope():
    return json.loads((FIX / "scope.sample.json").read_text(encoding="utf-8"))


def _approval(**kw):
    a = {"taskId": posture.TASK_ID, "tier": 2, "status": "APPROVED", "approvedBy": "Aroha Ngata",
         "approvedAt": (NOW - timedelta(hours=1)).isoformat(), "expiresAt": (NOW + timedelta(hours=20)).isoformat(),
         "socDeconflictionTicket": "SOC-2026-118"}
    a.update(kw)
    return [a]


def _cats():
    return posture.load_categories(path=FIX / "egress-categories.sample.json")


class FakeResolver:
    """Never touches DNS. Maps fqdn -> list of answers or a ResolveError kind."""

    def __init__(self, table):
        self.table = table
        self.calls = []

    def __call__(self, name):
        self.calls.append(name)
        v = self.table.get(name, "nxdomain")
        if isinstance(v, str):
            raise ResolveError(v)
        return v


def _run(tmp_path, resolver, **kw):
    cfg = kw.pop("config", {"canaryDomain": "egress-canary.corp.example.internal", "sinkholeAddresses": ["10.10.10.10"]})
    return posture.run_posture(tmp_path, resolver=resolver, config=cfg, scope=kw.pop("scope", _scope()),
                               approvals=kw.pop("approvals", _approval()), categories=kw.pop("categories", _cats()),
                               now=NOW, **kw)


def test_refused_without_soc_ticket_and_nothing_resolved(tmp_path):
    r = FakeResolver({})
    doc = _run(tmp_path, r, approvals=_approval(socDeconflictionTicket=""))
    assert doc["status"] == "refused" and r.calls == []
    assert any("SOC deconfliction" in x for x in doc["refusals"])
    assert posture.outcome_for(doc)[0] == "NOT_EXECUTED"
    assert json.loads((tmp_path / "findings" / "egress-posture.json").read_text(encoding="utf-8"))["status"] == "refused"


@pytest.mark.parametrize("override", [
    {"status": "PENDING"},
    {"expiresAt": (NOW - timedelta(minutes=1)).isoformat()},
    {"approvedBy": "TODO"},
    {"approvedAt": "2026-11-18T01:00:00"},  # not zone-qualified
    {"expiresAt": (NOW + timedelta(hours=30)).isoformat(), "approvedAt": (NOW - timedelta(hours=1)).isoformat()},
    {"socDeconflictionTicket": "TBD"},
])
def test_refused_on_invalid_approval(tmp_path, override):
    r = FakeResolver({})
    doc = _run(tmp_path, r, approvals=_approval(**override))
    assert doc["status"] == "refused" and r.calls == []


def test_refused_without_any_approval(tmp_path):
    doc = _run(tmp_path, FakeResolver({}), approvals=[])
    assert doc["status"] == "refused"


def test_default_mode_resolves_only_org_owned_canaries(tmp_path):
    r = FakeResolver({
        "webhook.egress-canary.corp.example.internal": ["203.0.113.7"],    # allowed: real answer
        "oast.egress-canary.corp.example.internal": ["10.10.10.10"],       # sinkholed
        "tunnel.egress-canary.corp.example.internal": "nxdomain",          # blocked
        "llm-api.egress-canary.corp.example.internal": ["0.0.0.0"],        # unspecified -> blocked
    })
    doc = _run(tmp_path, r)
    assert doc["status"] == "completed" and doc["mode"] == "dns_only"
    assert all(c.endswith(".corp.example.internal") for c in r.calls)
    assert "webhook.site" not in r.calls
    verdicts = {x["category"]: x["dns"] for x in doc["results"]}
    assert verdicts == {"webhook": "allowed", "oast": "blocked", "tunnel": "blocked", "llm_api": "blocked"}
    outcome, summary = posture.outcome_for(doc)
    assert outcome == "GAP_CONFIRMED" and "webhook" in summary and "SOC-2026-118" in summary
    assert doc["counter_ids"] == ["C10", "C12"] and doc["mandiant_layer"] == 5


def test_all_blocked_is_control_verified(tmp_path):
    doc = _run(tmp_path, FakeResolver({}))
    assert posture.outcome_for(doc)[0] == "CONTROL_VERIFIED"


def test_resolver_errors_are_inconclusive(tmp_path):
    def boom(name):
        raise ResolveError("timeout")
    doc = _run(tmp_path, boom)
    assert {x["dns"] for x in doc["results"]} == {"error"}
    assert posture.outcome_for(doc)[0] == "INCONCLUSIVE"


def test_unexpected_resolver_exception_is_recorded_not_raised(tmp_path):
    def bad(name):
        raise RuntimeError("socket exploded")
    doc = _run(tmp_path, bad)
    assert doc["status"] == "completed" and doc["summary"]["error"] == len(doc["results"])


def test_non_org_owned_canary_is_refused(tmp_path):
    r = FakeResolver({})
    doc = _run(tmp_path, r, config={"canaryDomain": "webhook.site", "canaries": {"paste": "pastebin.com"}})
    assert r.calls == []
    assert doc["status"] == "not_assessed"
    assert any("not inside scope" in x for x in doc["refusals"])
    assert any("pastebin.com" in x for x in doc["refusals"])


def test_third_party_category_domains_only_with_explicit_opt_in_and_dns_only(tmp_path):
    r = FakeResolver({"webhook.site": ["198.51.100.20"]})
    doc = _run(tmp_path, r, config={"canaryDomain": "egress-canary.corp.example.internal", "resolveCategoryDomains": True})
    third = [x for x in doc["results"] if x["kind"] == "category_domain_dns_only"]
    assert third and all(x["https"] is None for x in third)
    assert "webhook.site" in r.calls


def test_https_connect_only_to_org_owned_canary(tmp_path):
    connected = []

    def conn(host, port, timeout):
        connected.append((host, port))
        return False

    cfg = {"canaryDomain": "egress-canary.corp.example.internal", "httpsCanary": "https://probe.egress-canary.corp.example.internal"}
    doc = _run(tmp_path, FakeResolver({}), config=cfg, https=True, connector=conn)
    assert connected == [("probe.egress-canary.corp.example.internal", 443)]
    assert doc["mode"] == "dns+https_connect"
    # not requested -> never connects
    connected.clear()
    _run(tmp_path, FakeResolver({}), config=cfg, https=False, connector=conn)
    assert connected == []
    # third-party https canary refused
    cfg2 = dict(cfg, httpsCanary="https://webhook.site/abc")
    doc3 = _run(tmp_path, FakeResolver({}), config=cfg2, https=True, connector=conn)
    assert connected == [] and any("not contacted" in x for x in doc3["refusals"])


def test_categories_absent_file_falls_back_to_defaults(tmp_path):
    cats = posture.load_categories(path=tmp_path / "missing.json")
    assert set(cats) == set(posture.DEFAULT_CATEGORIES)
    assert all(v == [] for v in cats.values())


def test_categories_list_shape(tmp_path):
    p = tmp_path / "c.json"
    p.write_text(json.dumps({"categories": [{"id": "File Share", "domains": ["transfer.sh"]}]}), encoding="utf-8")
    assert posture.load_categories(path=p) == {"file_share": ["transfer.sh"]}


def test_classify_dns():
    assert posture.classify_dns(["127.0.0.1"], None, [])[0] == "blocked"
    assert posture.classify_dns(["::"], None, [])[0] == "blocked"
    assert posture.classify_dns([], None, [])[0] == "blocked"
    assert posture.classify_dns(None, "refused", [])[0] == "blocked"
    assert posture.classify_dns(["192.0.2.1", "10.10.10.10"], None, ["10.10.10.10"])[0] == "allowed"
