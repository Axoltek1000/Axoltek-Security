# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""The ATT&CK map and the shipped detection data files (ids and short names only, attribution, every class)."""

from __future__ import annotations

import json

from axoltek.detections.live import attack, base, runner
from axoltek.swarm import fixtures_detect as fx


def test_map_names_its_release_and_attribution():
    doc = attack.load()
    assert doc["attackVersion"] == "20"
    assert "MITRE" in doc["attribution"] and "Apache-2.0" in doc["_license"]


def test_every_detection_class_has_valid_ids_with_a_short_name():
    cm = attack.class_map()
    nm = attack.names()
    assert set(base.CLASSES) <= set(cm)                  # plus the M2 alert-only classes
    for cls, ids in cm.items():
        assert ids, cls
        for t in ids:
            assert attack.TECHNIQUE_ID.fullmatch(t) and t in nm, (cls, t)


def test_names_are_short_labels_not_copied_descriptions():
    for t, name in attack.names().items():
        assert 2 <= len(name) <= 60 and "\n" not in name, (t, name)


def test_bad_entries_are_dropped_never_invented(tmp_path):
    p = tmp_path / "m.json"
    p.write_text(json.dumps({"classes": {"token_replay": ["T1539", "X9999", "T12345", 7], "bad": "T1539"},
                             "techniques": {"T1539": "Steal Web Session Cookie", "nope": "x"}}), encoding="utf-8")
    assert attack.class_map(p) == {"token_replay": ("T1539",)}
    assert attack.names(p) == {"T1539": "Steal Web Session Cookie"}
    assert attack.class_map(tmp_path / "missing.json") == {}
    (tmp_path / "broken.json").write_text("{", encoding="utf-8")
    assert attack.class_map(tmp_path / "broken.json") == {}


def test_findings_carry_the_mapped_ids():
    for det, scen in fx.SCENARIOS.items():
        r, a, h = scen(fx.BASE)
        from axoltek.detections.live import DETECTOR_FUNCS
        for f in DETECTOR_FUNCS[det](r, a, h, fx.settings(), fx.BASE):
            assert list(f.attack) == list(attack.class_map()[f.detection_class])


def test_shipped_data_files_are_well_formed():
    d = runner.DATA_DIR
    for name in ("attack-map.json", "rmm-tools.json", "detector-defaults.json", "selfcheck-baseline.json"):
        doc = json.loads((d / name).read_text(encoding="utf-8"))
        assert "Apache-2.0" in doc["_license"] and doc["_comment"]
    defaults = runner._defaults()
    for k, v in defaults["thresholds"].items():
        assert v["min"] <= v["default"] <= v["max"], k
        assert k in runner.THRESHOLD_NAMES
    tools = runner.rmm_catalogue()
    assert len({t["id"] for t in tools}) == len(tools) >= 10
    for t in tools:
        assert t["id"].islower() and (t.get("names") or t.get("services"))
