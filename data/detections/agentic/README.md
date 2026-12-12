# Agentic Intrusion Sigma pack (roadmap D-1)

Detection content only. Behaviour and velocity rules live in this folder; low-confidence,
renameable artefacts (hunting leads) live in `hunting/` and carry an `axoltek.expires`
date (90 days from `date`). The loader skips and reports expired hunting rules.

* Every rule has a deterministic UUIDv5 id: `uuid5(SIGMA_NAMESPACE, "axoltek:agentic:<name>")`
  (see `tools/axoltek/detections/sigma.py::agentic_rule_uuid`).
* Velocity rules are Sigma v2 correlation rules (second YAML document in the same file).
* Every rule has a positive and a negative fixture under
  `tools/axoltek/tests/fixtures/detect/sigma/<file-stem>.json`, proven by
  `tools/axoltek/detections/matcher.py` in `test_detect_sigma_pack.py`.
* Egress rules are augmented at load time with `data/intel-cache/egress-categories.json`
  when the intel lane has produced it; the built-in lists are used when it is absent.
* Rules are written in the YAML subset understood by `tools/axoltek/detections/yamlish.py`
  (no anchors, no flow mappings, no tags).
* Thresholds and region allow-lists marked `TUNE` must be adjusted per organisation.
* The `axoltek:` block is a custom Sigma attribute: `tier` (behaviour|hunting),
  `counter_ids` (Appendix A rows), `mandiant_layer` (1-5), `verification` (V|S|U) and,
  for hunting rules, `expires`.
