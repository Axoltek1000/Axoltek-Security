# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Unit tests for third-party network sensor log importers (Phase P5)."""

import json
import tempfile
from pathlib import Path

from axoltek.compromise.log_importers import FlowRecord, LogImporter

SAMPLE_ZEEK_TSV = """#separator \\x09
#set_separator	,
#empty_field	(empty)
#unset_field	-
#path	conn
#open	2026-11-01-00-00-00
#fields	ts	uid	id.orig_h	id.orig_p	id.resp_h	id.resp_p	proto	service	duration	orig_bytes	resp_bytes	conn_state	local_orig	local_resp	missed_bytes	history	orig_pkts	orig_ip_bytes	resp_pkts	resp_ip_bytes	tunnel_parents
1700000000.00	C12345	192.168.1.10	49152	198.51.100.23	443	tcp	ssl	1.50	1200	3400	SF	T	F	0	ShADadfF	10	1600	8	3800	(empty)
1700000060.00	C12346	192.168.1.10	49153	13.32.10.15	443	tcp	ssl	0.80	600	1200	SF	T	F	0	ShADadfF	5	800	4	1400	(empty)
#close	2026-11-01-00-01-00
"""

SAMPLE_ZEEK_JSON = """{"ts":1700000000.0,"uid":"C99999","id.orig_h":"192.168.1.10","id.orig_p":50000,"id.resp_h":"203.0.113.88","id.resp_p":8080,"proto":"tcp","service":"http","orig_bytes":500,"resp_bytes":200,"duration":0.5,"conn_state":"SF"}
"""

SAMPLE_SURICATA_EVE = """{"timestamp":"2026-11-01T00:00:00.000000+0000","flow_id":123,"event_type":"flow","src_ip":"192.168.1.10","src_port":51000,"dest_ip":"198.51.100.23","dest_port":443,"proto":"TCP","flow":{"pkts_toserver":10,"pkts_toclient":8,"bytes_toserver":1500,"bytes_toclient":2500,"state":"established","age":2.0}}
{"timestamp":"2026-11-01T00:00:10.000000+0000","flow_id":124,"event_type":"alert","src_ip":"192.168.1.10","src_port":51001,"dest_ip":"203.0.113.88","dest_port":8080,"proto":"TCP","alert":{"action":"allowed","gid":1,"signature_id":2000001,"rev":1,"signature":"ET MALWARE Suspicious Outbound Flow","category":"A Network Trojan was detected","severity":1}}
"""

SAMPLE_WIN_DNS = """{"TimeCreated":"2026-11-01T00:00:00Z","ClientIP":"192.168.1.10","ServerIP":"1.1.1.1","QueryName":"c2.sample-bad.net","QueryType":"A","Status":"0"}
"""


def test_parse_zeek_tsv():
    with tempfile.NamedTemporaryFile("w", suffix="conn.log", delete=False, encoding="utf-8") as f:
        f.write(SAMPLE_ZEEK_TSV)
        p = f.name

    try:
        flows = LogImporter.parse_zeek_conn_log(p)
        assert len(flows) == 2
        f1 = flows[0]
        assert f1.src_ip == "192.168.1.10"
        assert f1.dst_ip == "198.51.100.23"
        assert f1.dst_port == 443
        assert f1.protocol == "tcp"
        assert f1.bytes_sent == 1200
        assert f1.bytes_recv == 3400
        assert f1.source_log == "zeek"
    finally:
        Path(p).unlink(missing_ok=True)


def test_parse_zeek_json():
    with tempfile.NamedTemporaryFile("w", suffix="conn.log", delete=False, encoding="utf-8") as f:
        f.write(SAMPLE_ZEEK_JSON)
        p = f.name

    try:
        flows = LogImporter.parse_zeek_conn_log(p)
        assert len(flows) == 1
        f = flows[0]
        assert f.src_ip == "192.168.1.10"
        assert f.dst_ip == "203.0.113.88"
        assert f.dst_port == 8080
    finally:
        Path(p).unlink(missing_ok=True)


def test_parse_suricata_eve():
    with tempfile.NamedTemporaryFile("w", suffix="eve.json", delete=False, encoding="utf-8") as f:
        f.write(SAMPLE_SURICATA_EVE)
        p = f.name

    try:
        flows = LogImporter.parse_suricata_eve_json(p)
        assert len(flows) == 2
        # Alert flow
        alert_flow = [x for x in flows if "ALERT" in x.details][0]
        assert alert_flow.dst_ip == "203.0.113.88"
        assert alert_flow.dst_port == 8080
        assert "ET MALWARE" in alert_flow.details
    finally:
        Path(p).unlink(missing_ok=True)


def test_parse_windows_dns():
    with tempfile.NamedTemporaryFile("w", suffix="dns.json", delete=False, encoding="utf-8") as f:
        f.write(SAMPLE_WIN_DNS)
        p = f.name

    try:
        flows = LogImporter.parse_windows_dns_log(p)
        assert len(flows) == 1
        f = flows[0]
        assert f.src_ip == "192.168.1.10"
        assert f.service == "dns"
        assert "c2.sample-bad.net" in f.details
    finally:
        Path(p).unlink(missing_ok=True)

