# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""S-5 database runtime-privilege review: query sets, read-only guard, parsers, planner, report."""

import json
from pathlib import Path

import pytest

from axoltek.dbpriv import parsers, planner, queries
from axoltek.dbpriv.__main__ import main as dbpriv_main

FIX = Path(__file__).parent / "fixtures" / "respond"


def _scope():
    return json.loads((FIX / "scope.sample.json").read_text(encoding="utf-8"))


def _by_id(result):
    return {c["id"]: c for c in result["checks"]}


# --- read-only guard ------------------------------------------------------------------

@pytest.mark.parametrize("engine", queries.ENGINES)
def test_every_shipped_query_is_read_only(engine):
    for q in queries.query_set(engine):
        assert queries.assert_read_only(q["sql"]) == q["sql"].strip()
        assert "AXO|" in q["sql"] or q["sql"].upper().startswith("SET ")


@pytest.mark.parametrize("sql", [
    "UPDATE mysql.user SET File_priv='Y'",
    "SELECT 1; DROP TABLE users",
    "EXEC xp_cmdshell 'whoami'",
    "SELECT * INTO OUTFILE '/var/www/x.php' FROM t",
    "COPY t FROM PROGRAM 'id'",
    "SELECT 1 -- comment",
    "GRANT FILE ON *.* TO 'x'@'%'",
    "CREATE DIRECTORY d AS '/tmp'",
    "",
    "SET GLOBAL general_log_file='/var/www/shell.php'",
])
def test_read_only_guard_rejects_writes(sql):
    with pytest.raises(queries.NotReadOnlyError):
        queries.assert_read_only(sql)


def test_literal_values_do_not_trip_the_guard():
    queries.assert_read_only("SELECT name FROM sys.configurations WHERE name IN ('xp_cmdshell','clr enabled');")


def test_unknown_engine_raises():
    with pytest.raises(ValueError):
        queries.query_set("db2")


def test_mssql_script_has_go_batches():
    script = queries.render_script("mssql")
    assert script.count("\nGO") == len(queries.QUERY_SETS["mssql"])


# --- parsers ---------------------------------------------------------------------------

def test_mysql_gap_fixture():
    res = parsers.assess("mysql", (FIX / "mysql_gap.txt").read_text(encoding="utf-8"), ["crm_app"])
    c = _by_id(res)
    assert c["S5-MYSQL-SECURE-FILE-PRIV"]["status"] == "fail"
    assert c["S5-MYSQL-FILE-PRIV"]["status"] == "fail"
    assert "crm_app" in c["S5-MYSQL-FILE-PRIV"]["evidence"]
    assert "reporting" in c["S5-MYSQL-FILE-PRIV"]["evidence"]
    # SYSTEM_VARIABLES_ADMIN + empty secure_file_priv = general_log webshell path
    assert c["S5-MYSQL-GENERAL-LOG-REPOINT"]["status"] == "fail"
    assert c["S5-MYSQL-GENERAL-LOG-REPOINT"]["severity"] == "Critical"
    assert res["whoami"] == "axo_readonly@%"
    assert all(ch["counter_ids"] == ["C05"] for ch in res["checks"])


def test_mysql_clean_fixture_passes():
    res = parsers.assess("mysql", (FIX / "mysql_clean.txt").read_text(encoding="utf-8"), ["crm_app"])
    assert {c["status"] for c in res["checks"]} == {"pass"}


def test_mysql_non_app_holder_without_app_list_is_high():
    res = parsers.assess("mysql", (FIX / "mysql_gap.txt").read_text(encoding="utf-8"), [])
    c = _by_id(res)["S5-MYSQL-FILE-PRIV"]
    assert c["status"] == "fail" and c["severity"] == "High" and "no app-user list" in c["evidence"]


def test_mssql_gap_fixture_with_crlf_and_padding():
    res = parsers.assess("mssql", (FIX / "mssql_gap.txt").read_text(encoding="utf-8"), ["webshop_app"])
    c = _by_id(res)
    assert c["S5-MSSQL-XP-CMDSHELL"]["status"] == "fail" and c["S5-MSSQL-XP-CMDSHELL"]["severity"] == "Critical"
    assert c["S5-MSSQL-CLR"]["status"] == "fail" and c["S5-MSSQL-CLR"]["severity"] == "Medium"  # strict security on
    assert c["S5-MSSQL-OLE"]["status"] == "pass"
    assert c["S5-MSSQL-SYSADMIN-APP"]["status"] == "fail"
    assert "webshop_app" in c["S5-MSSQL-SYSADMIN-APP"]["evidence"]
    assert "sa" not in c["S5-MSSQL-SYSADMIN-APP"]["evidence"].split(": ")[1].split(";")[0].split(", ")
    assert res["version"] == "16.0.4135.4"


def test_postgres_gap_fixture():
    res = parsers.assess("postgres", (FIX / "postgres_gap.txt").read_text(encoding="utf-8"), ["billing_app"])
    c = _by_id(res)
    assert c["S5-PG-SUPERUSER-APP"]["status"] == "fail" and "billing_app" in c["S5-PG-SUPERUSER-APP"]["evidence"]
    assert c["S5-PG-EXEC-SERVER-PROGRAM"]["status"] == "fail" and "etl_job" in c["S5-PG-EXEC-SERVER-PROGRAM"]["evidence"]
    assert c["S5-PG-SERVER-FILES"]["status"] == "fail"


def test_oracle_gap_fixture():
    res = parsers.assess("oracle", (FIX / "oracle_gap.txt").read_text(encoding="utf-8"), ["hr_app"])
    c = _by_id(res)
    assert c["S5-ORA-ANY-DIRECTORY"]["status"] == "fail" and "hr_app" in c["S5-ORA-ANY-DIRECTORY"]["evidence"]
    assert c["S5-ORA-ANY-PROCEDURE"]["status"] == "pass"  # only DBA (built-in)


def test_no_output_is_not_assessed_never_pass():
    for engine in queries.ENGINES:
        res = parsers.assess(engine, None)
        assert [c["status"] for c in res["checks"]] == ["not_assessed"]
        res2 = parsers.assess(engine, "ERROR 1045 (28000): Access denied")
        assert [c["status"] for c in res2["checks"]] == ["not_assessed"]


def test_echoed_query_text_is_ignored_and_values_are_data():
    recs = parsers.parse_output((FIX / "injection_output.txt").read_text(encoding="utf-8"))
    kinds = [r[0] for r in recs]
    assert kinds == ["version", "superuser"]  # the echoed SELECT line is skipped
    res = parsers.assess("postgres", (FIX / "injection_output.txt").read_text(encoding="utf-8"), [])
    assert any(c["status"] == "fail" for c in res["checks"])  # evil_app superuser flagged, text not executed


def test_values_are_length_capped_and_printable():
    rec = parsers.parse_output("AXO|version|" + "A" * 1000 + "\x07")[0]
    assert len(rec[1]) == 256 and "\x07" not in rec[1]


def test_summarise_outcomes():
    gap = parsers.assess("mysql", (FIX / "mysql_gap.txt").read_text(encoding="utf-8"), ["crm_app"])
    clean = parsers.assess("mysql", (FIX / "mysql_clean.txt").read_text(encoding="utf-8"), [])
    assert parsers.summarise([gap])["outcome"] == "GAP_CONFIRMED"
    assert parsers.summarise([gap])["severity"] == "Critical"
    assert parsers.summarise([clean])["outcome"] == "CONTROL_VERIFIED"
    assert parsers.summarise([parsers.assess("mysql", None)])["outcome"] == "NOT_EXECUTED"
    assert parsers.summarise([])["outcome"] == "NOT_EXECUTED"


# --- planner ---------------------------------------------------------------------------

def _conn(**kw):
    base = {"name": "crm-db", "engine": "mysql", "host": "10.50.20.5", "port": 3306, "user": "axo_ro",
            "passwordEnv": "AXO_DBPRIV_CRM_PW", "appUsers": ["crm_app"]}
    base.update(kw)
    return base


def test_plan_never_puts_password_in_argv():
    for engine, extra in (("mysql", {}), ("mssql", {"port": 1433}), ("postgres", {"port": 5432}),
                          ("oracle", {"port": 1521, "service": "ORCLPDB1"})):
        step = planner.plan_connection(_conn(engine=engine, **extra), _scope())
        assert step["valid"], step
        assert all("AXO_DBPRIV_CRM_PW" not in a for a in step["argv"])
        if engine == "oracle":
            assert step["passwordVia"] == "stdin" and planner.PASSWORD_TOKEN in step["stdinPrefix"]
        else:
            assert step["passwordVia"].startswith("env:")


@pytest.mark.parametrize("bad", [
    {"host": "10.50.20.5; rm x"},
    {"user": "x' OR 1=1"},
    {"passwordEnv": "$(whoami)"},
    {"engine": "db2"},
    {"name": "../escape"},
    {"password": "Hunter2!"},
    {"port": "3306"},
    {"engine": "oracle", "service": ""},
])
def test_plan_rejects_unsafe_connection_values(bad):
    step = planner.plan_connection(_conn(**bad), _scope())
    assert step["valid"] is False and step["reason"]


def test_plan_enforces_scope_fail_closed():
    assert planner.plan_connection(_conn(host="10.50.10.3"), _scope())["valid"] is False  # outOfScope /28
    assert planner.plan_connection(_conn(host="192.0.2.10"), _scope())["valid"] is False
    assert planner.plan_connection(_conn(host="db01.corp.example.internal"), _scope())["valid"] is True
    assert planner.plan_connection(_conn(), {})["valid"] is False  # no scope -> refused


def test_report_from_raw_outputs(tmp_path):
    eng = tmp_path / "eng"
    (eng / "dbpriv" / "raw").mkdir(parents=True)
    (eng / "scope.json").write_text((FIX / "scope.sample.json").read_text(encoding="utf-8"), encoding="utf-8")
    conns = {"connections": [
        _conn(),
        _conn(name="ledger", engine="mssql", port=1433, host="10.50.20.6", appUsers=["webshop_app"]),
        _conn(name="missing-client", engine="postgres", port=5432, host="10.50.20.7"),
        _conn(name="offscope", host="198.51.100.4"),
    ]}
    (eng / "dbpriv" / "connections.json").write_text(json.dumps(conns), encoding="utf-8")
    raw = eng / "dbpriv" / "raw"
    (raw / "crm-db.txt").write_text((FIX / "mysql_gap.txt").read_text(encoding="utf-8"), encoding="utf-8")
    (raw / "crm-db.status").write_text("ok", encoding="utf-8")
    (raw / "ledger.txt").write_text((FIX / "mssql_gap.txt").read_text(encoding="utf-8"), encoding="utf-8")
    (raw / "ledger.status").write_text("ok", encoding="utf-8")
    (raw / "missing-client.status").write_text("client_missing", encoding="utf-8")
    doc = planner.write_report(eng)
    out = json.loads((eng / "findings" / "db-runtime-privileges.json").read_text(encoding="utf-8"))
    assert out["summary"]["outcome"] == "GAP_CONFIRMED"
    names = {r["connection"]: r for r in doc["results"]}
    assert names["missing-client"]["checks"][0]["status"] == "not_assessed"
    assert "client missing" in names["missing-client"]["checks"][0]["evidence"]
    assert "connection skipped" in names["offscope"]["checks"][0]["evidence"]


def test_cli_plan_and_queries(tmp_path, capsys):
    eng = tmp_path / "eng"
    (eng / "dbpriv").mkdir(parents=True)
    (eng / "scope.json").write_text((FIX / "scope.sample.json").read_text(encoding="utf-8"), encoding="utf-8")
    (eng / "dbpriv" / "connections.json").write_text(json.dumps({"connections": [_conn()]}), encoding="utf-8")
    assert dbpriv_main(["plan", "--engagement", str(eng)]) == 0
    plan = json.loads(capsys.readouterr().out)
    assert plan["steps"][0]["exe"] == "mysql" and plan["steps"][0]["valid"]
    assert dbpriv_main(["queries", "--engine", "postgres", "--sql"]) == 0
    assert "pg_execute_server_program" in capsys.readouterr().out
    assert dbpriv_main(["report", "--engagement", str(eng)]) == 0
    assert json.loads(capsys.readouterr().out)["outcome"] == "NOT_EXECUTED"


def test_invisible_holders_are_not_assessed_never_pass():
    # A read-only login that cannot see the catalog returns no holder rows; that must not read as
    # "only built-in accounts hold it" (built-ins like sa/root always hold these rights).
    text = "AXO|version|8.0.36\nAXO|secure_file_priv|NULL\nAXO|whoami|axo_readonly@%\n"
    res = parsers.assess("mysql", text, ["crm_app"])
    holder_checks = [c for c in res["checks"] if c["id"] != "S5-MYSQL-SECURE-FILE-PRIV"]
    assert holder_checks
    assert all(c["status"] == "not_assessed" for c in holder_checks)
