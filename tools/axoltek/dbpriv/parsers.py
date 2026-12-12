# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Deterministic parsers for S-5 privilege query output.

Input is raw client stdout (any of mysql -B, sqlcmd, psql -At, sqlplus -S). Only lines that
contain an ``AXO|`` record are used; everything else (headers, dashes, row counts, banners) is
ignored. Values are untrusted DATA: they are never executed, and they are length-capped before
they are written to evidence.

``assess`` returns the shared check shape used by telemetry-prereqs.json:
    {"id","domain","description","status":"pass|fail|not_assessed","evidence", ...}
with extra keys ``engine``, ``severity``, ``counter_ids`` (Appendix A row C05: DB -> OS escape)
and ``remediation``.
"""

from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List, Optional, Sequence

# The look-behind skips echoed query text such as  SELECT 'AXO|version|' || ...
_RECORD = re.compile(r"(?<!['\w])AXO\|([^\r\n]*)")
_MAX_VALUE = 256

DOMAIN = "Databases & DSPM"
COUNTER_IDS = ["C05"]

# Built-in / platform accounts that legitimately hold elevated rights. They are reported as
# context, not as app-user failures.
BUILTIN_ACCOUNTS = {
    "mysql": {"root", "mysql.sys", "mysql.session", "mysql.infoschema", "rdsadmin", "azure_superuser", "debian-sys-maint", "cloudsqladmin"},
    "mssql": {"sa", "nt authority\\system", "nt service\\mssqlserver", "nt service\\sqlserveragent", "nt service\\sqlwriter",
              "nt service\\winmgmt", "##ms_policyeventprocessinglogin##", "##ms_agentsigningcertificate##"},
    "postgres": {"postgres", "rdsadmin", "azure_superuser", "cloudsqladmin", "pg_signal_backend", "rds_superuser", "supabase_admin"},
    "oracle": {"sys", "system", "dba", "imp_full_database", "exp_full_database", "datapump_imp_full_database", "oracle_ocm",
               "gsmadmin_internal", "sysbackup", "sysdg", "syskm", "dv_owner", "lbacsys", "mdsys", "xdb", "dbsnmp", "wmsys"},
}


def _clean(value: str) -> str:
    text = "".join(ch for ch in str(value) if ch.isprintable())
    return text.strip()[:_MAX_VALUE]


def parse_output(text: str) -> List[List[str]]:
    """Extract ``AXO|kind|f1|f2...`` records as lists ``[kind, f1, f2, ...]``.

    Column-separator noise that clients add after the value (sqlcmd pads with spaces, psql
    with nothing, mysql -B with a tab) is trimmed per field.
    """
    records: List[List[str]] = []
    for line in str(text or "").splitlines():
        m = _RECORD.search(line)
        if not m:
            continue
        payload = m.group(1).rstrip()
        # The column header is "axo"; a header line never contains "AXO|" so nothing to skip.
        fields = [_clean(f) for f in payload.split("|")]
        if not fields or not fields[0]:
            continue
        records.append(fields)
    return records


def _account_name(raw: str, engine: str) -> str:
    """Normalise a grantee: MySQL "'app'@'%'" -> app ; others lower-cased as-is."""
    name = raw.strip()
    if engine == "mysql":
        m = re.match(r"^'?([^'@]*)'?(?:@'?([^']*)'?)?$", name)
        if m:
            name = m.group(1)
    return name.strip().lower()


def _is_builtin(name: str, engine: str) -> bool:
    n = name.lower()
    if n in BUILTIN_ACCOUNTS.get(engine, set()):
        return True
    if engine == "mssql" and (n.startswith("nt service\\") or n.startswith("##")):
        return True
    if engine == "postgres" and n.startswith("pg_"):
        return True
    return False


def _classify_accounts(accounts: Iterable[str], engine: str, app_users: Sequence[str]) -> Dict[str, List[str]]:
    apps = {a.strip().lower() for a in app_users if str(a).strip()}
    out = {"app": [], "other": [], "builtin": []}
    for acc in sorted(set(accounts)):
        if acc in apps:
            out["app"].append(acc)
        elif _is_builtin(acc, engine):
            out["builtin"].append(acc)
        else:
            out["other"].append(acc)
    return out


def _check(cid: str, engine: str, description: str, status: str, evidence: str,
           severity: str = "Informational", remediation: str = "") -> Dict[str, Any]:
    return {
        "id": cid,
        "domain": DOMAIN,
        "engine": engine,
        "description": description,
        "status": status,
        "severity": severity if status == "fail" else "Informational",
        "evidence": evidence,
        "remediation": remediation,
        "counter_ids": list(COUNTER_IDS),
    }


def _account_check(cid: str, engine: str, description: str, holders: List[str], app_users: Sequence[str],
                   remediation: str, app_severity: str = "High") -> Dict[str, Any]:
    cls = _classify_accounts(holders, engine, app_users)
    if cls["app"]:
        return _check(cid, engine, description, "fail",
                      f"application account(s) hold it: {', '.join(cls['app'])}; other: {', '.join(cls['other']) or 'none'}",
                      app_severity, remediation)
    if cls["other"]:
        # No app-user list, or holders outside it: still a review item, one notch lower.
        sev = "Medium" if app_users else "High"
        note = "not in the supplied app-user list" if app_users else "no app-user list was supplied; review each"
        return _check(cid, engine, description, "fail",
                      f"non-built-in account(s) hold it ({note}): {', '.join(cls['other'])}", sev, remediation)
    if not cls["builtin"]:
        # Built-in accounts always hold these rights, so an empty list means the read-only login
        # could not see the catalog (e.g. MySQL USER_PRIVILEGES shows only the caller's own grants,
        # SQL Server without VIEW ANY DEFINITION). Never report that as a verified control.
        return _check(cid, engine, description, "not_assessed",
                      "no holders visible to the read-only login (catalog visibility too limited to verify)")
    return _check(cid, engine, description, "pass",
                  f"only built-in/platform accounts hold it: {', '.join(cls['builtin'])}")


def assess(engine: str, text: Optional[str], app_users: Sequence[str] = (), target: str = "") -> Dict[str, Any]:
    """Assess one engine's raw client output. ``text=None`` -> every check not_assessed."""
    eng = str(engine or "").strip().lower()
    result: Dict[str, Any] = {"engine": eng, "target": target, "checks": [], "whoami": None, "version": None}
    if text is None:
        result["checks"].append(_check(f"S5-{eng.upper()}-ALL", eng, "Runtime-privilege review", "not_assessed",
                                       "client tool or read-only credentials not available; nothing was queried"))
        return result
    recs = parse_output(text)
    if not recs:
        result["checks"].append(_check(f"S5-{eng.upper()}-ALL", eng, "Runtime-privilege review", "not_assessed",
                                       "no AXO records in client output (login failed, no permission, or client error)"))
        return result
    by_kind: Dict[str, List[List[str]]] = {}
    for r in recs:
        by_kind.setdefault(r[0].lower(), []).append(r[1:])
    if by_kind.get("whoami"):
        result["whoami"] = by_kind["whoami"][0][0] if by_kind["whoami"][0] else None
    if by_kind.get("version"):
        result["version"] = by_kind["version"][0][0] if by_kind["version"][0] else None

    checks: List[Dict[str, Any]] = []
    if eng == "mysql":
        checks.extend(_assess_mysql(by_kind, app_users))
    elif eng == "mssql":
        checks.extend(_assess_mssql(by_kind, app_users))
    elif eng == "postgres":
        checks.extend(_assess_postgres(by_kind, app_users))
    elif eng == "oracle":
        checks.extend(_assess_oracle(by_kind, app_users))
    else:
        checks.append(_check("S5-UNKNOWN", eng, "Runtime-privilege review", "not_assessed", f"unknown engine '{eng}'"))
    result["checks"] = checks
    return result


def _assess_mysql(k: Dict[str, List[List[str]]], app_users: Sequence[str]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    sfp = k.get("secure_file_priv")
    if not sfp:
        out.append(_check("S5-MYSQL-SECURE-FILE-PRIV", "mysql", "secure_file_priv restricts server-side file I/O",
                          "not_assessed", "value not returned"))
        sfp_val = None
    else:
        sfp_val = sfp[0][0] if sfp[0] else ""
        if sfp_val == "":
            out.append(_check("S5-MYSQL-SECURE-FILE-PRIV", "mysql", "secure_file_priv restricts server-side file I/O", "fail",
                              "secure_file_priv is empty: LOAD_FILE / SELECT ... INTO OUTFILE may target any path the server can write",
                              "High", "Set secure_file_priv to a dedicated directory (or NULL to disable file I/O) in my.cnf and restart."))
        elif sfp_val.upper() == "NULL":
            out.append(_check("S5-MYSQL-SECURE-FILE-PRIV", "mysql", "secure_file_priv restricts server-side file I/O", "pass",
                              "secure_file_priv is NULL: server-side file import/export disabled"))
        else:
            out.append(_check("S5-MYSQL-SECURE-FILE-PRIV", "mysql", "secure_file_priv restricts server-side file I/O", "pass",
                              f"secure_file_priv restricted to {sfp_val}"))

    privs = k.get("priv", [])
    holders: Dict[str, List[str]] = {}
    for row in privs:
        if len(row) >= 2:
            holders.setdefault(row[1].upper(), []).append(_account_name(row[0], "mysql"))
    visibility = "" if privs else " (no rows visible: the reviewing account may lack visibility of other grantees)"
    file_holders = holders.get("FILE", [])
    if privs or file_holders:
        out.append(_account_check("S5-MYSQL-FILE-PRIV", "mysql", "No application account holds the global FILE privilege",
                                  file_holders, app_users, "REVOKE FILE ON *.* FROM '<app>'@'<host>'; (review-before-run, Tier 2 change)."))
    else:
        out.append(_check("S5-MYSQL-FILE-PRIV", "mysql", "No application account holds the global FILE privilege",
                          "not_assessed", "no USER_PRIVILEGES rows returned" + visibility))
    log_repoint = sorted(set(holders.get("SUPER", []) + holders.get("SYSTEM_VARIABLES_ADMIN", [])))
    if privs:
        chk = _account_check("S5-MYSQL-GENERAL-LOG-REPOINT", "mysql",
                             "No application account can repoint general_log_file (SUPER / SYSTEM_VARIABLES_ADMIN)",
                             log_repoint, app_users,
                             "REVOKE SUPER, SYSTEM_VARIABLES_ADMIN from application accounts; keep general_log off in production.")
        gl = k.get("general_log")
        if gl and gl[0]:
            chk["evidence"] += f"; general_log={gl[0][0]} general_log_file={gl[0][1] if len(gl[0]) > 1 else ''}"
        if chk["status"] == "fail" and sfp_val == "":
            chk["severity"] = "Critical"
            chk["evidence"] += "; combined with empty secure_file_priv this is the general_log webshell path"
        out.append(chk)
    else:
        out.append(_check("S5-MYSQL-GENERAL-LOG-REPOINT", "mysql",
                          "No application account can repoint general_log_file (SUPER / SYSTEM_VARIABLES_ADMIN)",
                          "not_assessed", "no USER_PRIVILEGES rows returned" + visibility))
    return out


def _assess_mssql(k: Dict[str, List[List[str]]], app_users: Sequence[str]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    cfg = {row[0].lower(): row[1] for row in k.get("config", []) if len(row) >= 2}
    spec = [
        ("xp_cmdshell", "S5-MSSQL-XP-CMDSHELL", "xp_cmdshell is disabled", "Critical",
         "EXEC sp_configure 'xp_cmdshell', 0; RECONFIGURE; (review-before-run, Tier 2 change)."),
        ("clr enabled", "S5-MSSQL-CLR", "CLR integration is disabled (or strict security on)", "High",
         "Disable 'clr enabled' unless required; keep 'clr strict security' = 1."),
        ("ole automation procedures", "S5-MSSQL-OLE", "OLE Automation procedures are disabled", "High",
         "EXEC sp_configure 'Ole Automation Procedures', 0; RECONFIGURE;"),
        ("ad hoc distributed queries", "S5-MSSQL-ADHOC", "Ad Hoc Distributed Queries are disabled", "Medium",
         "EXEC sp_configure 'Ad Hoc Distributed Queries', 0; RECONFIGURE;"),
        ("external scripts enabled", "S5-MSSQL-EXT-SCRIPTS", "External scripts (R/Python) are disabled", "Medium",
         "Disable 'external scripts enabled' unless ML Services is required."),
    ]
    for key, cid, desc, sev, rem in spec:
        if key not in cfg:
            out.append(_check(cid, "mssql", desc, "not_assessed", f"'{key}' not returned by sys.configurations"))
            continue
        val = cfg[key].strip()
        if key == "clr enabled" and val == "1" and cfg.get("clr strict security", "").strip() == "1":
            out.append(_check(cid, "mssql", desc, "fail", "clr enabled=1 with clr strict security=1 (reduced risk; confirm need)", "Medium", rem))
        elif val == "1":
            out.append(_check(cid, "mssql", desc, "fail", f"{key}={val}", sev, rem))
        else:
            out.append(_check(cid, "mssql", desc, "pass", f"{key}={val}"))
    rows = k.get("sysadmin", [])
    members = [r[0].lower() for r in rows if r and (len(r) < 3 or r[2] != "1")]
    if rows:
        out.append(_account_check("S5-MSSQL-SYSADMIN-APP", "mssql", "No application login is a member of sysadmin",
                                  members, app_users, "ALTER SERVER ROLE sysadmin DROP MEMBER [<app login>]; grant least privilege instead.",
                                  app_severity="Critical"))
    else:
        out.append(_check("S5-MSSQL-SYSADMIN-APP", "mssql", "No application login is a member of sysadmin", "not_assessed",
                          "no sysadmin membership rows visible (VIEW SERVER STATE / VIEW ANY DEFINITION may be needed)"))
    return out


def _assess_postgres(k: Dict[str, List[List[str]]], app_users: Sequence[str]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    su_rows = k.get("superuser", [])
    supers = [r[0].lower() for r in su_rows if r and (len(r) < 2 or r[1].lower() in ("true", "t", "1"))]
    if su_rows:
        out.append(_account_check("S5-PG-SUPERUSER-APP", "postgres", "No application role is superuser (COPY ... PROGRAM)",
                                  supers, app_users, "ALTER ROLE <app> NOSUPERUSER; grant only the table privileges it needs.",
                                  app_severity="Critical"))
    else:
        out.append(_check("S5-PG-SUPERUSER-APP", "postgres", "No application role is superuser (COPY ... PROGRAM)", "not_assessed",
                          "no superuser rows visible"))
    members = k.get("member", [])
    progs = [r[0].lower() for r in members if len(r) >= 2 and r[1].lower() == "pg_execute_server_program"]
    files = [r[0].lower() for r in members if len(r) >= 2 and r[1].lower() in ("pg_read_server_files", "pg_write_server_files")]
    out.append(_account_check("S5-PG-EXEC-SERVER-PROGRAM", "postgres",
                              "No application role is a member of pg_execute_server_program", progs, app_users,
                              "REVOKE pg_execute_server_program FROM <role>;", app_severity="Critical"))
    out.append(_account_check("S5-PG-SERVER-FILES", "postgres",
                              "No application role can read/write server files (pg_read/write_server_files)", files, app_users,
                              "REVOKE pg_read_server_files, pg_write_server_files FROM <role>;"))
    return out


def _assess_oracle(k: Dict[str, List[List[str]]], app_users: Sequence[str]) -> List[Dict[str, Any]]:
    rows = k.get("syspriv", [])
    holders = sorted({r[0].lower() for r in rows if len(r) >= 2 and r[1].upper() in ("CREATE ANY DIRECTORY", "DROP ANY DIRECTORY")})
    others = sorted({r[0].lower() for r in rows if len(r) >= 2 and r[1].upper() in ("CREATE ANY PROCEDURE", "EXECUTE ANY PROCEDURE", "CREATE EXTERNAL JOB")})
    if not rows and not k.get("whoami"):
        return [_check("S5-ORA-ANY-DIRECTORY", "oracle", "No application schema holds CREATE ANY DIRECTORY", "not_assessed",
                       "no rows returned")]
    return [
        _account_check("S5-ORA-ANY-DIRECTORY", "oracle", "No application schema holds CREATE ANY DIRECTORY", holders, app_users,
                       "REVOKE CREATE ANY DIRECTORY FROM <schema>;", app_severity="Critical"),
        _account_check("S5-ORA-ANY-PROCEDURE", "oracle", "No application schema holds ANY PROCEDURE / EXTERNAL JOB rights",
                       others, app_users, "REVOKE CREATE ANY PROCEDURE, EXECUTE ANY PROCEDURE, CREATE EXTERNAL JOB FROM <schema>;"),
    ]


def summarise(results: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    """Collapse per-connection results into an outcome for tier23-validation-results.json."""
    checks = [c for r in results for c in r.get("checks", [])]
    fails = [c for c in checks if c["status"] == "fail"]
    passes = [c for c in checks if c["status"] == "pass"]
    order = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Informational": 0}
    worst = max((order.get(c.get("severity", ""), 0) for c in fails), default=0)
    sev = next((k for k, v in order.items() if v == worst), "Informational") if fails else "Informational"
    if fails:
        outcome = "GAP_CONFIRMED"
    elif passes:
        outcome = "CONTROL_VERIFIED"
    else:
        outcome = "NOT_EXECUTED" if not any(r.get("checks") for r in results) or all(
            c["status"] == "not_assessed" for c in checks) else "INCONCLUSIVE"
    return {"outcome": outcome, "severity": sev, "fail": len(fails), "pass": len(passes),
            "not_assessed": len([c for c in checks if c["status"] == "not_assessed"])}
