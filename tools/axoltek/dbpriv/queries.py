# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Read-only privilege query sets per database engine (S-5).

Every query emits rows of the form ``AXO|<kind>|<field>|<field>...`` in a single column named
``axo``. That keeps parsing identical across the mysql, sqlcmd, psql and sqlplus clients
(header lines, separators and row counts are ignored) and makes every value self-describing.

``assert_read_only`` is enforced on every query before it is rendered: only SELECT / SHOW /
WITH / SET-session-formatting statements, with string literals stripped before the keyword
check, so a value such as ``'xp_cmdshell'`` inside a WHERE clause is fine but ``EXEC`` is not.
"""

from __future__ import annotations

import re
from typing import Dict, List

ENGINES = ("mysql", "mssql", "postgres", "oracle")

QUERY_SETS: Dict[str, List[Dict[str, str]]] = {
    "mysql": [
        {
            "id": "mysql.version",
            "purpose": "Server version (context only).",
            "sql": "SELECT CONCAT('AXO|version|', VERSION()) AS axo;",
        },
        {
            "id": "mysql.secure_file_priv",
            "purpose": "secure_file_priv: empty string means FILE-privileged users can read/write anywhere the server can.",
            "sql": "SELECT CONCAT('AXO|secure_file_priv|', IFNULL(@@GLOBAL.secure_file_priv, 'NULL')) AS axo;",
        },
        {
            "id": "mysql.general_log",
            "purpose": "general_log state and file path (general_log_file poisoning is a known webshell path for automated attack tools).",
            "sql": "SELECT CONCAT('AXO|general_log|', @@GLOBAL.general_log, '|', IFNULL(@@GLOBAL.general_log_file, '')) AS axo;",
        },
        {
            "id": "mysql.global_privs",
            "purpose": "Accounts holding FILE, SUPER, SYSTEM_VARIABLES_ADMIN (can repoint general_log_file) or similar.",
            "sql": (
                "SELECT CONCAT('AXO|priv|', GRANTEE, '|', PRIVILEGE_TYPE) AS axo "
                "FROM information_schema.USER_PRIVILEGES "
                "WHERE PRIVILEGE_TYPE IN ('FILE','SUPER','SYSTEM_VARIABLES_ADMIN','CREATE USER','GRANT OPTION','SHUTDOWN');"
            ),
        },
        {
            "id": "mysql.current_user",
            "purpose": "Identity the review ran as (visibility of USER_PRIVILEGES depends on it).",
            "sql": "SELECT CONCAT('AXO|whoami|', CURRENT_USER()) AS axo;",
        },
    ],
    "mssql": [
        {
            "id": "mssql.version",
            "purpose": "Server version (context only).",
            "sql": "SELECT 'AXO|version|' + CAST(SERVERPROPERTY('ProductVersion') AS nvarchar(64)) AS axo;",
        },
        {
            "id": "mssql.config",
            "purpose": "xp_cmdshell, CLR and other OS-reaching surface area options (value_in_use).",
            "sql": (
                "SELECT 'AXO|config|' + name + '|' + CAST(value_in_use AS nvarchar(16)) AS axo "
                "FROM sys.configurations WHERE name IN "
                "('xp_cmdshell','clr enabled','clr strict security','Ole Automation Procedures','Ad Hoc Distributed Queries','external scripts enabled');"
            ),
        },
        {
            "id": "mssql.sysadmin",
            "purpose": "Members of the sysadmin fixed server role (app logins must not be there).",
            "sql": (
                "SELECT 'AXO|sysadmin|' + p.name + '|' + p.type_desc + '|' + CAST(p.is_disabled AS nvarchar(1)) AS axo "
                "FROM sys.server_role_members rm "
                "JOIN sys.server_principals r ON rm.role_principal_id = r.principal_id "
                "JOIN sys.server_principals p ON rm.member_principal_id = p.principal_id "
                "WHERE r.name = 'sysadmin';"
            ),
        },
        {
            "id": "mssql.current_user",
            "purpose": "Identity the review ran as.",
            "sql": "SELECT 'AXO|whoami|' + SUSER_SNAME() AS axo;",
        },
    ],
    "postgres": [
        {
            "id": "postgres.version",
            "purpose": "Server version (context only).",
            "sql": "SELECT 'AXO|version|' || current_setting('server_version') AS axo;",
        },
        {
            "id": "postgres.superusers",
            "purpose": "Superuser roles (can COPY ... PROGRAM); app roles must not be superuser.",
            "sql": "SELECT 'AXO|superuser|' || rolname || '|' || rolcanlogin::text AS axo FROM pg_roles WHERE rolsuper;",
        },
        {
            "id": "postgres.server_program_members",
            "purpose": "Members of pg_execute_server_program / pg_read_server_files / pg_write_server_files.",
            "sql": (
                "SELECT 'AXO|member|' || m.rolname || '|' || r.rolname AS axo "
                "FROM pg_auth_members am JOIN pg_roles r ON am.roleid = r.oid JOIN pg_roles m ON am.member = m.oid "
                "WHERE r.rolname IN ('pg_execute_server_program','pg_read_server_files','pg_write_server_files');"
            ),
        },
        {
            "id": "postgres.current_user",
            "purpose": "Identity the review ran as.",
            "sql": "SELECT 'AXO|whoami|' || current_user AS axo;",
        },
    ],
    "oracle": [
        {
            "id": "oracle.session_format",
            "purpose": "Client formatting only (no data change).",
            "sql": "SET HEADING OFF FEEDBACK OFF PAGESIZE 0 LINESIZE 400 TRIMSPOOL ON",
        },
        {
            "id": "oracle.version",
            "purpose": "Server version (context only).",
            "sql": "SELECT 'AXO|version|' || banner AS axo FROM v$version WHERE ROWNUM = 1;",
        },
        {
            "id": "oracle.dba_sys_privs",
            "purpose": "Grantees of CREATE ANY DIRECTORY and similar OS-reaching system privileges (needs SELECT_CATALOG_ROLE).",
            "sql": (
                "SELECT 'AXO|syspriv|' || grantee || '|' || privilege AS axo FROM dba_sys_privs "
                "WHERE privilege IN ('CREATE ANY DIRECTORY','DROP ANY DIRECTORY','CREATE ANY PROCEDURE','EXECUTE ANY PROCEDURE','CREATE EXTERNAL JOB');"
            ),
        },
        {
            "id": "oracle.user_sys_privs",
            "purpose": "Fallback when DBA views are not visible: the reviewing account's own privileges.",
            "sql": (
                "SELECT 'AXO|syspriv|' || username || '|' || privilege AS axo FROM user_sys_privs "
                "WHERE privilege IN ('CREATE ANY DIRECTORY','DROP ANY DIRECTORY','CREATE ANY PROCEDURE','EXECUTE ANY PROCEDURE','CREATE EXTERNAL JOB');"
            ),
        },
        {
            "id": "oracle.current_user",
            "purpose": "Identity the review ran as.",
            "sql": "SELECT 'AXO|whoami|' || USER AS axo FROM dual;",
        },
    ],
}

_FORBIDDEN = re.compile(
    r"\b(INSERT|UPDATE|DELETE|MERGE|UPSERT|REPLACE\s+INTO|DROP|ALTER|CREATE|TRUNCATE|GRANT|REVOKE|EXEC|EXECUTE|CALL|"
    r"COPY|LOAD|INTO\s+OUTFILE|INTO\s+DUMPFILE|OPENROWSET|OPENQUERY|BULK|SHUTDOWN|KILL|RECONFIGURE|DBCC|BACKUP|RESTORE|"
    r"LOCK|UNLOCK|HANDLER|DO|BEGIN|DECLARE|PRAGMA|VACUUM|ATTACH|DETACH|HOST)\b",
    re.IGNORECASE,
)
_ALLOWED_START = re.compile(r"^\s*(SELECT|SHOW|WITH)\b", re.IGNORECASE)
_ORACLE_SET = re.compile(r"^\s*SET\s+(HEADING|FEEDBACK|PAGESIZE|LINESIZE|TRIMSPOOL|ECHO|VERIFY)\b[\sA-Z0-9]*$", re.IGNORECASE)


class NotReadOnlyError(ValueError):
    """A query in a set is not provably read-only."""


def _strip_literals(sql: str) -> str:
    sql = re.sub(r"'(?:[^']|'')*'", "''", sql)
    sql = re.sub(r'"(?:[^"]|"")*"', '""', sql)
    return sql


def assert_read_only(sql: str) -> str:
    """Return ``sql`` if it is a single read-only statement; raise NotReadOnlyError otherwise."""
    text = str(sql or "").strip()
    if not text:
        raise NotReadOnlyError("empty query")
    if _ORACLE_SET.match(text):
        return text
    body = _strip_literals(text)
    if "--" in body or "/*" in body or "#" in body.replace("'#'", ""):
        raise NotReadOnlyError("comments are not allowed in privilege queries")
    statements = [s for s in body.split(";") if s.strip()]
    if len(statements) != 1:
        raise NotReadOnlyError("exactly one statement per query is allowed")
    if not _ALLOWED_START.match(statements[0]):
        raise NotReadOnlyError("query must start with SELECT, SHOW or WITH")
    m = _FORBIDDEN.search(statements[0])
    if m:
        raise NotReadOnlyError(f"forbidden keyword '{m.group(0)}' in privilege query")
    return text


def query_set(engine: str) -> List[Dict[str, str]]:
    eng = str(engine or "").strip().lower()
    if eng not in QUERY_SETS:
        raise ValueError(f"unknown engine '{engine}'; expected one of {', '.join(ENGINES)}")
    out = []
    for q in QUERY_SETS[eng]:
        assert_read_only(q["sql"])
        out.append(dict(q))
    return out


def render_script(engine: str) -> str:
    """Render the full read-only query batch for ``engine`` as client stdin text."""
    eng = str(engine).strip().lower()
    lines = [q["sql"] for q in query_set(eng)]
    if eng == "mssql":
        # sqlcmd executes a batch at each GO.
        return "\n".join(f"{line}\nGO" for line in lines) + "\n"
    if eng == "oracle":
        return "\n".join(lines) + "\nEXIT\n"
    return "\n".join(lines) + "\n"
