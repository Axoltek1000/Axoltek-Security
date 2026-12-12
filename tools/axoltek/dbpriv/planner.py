# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Client invocation planner and report writer for S-5 (T2-DB-RUNTIME-PRIV-01).

The operator describes read-only connections in ``<engagement>/dbpriv/connections.json``::

    {"connections": [
      {"name": "crm-db", "engine": "mysql", "host": "10.0.20.5", "port": 3306,
       "user": "axo_readonly", "passwordEnv": "AXO_DBPRIV_CRM_PW", "database": "",
       "appUsers": ["crm_app"], "service": "", "trustServerCertificate": false}
    ]}

Passwords are never stored in the file: ``passwordEnv`` names an environment variable the
operator sets for the run. The planner returns argv lists (no shell strings) and states how
the password travels (a client environment variable, or the first stdin line for sqlplus),
so it never appears on a command line or in process listings.

Every identifier is validated against a strict pattern before it reaches argv or stdin; a
connection that fails validation is skipped with a reason, never "fixed".
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

from axoltek.dbpriv.parsers import assess, summarise
from axoltek.dbpriv.queries import ENGINES, render_script

PathLike = Union[str, Path]

DEFAULT_PORTS = {"mysql": 3306, "mssql": 1433, "postgres": 5432, "oracle": 1521}
CLIENT_EXE = {"mysql": "mysql", "mssql": "sqlcmd", "postgres": "psql", "oracle": "sqlplus"}
PASSWORD_TOKEN = "__AXO_DBPRIV_PASSWORD__"

_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_HOST_RE = re.compile(r"^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,62}[A-Za-z0-9])?)(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,62}[A-Za-z0-9])?)*$|^\d{1,3}(?:\.\d{1,3}){3}$|^\[?[0-9A-Fa-f:]+\]?$")
_USER_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.@$\\-]{0,127}$")
_DB_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.$-]{0,127}$")
_ENV_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")


def validate_connection(conn: Dict[str, Any]) -> Tuple[bool, str]:
    if not isinstance(conn, dict):
        return False, "connection entry is not an object"
    name = str(conn.get("name", ""))
    if not _NAME_RE.match(name):
        return False, "name must match [A-Za-z0-9._-] (1-64 chars)"
    engine = str(conn.get("engine", "")).lower()
    if engine not in ENGINES:
        return False, f"engine must be one of {', '.join(ENGINES)}"
    if not _HOST_RE.match(str(conn.get("host", ""))):
        return False, "host is not a valid hostname or IP"
    port = conn.get("port", DEFAULT_PORTS[engine])
    if not isinstance(port, int) or not (1 <= port <= 65535):
        return False, "port must be an integer 1-65535"
    if not _USER_RE.match(str(conn.get("user", ""))):
        return False, "user has unexpected characters"
    if not _ENV_RE.match(str(conn.get("passwordEnv", ""))):
        return False, "passwordEnv must name an environment variable (the password itself is never stored)"
    for key in ("password", "pwd", "secret"):
        if conn.get(key):
            return False, f"'{key}' must not be stored in connections.json; use passwordEnv"
    db = str(conn.get("database", "") or "")
    if db and not _DB_RE.match(db):
        return False, "database has unexpected characters"
    svc = str(conn.get("service", "") or "")
    if svc and not _DB_RE.match(svc):
        return False, "service has unexpected characters"
    if engine == "oracle" and not svc:
        return False, "oracle connections need 'service' (service name)"
    apps = conn.get("appUsers", [])
    if apps and (not isinstance(apps, list) or not all(isinstance(a, str) and _USER_RE.match(a) for a in apps)):
        return False, "appUsers must be a list of account names"
    return True, ""


def plan_connection(conn: Dict[str, Any], scope: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Plan one connection. With ``scope`` the host must also be in scope (fail closed)."""
    from axoltek.response.governance import host_in_scope

    ok, why = validate_connection(conn)
    if ok and scope is not None:
        ok, why = host_in_scope(str(conn.get("host", "")), scope)
    if not ok:
        return {"name": str(conn.get("name", "?")) if isinstance(conn, dict) else "?", "valid": False, "reason": why}
    engine = conn["engine"].lower()
    host = str(conn["host"]).strip("[]")
    port = int(conn.get("port", DEFAULT_PORTS[engine]))
    user = str(conn["user"])
    db = str(conn.get("database", "") or "")
    step: Dict[str, Any] = {
        "name": conn["name"],
        "valid": True,
        "engine": engine,
        "exe": CLIENT_EXE[engine],
        "host": host,
        "port": port,
        "passwordEnv": conn["passwordEnv"],
        "appUsers": list(conn.get("appUsers", []) or []),
        "env": {},
        "stdinPrefix": "",
    }
    if engine == "mysql":
        argv = ["--batch", "--skip-column-names", "--connect-timeout=10", "-h", host, "-P", str(port), "-u", user]
        if db:
            argv += ["-D", db]
        step["passwordVia"] = "env:MYSQL_PWD"
    elif engine == "mssql":
        argv = ["-S", f"tcp:{host},{port}", "-U", user, "-l", "10", "-h", "-1", "-W", "-b"]
        if db:
            argv += ["-d", db]
        if conn.get("trustServerCertificate") is True:
            argv += ["-C"]
        step["passwordVia"] = "env:SQLCMDPASSWORD"
    elif engine == "postgres":
        argv = ["-h", host, "-p", str(port), "-U", user, "-d", db or "postgres", "-A", "-t", "-X", "-q", "-w",
                "-v", "ON_ERROR_STOP=1"]
        step["env"] = {"PGCONNECT_TIMEOUT": "10"}
        step["passwordVia"] = "env:PGPASSWORD"
    else:  # oracle
        argv = ["-S", "-L", "/nolog"]
        svc = str(conn["service"])
        step["passwordVia"] = "stdin"
        step["stdinPrefix"] = f'CONNECT {user}/"{PASSWORD_TOKEN}"@//{host}:{port}/{svc}\n'
    step["argv"] = argv
    step["stdin"] = render_script(engine)
    return step


def load_connections(engagement_dir: PathLike, path: Optional[PathLike] = None) -> List[Dict[str, Any]]:
    from axoltek.response.governance import load_json

    p = Path(path) if path else Path(engagement_dir) / "dbpriv" / "connections.json"
    data = load_json(p, default={})
    conns = data.get("connections") if isinstance(data, dict) else data
    return [c for c in (conns or []) if isinstance(c, dict)]


def build_plan(engagement_dir: PathLike, path: Optional[PathLike] = None,
               scope: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    from axoltek.response.governance import load_scope

    conns = load_connections(engagement_dir, path)
    scope = scope if scope is not None else load_scope(engagement_dir)
    return {"schema": "axoltek.dbpriv-plan/1", "steps": [plan_connection(c, scope) for c in conns]}


def write_report(engagement_dir: PathLike, path: Optional[PathLike] = None,
                 now: Optional[datetime] = None, scope: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Assess raw outputs in ``<eng>/dbpriv/raw/<name>.txt`` and write the findings file.

    ``<name>.status`` (written by the PowerShell task) explains a missing output:
    ``client_missing``, ``password_env_missing``, ``error`` or ``ok``.
    """
    from axoltek.response.governance import iso, load_scope, utcnow, write_json

    eng = Path(engagement_dir)
    scope = scope if scope is not None else load_scope(eng)
    raw_dir = eng / "dbpriv" / "raw"
    results: List[Dict[str, Any]] = []
    for conn in load_connections(eng, path):
        step = plan_connection(conn, scope)
        name = step.get("name", "?")
        if not step.get("valid"):
            res = assess(str(conn.get("engine", "unknown")), None, target=name)
            res["checks"][0]["evidence"] = f"connection skipped: {step.get('reason')}"
            res["connection"] = name
            results.append(res)
            continue
        status_file = raw_dir / f"{name}.status"
        status = status_file.read_text(encoding="utf-8", errors="replace").strip() if status_file.is_file() else "not_run"
        out_file = raw_dir / f"{name}.txt"
        text = out_file.read_text(encoding="utf-8", errors="replace") if out_file.is_file() else None
        res = assess(step["engine"], text if status == "ok" else None, step["appUsers"], target=f"{step['host']}:{step['port']}")
        if status != "ok" and res["checks"]:
            res["checks"][0]["evidence"] = f"not assessed: {status.replace('_', ' ')}"
        res["connection"] = name
        results.append(res)
    summary = summarise(results)
    doc = {
        "schema": "axoltek.db-runtime-privileges/1",
        "generated_at": iso(now or utcnow()),
        "roadmap_id": "S-5",
        "summary": summary,
        "results": results,
    }
    write_json(eng / "findings" / "db-runtime-privileges.json", doc)
    return doc
