# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Database runtime-privilege review (AI-adversary roadmap S-5, Tier 2).

Automated AI attack tools escape from a database to the OS by abusing runtime privileges
(MySQL ``general_log_file`` poisoning, ``xp_cmdshell``, ``COPY ... PROGRAM``). This package
holds READ-ONLY query sets per engine, a client-invocation planner and deterministic parsers.

- ``queries``  query sets (SELECT / SHOW only) and the read-only guard ``assert_read_only``.
- ``parsers``  turns client output (lines tagged ``AXO|...``) into pass/fail/not_assessed checks.
- ``planner``  builds client argv (mysql, sqlcmd, psql, sqlplus) from an operator connection
               file; passwords are passed only through environment variables or stdin, never argv.

Credentials are operator-supplied read-only accounts (Tier 2). Nothing here writes to a database.
"""

from axoltek.dbpriv.queries import ENGINES, QUERY_SETS, assert_read_only, render_script  # noqa: F401
from axoltek.dbpriv.parsers import parse_output, assess  # noqa: F401
