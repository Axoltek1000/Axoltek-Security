# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Headless Assessment Schedule Generator (tools/axoltek/drift/scheduler.py).

Design notes:
  - Generates production-ready schedule definitions for headless assessment re-runs:
    1. Windows Task Scheduler XML (schtasks.exe /create /xml ...)
    2. Linux Systemd timer & service units
    3. POSIX Crontab configuration
    4. macOS launchd property list (.plist)
  - Enforces low-privilege execution, randomized jitter, and execution time limits.
"""

from __future__ import annotations

import html
import shlex
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from axoltek.legal import SOURCE_CODE_URL

# Defaults resolve to THIS checkout (tools/axoltek/drift/scheduler.py -> repo root), so a definition
# generated with defaults runs a script that exists. easy-run.ps1 -NonInteractive is the headless
# entry point (it refuses with exit 2 until the acceptable-use policy has been accepted once).
REPO_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_SCRIPT_PATH = str(REPO_ROOT / "tools" / "easy-run.ps1")
DEFAULT_RUNNER_PATH = str(REPO_ROOT / "tools" / "runner" / "run-engagement.ps1")
# Arguments every periodic definition passes to the script (valid easy-run.ps1 parameters).
SCHEDULED_RUN_ARGS = ("-NonInteractive", "-ScanProfile", "Standard")


def _run_args() -> str:
    return " ".join(SCHEDULED_RUN_ARGS)


def generate_task_scheduler_xml(
    cadence: str = "weekly",
    start_time: str = "02:00:00",
    script_path: Optional[str] = None
) -> str:
    """Generate a valid Windows Task Scheduler XML definition."""
    script_path = script_path or DEFAULT_SCRIPT_PATH
    safe_script = html.escape(script_path, quote=True)

    trigger_xml = f"""    <CalendarTrigger>
      <StartBoundary>2026-11-01T{start_time}</StartBoundary>
      <Enabled>true</Enabled>
      <RandomDelay>PT30M</RandomDelay>
      <ScheduleByWeek>
        <DaysOfWeek>
          <Sunday />
        </DaysOfWeek>
        <WeeksInterval>1</WeeksInterval>
      </ScheduleByWeek>
    </CalendarTrigger>"""

    if cadence.lower() == "daily":
        trigger_xml = f"""    <CalendarTrigger>
      <StartBoundary>2026-11-01T{start_time}</StartBoundary>
      <Enabled>true</Enabled>
      <RandomDelay>PT15M</RandomDelay>
      <ScheduleByDay>
        <DaysInterval>1</DaysInterval>
      </ScheduleByDay>
    </CalendarTrigger>"""
    elif cadence.lower() == "monthly":
        trigger_xml = f"""    <CalendarTrigger>
      <StartBoundary>2026-11-01T{start_time}</StartBoundary>
      <Enabled>true</Enabled>
      <RandomDelay>PT1H</RandomDelay>
      <ScheduleByMonth>
        <DaysOfMonth>
          <Day>1</Day>
        </DaysOfMonth>
        <Months>
          <January /><February /><March /><April /><May /><June />
          <July /><August /><September /><October /><November /><December />
        </Months>
      </ScheduleByMonth>
    </CalendarTrigger>"""

    xml = f"""<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>Axoltek Autonomous Security Posture Re-Assessment</Description>
    <Author>Axoltek Suite</Author>
  </RegistrationInfo>
  <Triggers>
{trigger_xml}
  </Triggers>
  <Principals>
    <Principal id="Author">
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>LeastPrivilege</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>true</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>true</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>true</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT2H</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>pwsh.exe</Command>
      <Arguments>-NoProfile -ExecutionPolicy Bypass -File "{safe_script}" {_run_args()}</Arguments>
    </Exec>
  </Actions>
</Task>
"""
    return xml


def generate_systemd_timer(
    cadence: str = "weekly",
    start_time: str = "02:00",
    script_path: Optional[str] = None
) -> Tuple[str, str]:
    """Generate systemd timer and service unit file contents."""
    script_path = script_path or DEFAULT_SCRIPT_PATH
    on_calendar = "Sun *-*-* 02:00:00"
    if cadence.lower() == "daily":
        on_calendar = f"*-*-* {start_time}:00"
    elif cadence.lower() == "monthly":
        on_calendar = f"*-*-01 {start_time}:00"

    timer_unit = f"""[Unit]
Description=Axoltek Autonomous Security Re-Assessment Timer
Documentation={SOURCE_CODE_URL}

[Timer]
OnCalendar={on_calendar}
RandomizedDelaySec=1800
Persistent=true

[Install]
WantedBy=timers.target
"""

    service_unit = f"""[Unit]
Description=Axoltek Autonomous Security Re-Assessment Runner
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
User=axoltek
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=read-only
TimeoutStartSec=7200
ExecStart=/usr/bin/pwsh -NoProfile -File "{script_path}" {_run_args()}

[Install]
WantedBy=multi-user.target
"""
    return timer_unit, service_unit


def generate_crontab(
    cadence: str = "weekly",
    script_path: Optional[str] = None
) -> str:
    """Generate a standard crontab schedule entry."""
    script_path = script_path or DEFAULT_SCRIPT_PATH
    if cadence.lower() == "daily":
        cron_expr = "0 2 * * *"
    elif cadence.lower() == "monthly":
        cron_expr = "0 2 1 * *"
    else:  # weekly
        cron_expr = "0 2 * * 0"

    return f"{cron_expr} /usr/bin/pwsh -NoProfile -File \"{script_path}\" {_run_args()} >> /var/log/axoltek-scan.log 2>&1\n"


def generate_launchd_plist(
    cadence: str = "weekly",
    script_path: Optional[str] = None
) -> str:
    """Generate macOS launchd job definition plist."""
    script_path = html.escape(script_path or DEFAULT_SCRIPT_PATH, quote=False)
    run_args = "\n".join(f"    <string>{a}</string>" for a in SCHEDULED_RUN_ARGS)
    weekday_clause = "    <key>Weekday</key>\n    <integer>7</integer>\n" if cadence.lower() == "weekly" else ""
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.axoltek.reassessment</string>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/local/bin/pwsh</string>
    <string>-NoProfile</string>
    <string>-File</string>
    <string>{script_path}</string>
{run_args}
  </array>
  <key>StartCalendarInterval</key>
  <dict>
    <key>Hour</key>
    <integer>2</integer>
    <key>Minute</key>
    <integer>0</integer>
{weekday_clause}  </dict>
  <key>StandardOutPath</key>
  <string>/var/log/axoltek-reassessment.log</string>
  <key>StandardErrorPath</key>
  <string>/var/log/axoltek-reassessment.err</string>
</dict>
</plist>
"""


# ---------------------------------------------------------------------------------------------
# CM-1: KEV-delta triggered -Delta rescan (definitions only; nothing is registered or run here)
# ---------------------------------------------------------------------------------------------

KEV_DELTA_TRIGGER_SCHEMA = "axoltek.kev-delta-trigger/1"


def _kev_rescan_argv(engagement_dir: str, scope_path: str, script_path: str,
                     scan_profile: str = "Quick") -> List[str]:
    """The exact command a KEV-delta trigger runs: the existing guarded runner in -Delta mode.

    run-engagement.ps1 enforces scope, the tier model and approvals itself, so the trigger only
    re-runs Tier-1 discovery for changed hosts; Tier 2/3 work still needs a named approval."""
    if scan_profile not in ("Quick", "Standard", "Deep"):
        raise ValueError("scan_profile must be Quick, Standard or Deep")
    return ["-NoProfile", "-ExecutionPolicy", "Bypass", "-File", script_path,
            "-Execute", "-Delta", "-ScanProfile", scan_profile,
            "-EngagementDir", engagement_dir, "-ScopePath", scope_path]


def _quote_win(arg: str) -> str:
    a = arg.replace('"', '')
    if not any(c in a for c in ' \t\\/'):
        return a
    # A trailing backslash would escape the closing quote (CommandLineToArgvW rules): double it.
    stripped = a.rstrip('\\')
    return '"' + stripped + '\\' * (2 * (len(a) - len(stripped))) + '"'


def generate_kev_delta_rescan_trigger(
    delta_cves: Iterable[str],
    affected_assets: Iterable[str],
    engagement_dir: str = "./engagement",
    scope_path: str = "./engagement/scope.json",
    script_path: Optional[str] = None,
    posix_script_path: Optional[str] = None,
    run_at: Optional[datetime] = None,
    delay_minutes: int = 15,
    scan_profile: str = "Quick",
    never_auto_touch_assets: Optional[Iterable[str]] = None,
) -> Dict[str, Any]:
    """Build a one-shot -Delta rescan trigger when a KEV delta intersects the inventory.

    ``delta_cves``: CVEs newly added to KEV (intel/kev_delta.py). ``affected_assets``: assets
    where those CVEs intersect the inventory (intel/kev_fastlane.py). When the intersection is
    empty the result has ``triggered: False`` and no definitions. Never-auto-touch assets are
    listed but excluded from ``rescan_assets`` (a person reviews them instead).

    Returns {"schema","triggered","reason","cves","rescan_assets","excluded_assets","run_at",
    "command","definitions": {"task_scheduler_xml","systemd_timer","systemd_service","crontab",
    "launchd_plist"}}. Definitions follow the same low-privilege conventions as the generators
    above and are only generated, never registered.
    """
    cves = sorted({str(c).strip().upper() for c in (delta_cves or []) if str(c).strip()})
    excluded = sorted({str(a).strip() for a in (never_auto_touch_assets or []) if str(a).strip()})
    assets = sorted({str(a).strip() for a in (affected_assets or []) if str(a).strip()} - set(excluded))
    if not cves or not assets:
        if not cves:
            reason = "no KEV delta"
        elif excluded:
            reason = "KEV delta intersects only never-auto-touch assets (manual review)"
        else:
            reason = "KEV delta does not intersect the inventory"
        return {
            "schema": KEV_DELTA_TRIGGER_SCHEMA, "triggered": False, "reason": reason,
            "cves": cves, "rescan_assets": [], "excluded_assets": excluded,
            "run_at": None, "command": None, "definitions": {},
        }

    when = run_at or (datetime.now(timezone.utc) + timedelta(minutes=max(0, int(delay_minutes))))
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    when = when.astimezone(timezone.utc).replace(microsecond=0)
    script_path = script_path or DEFAULT_RUNNER_PATH
    posix_script_path = posix_script_path or DEFAULT_RUNNER_PATH
    win_argv = _kev_rescan_argv(engagement_dir, scope_path, script_path, scan_profile)
    posix_argv = _kev_rescan_argv(engagement_dir, scope_path, posix_script_path, scan_profile)
    win_args = " ".join(_quote_win(a) for a in win_argv)
    posix_cmd = "/usr/bin/pwsh " + " ".join(shlex.quote(a) for a in posix_argv)
    description = html.escape("Axoltek KEV-delta rescan: " + ", ".join(cves[:10])
                              + (" ..." if len(cves) > 10 else ""), quote=True)

    task_xml = f"""<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>{description}</Description>
    <Author>Axoltek Suite</Author>
  </RegistrationInfo>
  <Triggers>
    <TimeTrigger>
      <StartBoundary>{when.strftime('%Y-%m-%dT%H:%M:%S')}Z</StartBoundary>
      <EndBoundary>{(when + timedelta(days=1)).strftime('%Y-%m-%dT%H:%M:%S')}Z</EndBoundary>
      <Enabled>true</Enabled>
    </TimeTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>LeastPrivilege</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>true</RunOnlyIfNetworkAvailable>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <ExecutionTimeLimit>PT2H</ExecutionTimeLimit>
    <DeleteExpiredTaskAfter>P7D</DeleteExpiredTaskAfter>
    <Priority>7</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>powershell.exe</Command>
      <Arguments>{html.escape(win_args, quote=True)}</Arguments>
    </Exec>
  </Actions>
</Task>
"""
    timer_unit = f"""[Unit]
Description=Axoltek KEV-delta rescan (one-shot)

[Timer]
OnCalendar={when.strftime('%Y-%m-%d %H:%M:%S')} UTC
Persistent=true
RemainAfterElapse=false

[Install]
WantedBy=timers.target
"""
    service_unit = f"""[Unit]
Description=Axoltek KEV-delta rescan runner
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
User=axoltek
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=read-only
TimeoutStartSec=7200
ExecStart={posix_cmd}
"""
    crontab = (f"# one-shot: remove after it has run (cron has no year field)\n"
               f"{when.minute} {when.hour} {when.day} {when.month} * "
               f"{posix_cmd} >> /var/log/axoltek-kev-rescan.log 2>&1\n")
    plist_args = "\n".join(f"    <string>{html.escape(a, quote=True)}</string>"
                           for a in ["/usr/local/bin/pwsh"] + posix_argv)
    plist = f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.axoltek.kev-delta-rescan</string>
  <key>ProgramArguments</key>
  <array>
{plist_args}
  </array>
  <key>StartCalendarInterval</key>
  <dict>
    <key>Month</key>
    <integer>{when.month}</integer>
    <key>Day</key>
    <integer>{when.day}</integer>
    <key>Hour</key>
    <integer>{when.hour}</integer>
    <key>Minute</key>
    <integer>{when.minute}</integer>
  </dict>
  <key>StandardOutPath</key>
  <string>/var/log/axoltek-kev-rescan.log</string>
  <key>StandardErrorPath</key>
  <string>/var/log/axoltek-kev-rescan.err</string>
</dict>
</plist>
"""
    return {
        "schema": KEV_DELTA_TRIGGER_SCHEMA,
        "triggered": True,
        "reason": f"{len(cves)} new KEV CVE(s) intersect {len(assets)} inventory asset(s)",
        "cves": cves,
        "rescan_assets": assets,
        "excluded_assets": excluded,
        "run_at": when.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "command": {"windows": ["powershell.exe"] + win_argv, "posix": ["/usr/bin/pwsh"] + posix_argv},
        "definitions": {
            "task_scheduler_xml": task_xml,
            "systemd_timer": timer_unit,
            "systemd_service": service_unit,
            "crontab": crontab,
            "launchd_plist": plist,
        },
        "note": ("Generated definitions only; an operator registers them. The rescan runs the "
                 "guarded runner, so Tier 2/3 tasks still need approvals. rescan_assets and "
                 "excluded_assets are advisory: run-engagement.ps1 has no host filter, so the "
                 "-Delta rescan covers the whole scope file; keep never-auto-touch hosts out of "
                 "scope (or in its exclusions) before registering."),
    }

