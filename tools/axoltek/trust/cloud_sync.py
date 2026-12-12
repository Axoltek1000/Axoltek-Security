# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Axoltek Trust Boundary: Cloud-Sync Detection and Fail-Closed Blocking.

Design notes:
  - Client engagement evidence, scans, credentials, and mask maps must NEVER
    replicate to external personal or enterprise cloud sync services (OneDrive,
    Dropbox, Google Drive, iCloud, Box, pCloud).
  - Hard fail-closed execution block unless explicitly overridden with a
    recorded, auditable justification.
"""

from __future__ import annotations

import os
import pathlib
from pathlib import Path
from typing import Optional, Tuple, Union

# Single source of truth for cloud-sync detection (the GUI wraps detect_cloud_provider and the
# PowerShell helper tools/runner/CloudSync.ps1 mirrors this list: keep the two in step).
# A path segment matches a marker exactly, or as "<marker> - <org>" / "<marker>-<org>"
# (OneDrive for Business "OneDrive - Contoso", macOS CloudStorage "OneDrive-Personal").
CLOUD_SYNC_MARKERS = {
    "onedrive": "OneDrive",
    "dropbox": "Dropbox",
    "google drive": "Google Drive",
    "googledrive": "Google Drive",
    "icloud drive": "iCloud Drive",
    "iclouddrive": "iCloud Drive",
    "mobile documents": "iCloud Drive",
    "box sync": "Box",
    "pcloud": "pCloud",
    "pcloud drive": "pCloud",
    "owncloud": "ownCloud",
    "nextcloud": "Nextcloud",
    "synologydrive": "Synology Drive",
    "synology drive": "Synology Drive",
}
# Provider names used in macOS ~/Library/CloudStorage/<Provider>-<account> folders.
_CLOUDSTORAGE_PREFIXES = {
    "onedrive": "OneDrive", "googledrive": "Google Drive", "dropbox": "Dropbox", "box": "Box",
    "icloud": "iCloud Drive", "pcloud": "pCloud", "synologydrive": "Synology Drive",
}
_ENV_ROOTS = (("OneDrive", "OneDrive"), ("OneDriveCommercial", "OneDrive"), ("OneDriveConsumer", "OneDrive"),
              ("Dropbox", "Dropbox"))


class CloudSyncSecurityViolation(RuntimeError):
    """Raised when an engagement path resides within an unapproved cloud-synced directory."""
    pass


def _norm(path: Union[str, Path]) -> str:
    try:
        return os.path.normcase(os.path.abspath(str(path)))
    except Exception:
        return str(path).lower()


def _under(norm: str, root: str) -> bool:
    try:
        r = os.path.normcase(os.path.abspath(root))
        return os.path.commonpath([norm, r]) == r
    except (ValueError, OSError, TypeError):
        return False


def detect_cloud_provider(path: Union[str, Path]) -> Optional[str]:
    """Detect if the given path resides inside a known cloud sync folder.

    Returns the provider name (e.g. 'OneDrive', 'Dropbox') or None. Best effort and fail-safe in the
    direction of "synced": a folder literally named like a sync client is treated as synced.
    """
    if not path:
        return None
    norm = _norm(path)

    # 1. Sync-client roots published in the environment (OneDrive Known Folder Move sets %OneDrive%).
    for var, name in _ENV_ROOTS:
        root = os.environ.get(var)
        if root and _under(norm, root):
            return name

    pure = pathlib.PurePath(norm)
    parts = [p.lower() for p in pure.parts]

    # 2. Box Drive's default is a "Box" folder directly in the user's home (a bare "box" folder anywhere
    #    else, e.g. C:/tools/box-cli, is not a sync client).
    home = os.path.expanduser("~")
    if home and home != "~" and _under(norm, os.path.join(home, "Box")):
        return "Box"

    # 3. Google Drive for desktop mounts a virtual drive (e.g. G:) whose first folder is "My Drive".
    if pure.drive and len(parts) >= 2 and parts[1] in ("my drive", "shared drives"):
        return "Google Drive"

    # 4. macOS File Provider folders: ~/Library/CloudStorage/<Provider>-<account>.
    for i, part in enumerate(parts[:-1]):
        if part == "cloudstorage" and i > 0 and parts[i - 1] == "library":
            nxt = parts[i + 1]
            for prefix, name in _CLOUDSTORAGE_PREFIXES.items():
                if nxt == prefix or nxt.startswith(prefix + "-"):
                    return name
            return "Cloud storage"

    # 5. Folder-name markers.
    for part in parts:
        for marker_key, provider_name in CLOUD_SYNC_MARKERS.items():
            if part == marker_key or part.startswith(marker_key + " -") or part.startswith(marker_key + "-"):
                return provider_name

    return None


def is_cloud_synced(path: Union[str, Path]) -> bool:
    """Return True if path is inside a cloud-synced folder."""
    return detect_cloud_provider(path) is not None


def assert_no_cloud_sync(
    path: Union[str, Path],
    allow_override: bool = False,
    override_reason: Optional[str] = None
) -> Tuple[bool, Optional[str]]:
    """Assert that a path is not cloud-synced.

    Parameters:
        path: Path to check (repo root or engagement directory).
        allow_override: If True, bypass the hard block if a valid justification is provided.
        override_reason: Justification string (required if allow_override is True).

    Returns:
        (is_allowed: bool, message: Optional[str])

    Raises:
        CloudSyncSecurityViolation: If path is cloud-synced and override is not granted or invalid.
    """
    provider = detect_cloud_provider(path)
    if not provider:
        return True, None

    if allow_override:
        clean_reason = (override_reason or "").strip()
        if len(clean_reason) < 10:
            raise CloudSyncSecurityViolation(
                f"Cloud sync override rejected: path '{path}' is inside a {provider} folder, "
                f"and override reason is too brief (minimum 10 characters required for audit trail)."
            )
        warning_msg = (
            f"WARNING (SECURITY AUDIT): Running inside {provider} folder with explicit override. "
            f"Reason recorded: '{clean_reason}'."
        )
        return True, warning_msg

    raise CloudSyncSecurityViolation(
        f"SECURITY BLOCKED: Path '{path}' is inside a {provider} folder. "
        f"Writing client assessment data to a cloud-synced directory is prohibited by default (DOM-15). "
        f"Move the engagement folder to a local non-synced drive or provide an explicit override reason."
    )

