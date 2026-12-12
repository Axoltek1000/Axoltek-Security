# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Unit tests for axoltek.trust.cloud_sync (Provider detection & Fail-Closed Blocking)."""

import pytest
from pathlib import Path

from axoltek.trust.cloud_sync import (
    detect_cloud_provider,
    is_cloud_synced,
    assert_no_cloud_sync,
    CloudSyncSecurityViolation,
)


def test_detect_cloud_provider_standard_paths():
    assert detect_cloud_provider("C:/Users/Auditor/OneDrive/Projects/Security") == "OneDrive"
    assert detect_cloud_provider("C:/Users/Auditor/Dropbox/client-eng") == "Dropbox"
    assert detect_cloud_provider("/home/user/Google Drive/assessments") == "Google Drive"
    assert detect_cloud_provider("/Users/auditor/Library/Mobile Documents/docs") == "iCloud Drive"
    assert detect_cloud_provider("D:/LocalData/Engagements/client-01") is None


def test_is_cloud_synced_boolean():
    assert is_cloud_synced("C:/data/Box Sync/eng") is True
    assert is_cloud_synced("C:/local_tools/axoltek") is False


def test_assert_no_cloud_sync_safe_path():
    allowed, msg = assert_no_cloud_sync("C:/SecureLocalDrive/Engagements")
    assert allowed is True
    assert msg is None


def test_assert_no_cloud_sync_blocks_by_default():
    with pytest.raises(CloudSyncSecurityViolation, match="SECURITY BLOCKED.*OneDrive"):
        assert_no_cloud_sync("C:/Users/Alice/OneDrive/client-scope")


def test_assert_no_cloud_sync_override_with_valid_reason():
    path = "C:/Users/Alice/Dropbox/lab-testing"
    allowed, warning = assert_no_cloud_sync(
        path,
        allow_override=True,
        override_reason="Isolated lab airgapped test with no client data"
    )
    assert allowed is True
    assert "WARNING" in warning
    assert "Dropbox" in warning


def test_assert_no_cloud_sync_override_rejects_insufficient_reason():
    path = "C:/Users/Alice/Dropbox/lab-testing"
    with pytest.raises(CloudSyncSecurityViolation, match="too brief"):
        assert_no_cloud_sync(
            path,
            allow_override=True,
            override_reason="testing"  # Under 10 chars
        )

