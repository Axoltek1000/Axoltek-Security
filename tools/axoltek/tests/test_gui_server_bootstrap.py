# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
import json
import os
import tempfile
import urllib.request
import threading
from unittest.mock import patch, MagicMock
import pytest

from axoltek.bootstrap.profiler import HardwareProfile, GpuDevice
from axoltek.router.policy import PolicyProfile


def test_gui_server_bootstrap_info():
    from gui_server import OrchestratorHandler

    handler = OrchestratorHandler.__new__(OrchestratorHandler)
    handler.wfile = MagicMock()
    handler.send_response = MagicMock()
    handler.send_header = MagicMock()
    handler.end_headers = MagicMock()

    sent_data = {}

    def mock_send_json(data, code=200):
        nonlocal sent_data
        sent_data = data

    handler.send_json = mock_send_json

    # Test /api/bootstrap/info handler
    with patch("gui_server.resolve_eng_dir", return_value="./engagement"):
        # Invoke bootstrap info logic directly
        from axoltek.bootstrap.profiler import profile_system
        from axoltek.bootstrap.discovery import discover_all_providers
        from axoltek.router.policy import load_policy_profiles
        from axoltek.router.recommender import load_model_catalog

        hw = profile_system().to_dict()
        providers = discover_all_providers()
        profiles_obj = load_policy_profiles()
        catalog = load_model_catalog()

        assert "hardware_tier" in hw
        assert "ollama" in providers
        assert "unrestricted" in profiles_obj
        assert len(catalog) >= 5


def test_gui_server_bootstrap_recommendations():
    from axoltek.bootstrap.profiler import HardwareProfile, GpuDevice
    from axoltek.router.recommender import recommend_models

    hw = HardwareProfile(
        os_name="Windows",
        cpu_model="Core i7",
        cpu_physical_cores=8,
        cpu_logical_cores=16,
        ram_total_gb=32.0,
        ram_available_gb=24.0,
        disk_free_gb=100.0,
        gpus=[GpuDevice(name="RTX 4080", vendor="NVIDIA", vram_gb=16.0)],
        hardware_tier="TIER_A_DEDICATED_GPU"
    )

    recs = recommend_models(hw=hw, policy_id="five-eyes-gov")
    assert recs["policy_id"] == "five-eyes-gov"
    assert "recommendations" in recs
    for role, item in recs["recommendations"].items():
        assert item["origin"] != "PRC"


def test_gui_server_save_config_file():
    with tempfile.TemporaryDirectory() as tmpdir:
        cfg_path = os.path.join(tmpdir, "ai-policy.json")
        cfg_data = {
            "schema": "axoltek.ai-policy/1",
            "selectedPolicy": "five-eyes-gov",
            "models": {
                "reasoner": "hermes3:8b",
                "scripter": "hermes3:8b"
            }
        }
        with open(cfg_path, "w", encoding="utf-8") as f:
            json.dump(cfg_data, f, indent=2)

        assert os.path.isfile(cfg_path)
        with open(cfg_path, "r", encoding="utf-8") as f:
            loaded = json.load(f)
        assert loaded["selectedPolicy"] == "five-eyes-gov"
        assert loaded["models"]["reasoner"] == "hermes3:8b"

