# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""rocm-smi unit parsing (real "(B)" byte output, KB/MB/GB, --json) and mixed-vendor (NVIDIA + AMD) VRAM summing."""

from __future__ import annotations

import json

import pytest

from axoltek.bootstrap import profiler
from axoltek.bootstrap.profiler import HardwareProfile, parse_rocm_smi_json, parse_rocm_smi_output

# Recorded from rocm-smi 6.x: `rocm-smi --showproductname --showmeminfo vram` on a Radeon RX 7900 XTX.
ROCM_TEXT_BYTES = """
============================ ROCm System Management Interface ============================
====================================== Product Info ======================================
GPU[0]		: Card series: 		Navi 31 [Radeon RX 7900 XTX]
GPU[0]		: Card model: 		0x744c
GPU[0]		: Card vendor: 		Advanced Micro Devices, Inc. [AMD/ATI]
GPU[0]		: Card SKU: 		D7070100
==========================================================================================
================================== Memory Usage (Bytes) ==================================
GPU[0]		: VRAM Total Memory (B): 25753026560
GPU[0]		: VRAM Total Used Memory (B): 10731520
==========================================================================================
================================== End of ROCm SMI Log ===================================
"""

# Same card, `--json` output.
ROCM_JSON = json.dumps({
    "card0": {
        "Card series": "Navi 31 [Radeon RX 7900 XTX]",
        "Card model": "0x744c",
        "Card vendor": "Advanced Micro Devices, Inc. [AMD/ATI]",
        "Card SKU": "D7070100",
        "VRAM Total Memory (B)": "25753026560",
        "VRAM Total Used Memory (B)": "10731520",
    },
    "card1": {
        "Card series": "AMD Instinct MI210",
        "VRAM Total Memory (B)": "68702699520",
        "VRAM Total Used Memory (B)": "0",
    },
    "system": {"Driver version": "6.7.0"},
})


def test_real_rocm_byte_output_is_not_misread_as_megabytes():
    gpus = parse_rocm_smi_output(ROCM_TEXT_BYTES)
    assert len(gpus) == 1
    assert gpus[0].name == "Navi 31 [Radeon RX 7900 XTX]"
    assert gpus[0].vendor == "AMD"
    assert gpus[0].vram_gb == 24.0           # 25753026560 B = 23.98 GiB, not 25 million GB


@pytest.mark.parametrize("line,expected_gb", [
    ("GPU[0] : VRAM Total Memory (B): 25753026560", 24.0),
    ("GPU[0] : VRAM Total Memory (KB): 25149440", 24.0),
    ("GPU[0] : VRAM Total Memory (MB): 24576", 24.0),
    ("GPU[0] : VRAM Total Memory (GB): 24", 24.0),
    ("GPU[0] : VRAM Total Memory: 24576 MB", 24.0),
    ("GPU[0] : VRAM Total Memory: 25753026560 bytes", 24.0),
    ("GPU[0] : VRAM Total Memory: 25753026560", 24.0),      # bare large number = bytes
    ("GPU[0] : VRAM Total Memory: 24576", 24.0),            # bare small number = legacy MB
])
def test_rocm_units(line, expected_gb):
    gpus = parse_rocm_smi_output(line)
    assert len(gpus) == 1 and gpus[0].vram_gb == expected_gb


def test_used_memory_line_never_overrides_total():
    gpus = parse_rocm_smi_output("GPU[0] : VRAM Total Memory (B): 25753026560\nGPU[0] : VRAM Total Used Memory (B): 1\n")
    assert gpus[0].vram_gb == 24.0


def test_rocm_json_output_multi_gpu():
    gpus = parse_rocm_smi_json(ROCM_JSON)
    assert [g.name for g in gpus] == ["Navi 31 [Radeon RX 7900 XTX]", "AMD Instinct MI210"]
    assert [g.vram_gb for g in gpus] == [24.0, 64.0]
    assert parse_rocm_smi_output(ROCM_JSON) == gpus          # the text entry point detects JSON too
    assert parse_rocm_smi_json("not json") == [] and parse_rocm_smi_json("[]") == []


def _fake_tools(monkeypatch, outputs):
    """Fake shutil.which / subprocess.check_output for detect_gpus. ``outputs`` maps a tool + flag to text."""
    calls = []

    def which(name):
        return f"/opt/bin/{name}" if any(k.startswith(name) for k in outputs) else None

    def check_output(args, **_kw):
        calls.append(list(args))
        tool = args[0].rsplit("/", 1)[-1]
        key = f"{tool} --json" if "--json" in args else tool
        if key not in outputs:
            raise profiler.subprocess.CalledProcessError(1, args)
        return outputs[key]

    monkeypatch.setattr(profiler.shutil, "which", which)
    monkeypatch.setattr(profiler.subprocess, "check_output", check_output)
    monkeypatch.setattr(profiler.platform, "system", lambda: "Linux")
    return calls


def test_mixed_vendor_host_sums_nvidia_and_amd(monkeypatch):
    calls = _fake_tools(monkeypatch, {
        "nvidia-smi": "NVIDIA RTX 4090, 24564\n",
        "rocm-smi --json": ROCM_JSON,
    })
    gpus = profiler.detect_gpus()
    assert [g.vendor for g in gpus] == ["NVIDIA", "AMD", "AMD"]
    for args in calls:
        assert isinstance(args, list)          # argv lists only, never a shell string
    hw = HardwareProfile(os_name="Linux", cpu_model="x", cpu_logical_cores=8, cpu_physical_cores=4,
                         ram_total_gb=128.0, ram_available_gb=96.0, disk_free_gb=100.0, gpus=gpus)
    assert hw.gpu_count == 3
    assert hw.total_vram_gb == round(24.0 + 24.0 + 64.0, 1)
    assert hw.model_tier == 3


def test_rocm_falls_back_to_text_when_json_is_unsupported(monkeypatch):
    _fake_tools(monkeypatch, {"rocm-smi": ROCM_TEXT_BYTES})
    gpus = profiler.detect_gpus()
    assert len(gpus) == 1 and gpus[0].vram_gb == 24.0 and gpus[0].vendor == "AMD"


def test_nvidia_only_host_is_unchanged(monkeypatch):
    _fake_tools(monkeypatch, {"nvidia-smi": "NVIDIA H100 80GB HBM3, 81920\nNVIDIA H100 80GB HBM3, 81920\n"})
    gpus = profiler.detect_gpus()
    assert [g.vram_gb for g in gpus] == [80.0, 80.0]
