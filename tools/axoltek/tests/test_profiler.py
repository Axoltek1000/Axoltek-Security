# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
import pytest
from axoltek.bootstrap.profiler import (
    parse_nvidia_smi_output,
    parse_rocm_smi_output,
    parse_system_profiler_output,
    parse_linux_meminfo,
    parse_win32_videocontroller,
    compute_hardware_tier,
    profile_system,
    GpuDevice,
)

def test_parse_nvidia_smi():
    fixture = """
NVIDIA GeForce RTX 4090, 24576
NVIDIA RTX A6000, 49152
"""
    gpus = parse_nvidia_smi_output(fixture)
    assert len(gpus) == 2
    assert gpus[0].name == "NVIDIA GeForce RTX 4090"
    assert gpus[0].vendor == "NVIDIA"
    assert gpus[0].vram_gb == 24.0
    assert gpus[1].vram_gb == 48.0

def test_parse_rocm_smi():
    fixture = """
======================= ROCm System Management Interface =======================
================================= VRAM Total ==================================
GPU[0]          : Card series:           AMD Radeon RX 7900 XTX
GPU[0]          : VRAM Total Memory (MB): 24576
"""
    gpus = parse_rocm_smi_output(fixture)
    assert len(gpus) == 1
    assert "7900" in gpus[0].name
    assert gpus[0].vram_gb == 24.0

def test_parse_system_profiler_apple_silicon():
    fixture = """
Graphics/Displays:

    Apple M3 Max:

      Chipset Model: Apple M3 Max
      Type: GPU
      Bus: Built-In
      Total Number of Cores: 40
      Vendor: Apple (0x106b)
      Metal Support: Metal 3
"""
    gpus = parse_system_profiler_output(fixture)
    assert len(gpus) == 1
    assert gpus[0].name == "Apple M3 Max"
    assert gpus[0].unified_memory is True

def test_parse_linux_meminfo():
    fixture = """
MemTotal:       32649840 kB
MemFree:         4123560 kB
MemAvailable:   24810220 kB
Buffers:          456120 kB
Cached:          8941230 kB
"""
    res = parse_linux_meminfo(fixture)
    assert res["total_gb"] == 31.1
    assert res["available_gb"] == 23.7

def test_parse_win32_videocontroller():
    fixture = """
"Name","AdapterRAM"
"NVIDIA GeForce RTX 5060 Laptop GPU","4294967296"
"Intel(R) UHD Graphics","1073741824"
"""
    gpus = parse_win32_videocontroller(fixture)
    assert len(gpus) == 2
    assert gpus[0].vram_gb == 8.0  # Modern heuristic override for 32-bit overflow
    assert gpus[1].vram_gb == 1.0

def test_compute_hardware_tier():
    # Dedicated 8GB GPU
    gpus = [GpuDevice(name="RTX 4060", vendor="NVIDIA", vram_gb=8.0)]
    assert compute_hardware_tier(gpus, 16.0) == "TIER_A_DEDICATED_GPU"

    # Apple Silicon with 36GB RAM
    apple_gpus = [GpuDevice(name="M3 Pro", vendor="Apple", vram_gb=0.0, unified_memory=True)]
    assert compute_hardware_tier(apple_gpus, 36.0) == "TIER_A_DEDICATED_GPU"

    # CPU with 32GB RAM
    assert compute_hardware_tier([], 32.0) == "TIER_B_HIGH_RAM_CPU"

    # CPU with 8GB RAM
    assert compute_hardware_tier([], 8.0) == "TIER_C_LOW_RAM_CPU"

def test_live_profiling_smoke():
    prof = profile_system()
    assert prof.os_name in ("Windows", "Linux", "Darwin")
    assert prof.cpu_logical_cores >= 1
    assert prof.ram_total_gb > 0.0
    assert prof.disk_free_gb >= 0.0

