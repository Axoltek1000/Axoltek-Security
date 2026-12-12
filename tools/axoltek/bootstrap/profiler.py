# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""
Axoltek Hardware Profiler (Wave B 5-Tier Multi-GPU & Cluster Edition)
=====================================================================
Cross-platform system hardware and GPU profiling for Windows, Linux, and macOS.
Profiles CPU, RAM, multi-GPU summed VRAM, Apple Silicon Unified Memory, and optional
on-prem OpenAI-compatible inference clusters (vLLM / SGLang / llama.cpp) to classify
hardware into 5 enterprise local model tiers (3B -> 671B MoE) while preserving legacy
``hardware_tier`` compatibility.
"""

from __future__ import annotations

import os
import platform
import re
import shutil
import subprocess
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

from axoltek.llm.openai_compat import (
    probe_openai_compat_cluster,
    validate_onprem_endpoint,
)

TIER_0_EDGE_CPU = "TIER_0_EDGE_CPU"
TIER_1_WORKSTATION_GPU = "TIER_1_WORKSTATION_GPU"
TIER_2_HEAVY_WORKSTATION = "TIER_2_HEAVY_WORKSTATION"
TIER_3_ENTERPRISE_SERVER = "TIER_3_ENTERPRISE_SERVER"
TIER_4_FORTUNE500_CLUSTER = "TIER_4_FORTUNE500_CLUSTER"

MODEL_TIERS: Dict[int, Dict[str, Any]] = {
    0: {
        "tier": 0,
        "id": TIER_0_EDGE_CPU,
        "min_vram_gb": 0.0,
        "max_vram_gb": 12.0,
        "param_band": "3B-8B",
    },
    1: {
        "tier": 1,
        "id": TIER_1_WORKSTATION_GPU,
        "min_vram_gb": 12.0,
        "max_vram_gb": 36.0,
        "param_band": "14B-32B",
    },
    2: {
        "tier": 2,
        "id": TIER_2_HEAVY_WORKSTATION,
        "min_vram_gb": 36.0,
        "max_vram_gb": 110.0,
        "param_band": "70B-72B",
    },
    3: {
        "tier": 3,
        "id": TIER_3_ENTERPRISE_SERVER,
        "min_vram_gb": 110.0,
        "max_vram_gb": 400.0,
        "param_band": "111B-235B",
    },
    4: {
        "tier": 4,
        "id": TIER_4_FORTUNE500_CLUSTER,
        "min_vram_gb": 400.0,
        "max_vram_gb": None,
        "param_band": "400B-671B",
    },
}

APPLE_UNIFIED_USABLE_RATIO = 0.75


@dataclass
class GpuDevice:
    name: str
    vendor: str
    vram_gb: float
    unified_memory: bool = False


def compute_vram_summary(
    gpus: List[GpuDevice],
    ram_total_gb: float,
    *,
    os_name: str = "",
    arch: str = "",
) -> Dict[str, Any]:
    """Compute multi-GPU summed VRAM, max single-GPU VRAM, and usable Apple Unified Memory."""
    gpu_list = list(gpus or [])
    dedicated_vrams = [max(0.0, float(g.vram_gb)) for g in gpu_list if not g.unified_memory]
    total_vram_gb = round(sum(dedicated_vrams), 1)
    max_single_vram_gb = round(max(dedicated_vrams, default=0.0), 1)

    has_unified = any(g.unified_memory for g in gpu_list)
    if not has_unified and not gpu_list:
        if os_name.strip().lower() == "darwin" and arch.strip().lower() in ("arm64", "aarch64"):
            has_unified = True

    unified_memory_gb = 0.0
    if has_unified:
        explicit_unified = round(
            sum(max(0.0, float(g.vram_gb)) for g in gpu_list if g.unified_memory),
            1,
        )
        computed_unified = round(max(0.0, float(ram_total_gb)) * APPLE_UNIFIED_USABLE_RATIO, 1)
        unified_memory_gb = explicit_unified if explicit_unified > 0.0 else computed_unified

    effective_vram_gb = round(max(total_vram_gb, unified_memory_gb), 1)
    return {
        "gpu_count": len(gpu_list),
        "total_vram_gb": total_vram_gb,
        "max_single_vram_gb": max_single_vram_gb,
        "unified_memory_gb": unified_memory_gb,
        "effective_vram_gb": effective_vram_gb,
    }


def compute_hardware_tier(gpus: List[GpuDevice], ram_total_gb: float) -> str:
    """Legacy 3-tier hardware classifier preserved for backward compatibility."""
    max_vram = max([g.vram_gb for g in gpus], default=0.0)
    apple_unified = any(g.unified_memory for g in gpus)

    if max_vram >= 6.0 or (apple_unified and ram_total_gb >= 16.0):
        return "TIER_A_DEDICATED_GPU"
    elif ram_total_gb >= 24.0:
        return "TIER_B_HIGH_RAM_CPU"
    else:
        return "TIER_C_LOW_RAM_CPU"


def compute_model_tier(
    gpus: List[GpuDevice],
    ram_total_gb: float,
    *,
    cluster_verified: bool = False,
    os_name: str = "",
    arch: str = "",
) -> Tuple[int, str]:
    """Classify hardware into the 5 Wave B open-weight model tiers (0..4)."""
    if cluster_verified:
        return 4, TIER_4_FORTUNE500_CLUSTER

    summary = compute_vram_summary(gpus, ram_total_gb, os_name=os_name, arch=arch)
    eff = summary["effective_vram_gb"]

    if eff >= 400.0:
        return 4, TIER_4_FORTUNE500_CLUSTER
    if eff >= 110.0:
        return 3, TIER_3_ENTERPRISE_SERVER
    if eff >= 36.0:
        return 2, TIER_2_HEAVY_WORKSTATION
    if eff >= 12.0:
        return 1, TIER_1_WORKSTATION_GPU
    return 0, TIER_0_EDGE_CPU


@dataclass
class HardwareProfile:
    os_name: str
    cpu_model: str
    cpu_logical_cores: int
    cpu_physical_cores: int
    ram_total_gb: float
    ram_available_gb: float
    disk_free_gb: float
    gpus: List[GpuDevice] = field(default_factory=list)
    hardware_tier: Optional[str] = None
    gpu_count: Optional[int] = None
    total_vram_gb: Optional[float] = None
    max_single_vram_gb: Optional[float] = None
    unified_memory_gb: Optional[float] = None
    effective_vram_gb: Optional[float] = None
    model_tier: Optional[int] = None
    model_tier_id: Optional[str] = None
    cluster_verified: bool = False
    cluster_endpoint: Optional[str] = None

    def __post_init__(self) -> None:
        summary = compute_vram_summary(self.gpus, self.ram_total_gb, os_name=self.os_name)
        if self.hardware_tier is None:
            self.hardware_tier = compute_hardware_tier(self.gpus, self.ram_total_gb)
        if self.gpu_count is None:
            self.gpu_count = summary["gpu_count"]
        if self.total_vram_gb is None:
            self.total_vram_gb = summary["total_vram_gb"]
        if self.max_single_vram_gb is None:
            self.max_single_vram_gb = summary["max_single_vram_gb"]
        if self.unified_memory_gb is None:
            self.unified_memory_gb = summary["unified_memory_gb"]
        if self.effective_vram_gb is None:
            self.effective_vram_gb = round(max(float(self.total_vram_gb), float(self.unified_memory_gb)), 1)

        if self.model_tier is None and self.model_tier_id is None:
            if self.cluster_verified or float(self.effective_vram_gb) >= 400.0:
                self.model_tier, self.model_tier_id = 4, TIER_4_FORTUNE500_CLUSTER
            elif float(self.effective_vram_gb) >= 110.0:
                self.model_tier, self.model_tier_id = 3, TIER_3_ENTERPRISE_SERVER
            elif float(self.effective_vram_gb) >= 36.0:
                self.model_tier, self.model_tier_id = 2, TIER_2_HEAVY_WORKSTATION
            elif float(self.effective_vram_gb) >= 12.0:
                self.model_tier, self.model_tier_id = 1, TIER_1_WORKSTATION_GPU
            else:
                self.model_tier, self.model_tier_id = 0, TIER_0_EDGE_CPU
        elif self.model_tier is not None and self.model_tier_id is None:
            clamped = max(0, min(4, int(self.model_tier)))
            self.model_tier = clamped
            self.model_tier_id = MODEL_TIERS[clamped]["id"]
        elif self.model_tier is None and self.model_tier_id is not None:
            matched = next((t for t, info in MODEL_TIERS.items() if info["id"] == self.model_tier_id), 0)
            self.model_tier = matched

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["gpus"] = [asdict(g) for g in self.gpus]
        return d


# ---------------------------------------------------------------------------
# Deterministic Output Parsers (Tested against recorded fixtures)
# ---------------------------------------------------------------------------

def parse_nvidia_smi_output(csv_text: str) -> List[GpuDevice]:
    """Parse output from ``nvidia-smi --query-gpu=name,memory.total --format=csv,noheader,nounits``."""
    gpus: List[GpuDevice] = []
    for line in csv_text.strip().splitlines():
        line = line.strip()
        if not line:
            continue
        parts = [p.strip() for p in line.split(",")]
        if len(parts) >= 2:
            name = parts[0]
            try:
                vram_mb = float(parts[1])
                vram_gb = round(vram_mb / 1024.0, 1)
            except ValueError:
                vram_gb = 0.0
            gpus.append(GpuDevice(name=name, vendor="NVIDIA", vram_gb=vram_gb, unified_memory=False))
    return gpus


#: Binary multipliers to bytes for the units rocm-smi prints ("(B)" in current releases, "(MB)" in old ones).
_ROCM_UNIT_BYTES: Dict[str, float] = {
    "B": 1.0,
    "BYTES": 1.0,
    "KB": 1024.0,
    "KIB": 1024.0,
    "MB": 1024.0 ** 2,
    "MIB": 1024.0 ** 2,
    "GB": 1024.0 ** 3,
    "GIB": 1024.0 ** 3,
}
_ROCM_VRAM_TOTAL_RE = re.compile(
    r"VRAM\s+Total\s+Memory\s*(?:\(\s*(?P<unit1>[KMG]?i?B|bytes)\s*\))?\s*:\s*"
    r"(?P<val>\d+(?:\.\d+)?)\s*(?P<unit2>[KMG]?i?B|bytes)?\b",
    re.IGNORECASE,
)
_ROCM_NAME_KEYS = ("card series", "device name", "card model name", "marketing name")
_ROCM_UNITLESS_BYTES_THRESHOLD = 10_000_000  # a bare number above this is bytes; at or below it, legacy MB


def _rocm_vram_gb(value: float, unit: Optional[str]) -> float:
    """Convert a rocm-smi VRAM total to GiB. A bare value with no unit is bytes when large, else legacy MB."""
    if unit:
        factor = _ROCM_UNIT_BYTES.get(unit.strip().upper())
        if factor is None:
            return 0.0
    else:
        factor = 1.0 if value > _ROCM_UNITLESS_BYTES_THRESHOLD else 1024.0 ** 2
    return round(value * factor / (1024.0 ** 3), 1)


def parse_rocm_smi_json(text: str) -> List[GpuDevice]:
    """Parse ``rocm-smi --showproductname --showmeminfo vram --json`` (``{"card0": {...}, ...}``)."""
    import json as _json
    try:
        doc = _json.loads(text)
    except (ValueError, TypeError):
        return []
    if not isinstance(doc, dict):
        return []
    gpus: List[GpuDevice] = []

    def _card_index(key: str) -> int:
        m = re.search(r"(\d+)$", key)
        return int(m.group(1)) if m else 0

    for key in sorted((k for k in doc if re.fullmatch(r"card\d+", str(k), re.IGNORECASE)), key=_card_index):
        card = doc.get(key)
        if not isinstance(card, dict):
            continue
        name = "AMD Radeon Graphics"
        vram_gb = 0.0
        for field_name, raw_val in card.items():
            fname = str(field_name).strip()
            lower = fname.lower()
            if lower in _ROCM_NAME_KEYS and str(raw_val).strip() and name == "AMD Radeon Graphics":
                name = str(raw_val).strip()
            m = _ROCM_VRAM_TOTAL_RE.search(f"{fname}: {raw_val}")
            if m:
                vram_gb = _rocm_vram_gb(float(m.group("val")), m.group("unit1") or m.group("unit2"))
        gpus.append(GpuDevice(name=name, vendor="AMD", vram_gb=vram_gb, unified_memory=False))
    return gpus


def parse_rocm_smi_output(text: str) -> List[GpuDevice]:
    """Parse AMD ``rocm-smi`` text (or ``--json``) output for single- or multi-GPU card names and VRAM.

    Handles the unit printed in the label, e.g. ``VRAM Total Memory (B): 25753026560`` (current rocm-smi),
    ``(KB)``, ``(MB)``, ``(GB)``, or a trailing unit (``24576 MB``, ``25753026560 bytes``).
    """
    stripped = (text or "").lstrip()
    if stripped.startswith("{"):
        return parse_rocm_smi_json(stripped)

    by_idx: Dict[str, Dict[str, Any]] = {}
    order: List[str] = []

    for line in text.splitlines():
        idx_match = re.match(r"\s*(GPU\[\d+\])\s*:\s*(.*)", line)
        gpu_key = idx_match.group(1) if idx_match else "GPU[0]"
        rest = idx_match.group(2) if idx_match else line

        label = rest.split(":", 1)[0].strip().lower() if ":" in rest else ""
        if label in _ROCM_NAME_KEYS:
            if gpu_key not in by_idx:
                by_idx[gpu_key] = {"name": "AMD Radeon Graphics", "vram_gb": 0.0}
                order.append(gpu_key)
            val = rest.split(":", 1)[1].strip()
            if val and by_idx[gpu_key]["name"] == "AMD Radeon Graphics":
                by_idx[gpu_key]["name"] = val

        m = _ROCM_VRAM_TOTAL_RE.search(rest)
        if m:
            if gpu_key not in by_idx:
                by_idx[gpu_key] = {"name": "AMD Radeon Graphics", "vram_gb": 0.0}
                order.append(gpu_key)
            by_idx[gpu_key]["vram_gb"] = _rocm_vram_gb(float(m.group("val")), m.group("unit1") or m.group("unit2"))

    if not order:
        return []
    return [
        GpuDevice(
            name=str(by_idx[k]["name"] or "AMD Radeon Graphics"),
            vendor="AMD",
            vram_gb=float(by_idx[k]["vram_gb"]),
            unified_memory=False,
        )
        for k in order
    ]


def parse_system_profiler_output(text: str) -> List[GpuDevice]:
    """Parse macOS ``system_profiler SPDisplaysDataType`` output."""
    gpus: List[GpuDevice] = []
    current_chip: Optional[str] = None
    vram_gb = 0.0
    is_unified = False

    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("Chipset Model:"):
            if current_chip:
                gpus.append(GpuDevice(name=current_chip, vendor="Apple", vram_gb=vram_gb, unified_memory=is_unified))
            current_chip = stripped.split(":", 1)[1].strip()
            is_unified = "Apple" in current_chip or current_chip.startswith("M")
            vram_gb = 0.0
        elif "VRAM (Total):" in stripped:
            val_part = stripped.split(":", 1)[1].strip()
            m = re.search(r"(\d+)\s*(MB|GB)", val_part, re.IGNORECASE)
            if m:
                num, unit = float(m.group(1)), m.group(2).upper()
                vram_gb = num if unit == "GB" else round(num / 1024.0, 1)

    if current_chip:
        gpus.append(GpuDevice(name=current_chip, vendor="Apple", vram_gb=vram_gb, unified_memory=is_unified))
    return gpus


def parse_linux_meminfo(text: str) -> Dict[str, float]:
    """Parse ``/proc/meminfo`` to extract MemTotal and MemAvailable in GiB."""
    total_kb = 0.0
    avail_kb = 0.0
    for line in text.splitlines():
        if line.startswith("MemTotal:"):
            parts = line.split()
            if len(parts) >= 2:
                total_kb = float(parts[1])
        elif line.startswith("MemAvailable:"):
            parts = line.split()
            if len(parts) >= 2:
                avail_kb = float(parts[1])
    return {
        "total_gb": round(total_kb / (1024.0 * 1024.0), 1),
        "available_gb": round(avail_kb / (1024.0 * 1024.0), 1),
    }


def parse_win32_videocontroller(wmic_csv: str) -> List[GpuDevice]:
    """Parse WMI Win32_VideoController CSV output (Name, AdapterRAM)."""
    import csv
    import io
    gpus: List[GpuDevice] = []
    lines = [line.strip() for line in wmic_csv.strip().splitlines() if line.strip()]
    if len(lines) < 2:
        return gpus
    reader = csv.reader(io.StringIO(wmic_csv.strip()))
    try:
        header = [h.strip().lower() for h in next(reader)]
    except StopIteration:
        return gpus
    name_idx = header.index("name") if "name" in header else 0
    ram_idx = header.index("adapterram") if "adapterram" in header else -1

    for parts in reader:
        if len(parts) > name_idx:
            name = parts[name_idx].strip()
            vram_gb = 0.0
            if ram_idx != -1 and len(parts) > ram_idx:
                try:
                    bytes_val = float(parts[ram_idx].strip())
                    if 0 < bytes_val < 4294967295:
                        vram_gb = round(bytes_val / (1024.0**3), 1)
                except ValueError:
                    pass
            # Standard heuristic for modern discrete cards with 32-bit WMI overflow
            if vram_gb <= 4.0 and re.search(r"3060|3070|4060|4070|5060|Radeon RX 7", name, re.IGNORECASE):
                vram_gb = 8.0
            vendor = "NVIDIA" if "NVIDIA" in name else ("AMD" if "AMD" in name or "Radeon" in name else "Intel")
            gpus.append(GpuDevice(name=name, vendor=vendor, vram_gb=vram_gb, unified_memory=False))
    return gpus


# ---------------------------------------------------------------------------
# System Probing
# ---------------------------------------------------------------------------

def detect_cpu_info() -> tuple[str, int, int]:
    """Detect CPU model string, logical cores, and physical cores."""
    logical_cores = os.cpu_count() or 1
    physical_cores = max(1, logical_cores // 2)
    cpu_model = platform.processor() or "Unknown CPU"

    system = platform.system().lower()
    if system == "windows":
        try:
            import winreg
            key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"HARDWARE\DESCRIPTION\System\CentralProcessor\0")
            cpu_model, _ = winreg.QueryValueEx(key, "ProcessorNameString")
            winreg.CloseKey(key)
        except Exception:
            pass
    elif system == "darwin":
        try:
            out = subprocess.check_output(
                ["sysctl", "-n", "machdep.cpu.brand_string"],
                text=True,
                errors="replace",
            ).strip()
            if out:
                cpu_model = out
            phys = subprocess.check_output(
                ["sysctl", "-n", "hw.physicalcpu"],
                text=True,
                errors="replace",
            ).strip()
            if phys.isdigit():
                physical_cores = int(phys)
        except Exception:
            pass
    elif system == "linux":
        try:
            with open("/proc/cpuinfo", "r", encoding="utf-8") as f:
                for line in f:
                    if line.startswith("model name"):
                        cpu_model = line.split(":", 1)[1].strip()
                        break
        except Exception:
            pass

    return cpu_model, logical_cores, physical_cores


def detect_ram_gb() -> tuple[float, float]:
    """Return ``(total_ram_gb, available_ram_gb)``."""
    system = platform.system().lower()
    if system == "windows":
        try:
            import ctypes

            class MEMORYSTATUSEX(ctypes.Structure):
                _fields_ = [
                    ("dwLength", ctypes.c_ulong),
                    ("dwMemoryLoad", ctypes.c_ulong),
                    ("ullTotalPhys", ctypes.c_ulonglong),
                    ("ullAvailPhys", ctypes.c_ulonglong),
                    ("ullTotalPageFile", ctypes.c_ulonglong),
                    ("ullAvailPageFile", ctypes.c_ulonglong),
                    ("ullTotalVirtual", ctypes.c_ulonglong),
                    ("ullAvailVirtual", ctypes.c_ulonglong),
                    ("sullAvailExtendedVirtual", ctypes.c_ulonglong),
                ]

            stat = MEMORYSTATUSEX()
            stat.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
            ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat))
            total = round(stat.ullTotalPhys / (1024.0**3), 1)
            avail = round(stat.ullAvailPhys / (1024.0**3), 1)
            return total, avail
        except Exception:
            pass
    elif system == "linux":
        try:
            with open("/proc/meminfo", "r", encoding="utf-8") as f:
                info = parse_linux_meminfo(f.read())
                return info["total_gb"], info["available_gb"]
        except Exception:
            pass
    elif system == "darwin":
        try:
            mem_bytes = int(
                subprocess.check_output(["sysctl", "-n", "hw.memsize"], text=True, errors="replace").strip()
            )
            total = round(mem_bytes / (1024.0**3), 1)
            return total, round(total * 0.7, 1)
        except Exception:
            pass

    return 16.0, 8.0


def detect_gpus() -> List[GpuDevice]:
    """Detect available graphics accelerators and VRAM.

    NVIDIA (``nvidia-smi``) and AMD (``rocm-smi``) devices are COMBINED, so a mixed-vendor host sums the VRAM of
    every discrete GPU. The macOS / Windows fallbacks are only used when neither tool reports a GPU.
    """
    gpus: List[GpuDevice] = []

    # 1. NVIDIA via nvidia-smi
    nvidia_smi = shutil.which("nvidia-smi")
    if nvidia_smi:
        try:
            out = subprocess.check_output(
                [nvidia_smi, "--query-gpu=name,memory.total", "--format=csv,noheader,nounits"],
                text=True,
                errors="replace",
                timeout=5,
                stderr=subprocess.DEVNULL,
            )
            gpus.extend(parse_nvidia_smi_output(out))
        except Exception:
            pass

    # 2. AMD via rocm-smi (JSON first, then the text format of older releases)
    rocm_smi = shutil.which("rocm-smi")
    if rocm_smi:
        amd: List[GpuDevice] = []
        for args in (
            [rocm_smi, "--showproductname", "--showmeminfo", "vram", "--json"],
            [rocm_smi, "--showproductname", "--showmeminfo", "vram"],
        ):
            try:
                out = subprocess.check_output(
                    args,
                    text=True,
                    errors="replace",
                    timeout=5,
                    stderr=subprocess.DEVNULL,
                )
            except Exception:
                continue
            amd = parse_rocm_smi_output(out)
            if amd:
                break
        gpus.extend(amd)

    if gpus:
        return gpus

    # 3. macOS system_profiler (+ arm64 unified memory fallback)
    if platform.system().lower() == "darwin":
        try:
            out = subprocess.check_output(
                ["system_profiler", "SPDisplaysDataType"],
                text=True,
                errors="replace",
                timeout=5,
                stderr=subprocess.DEVNULL,
            )
            parsed = parse_system_profiler_output(out)
            if parsed:
                return parsed
        except Exception:
            pass
        if platform.machine().lower() in ("arm64", "aarch64"):
            return [GpuDevice(name="Apple Silicon Unified GPU", vendor="Apple", vram_gb=0.0, unified_memory=True)]

    # 4. Windows WMI fallback
    if platform.system().lower() == "windows":
        try:
            cmd = [
                "powershell",
                "-NoProfile",
                "-Command",
                "Get-CimInstance Win32_VideoController | Select-Object Name, AdapterRAM | ConvertTo-Csv -NoTypeInformation",
            ]
            out = subprocess.check_output(cmd, text=True, errors="replace", timeout=10, stderr=subprocess.DEVNULL)
            parsed = parse_win32_videocontroller(out)
            if parsed:
                return parsed
        except Exception:
            pass

    return gpus


def profile_system(
    target_dir: str = ".",
    cluster_endpoint: Optional[str] = None,
    cluster_verified: bool = False,
    allowlisted_hosts: Optional[Sequence[str]] = None,
    allow_cgnat: bool = False,
) -> HardwareProfile:
    """Produce a comprehensive 5-tier hardware profile.

    ``allow_cgnat`` is only True when the operator opted the cluster's 100.64.0.0/10 address in from the GUI."""
    cpu_model, logical_cores, physical_cores = detect_cpu_info()
    ram_total, ram_avail = detect_ram_gb()
    gpus = detect_gpus()

    # For Apple Silicon with unified memory, allocate ~75% usable unified pool
    for g in gpus:
        if g.unified_memory and g.vram_gb <= 0.0:
            g.vram_gb = round(ram_total * APPLE_UNIFIED_USABLE_RATIO, 1)

    try:
        usage = shutil.disk_usage(target_dir)
        disk_free = round(usage.free / (1024.0**3), 1)
    except Exception:
        disk_free = 10.0

    norm_cluster: Optional[str] = None
    is_cluster_verified = bool(cluster_verified)
    if cluster_endpoint:
        if is_cluster_verified:
            ok, norm_url, _why = validate_onprem_endpoint(
                cluster_endpoint,
                allowlisted_hosts=allowlisted_hosts,
                resolve_dns=False,
                allow_cgnat=allow_cgnat,
            )
            if ok and norm_url:
                norm_cluster = norm_url
            else:
                is_cluster_verified = False
        else:
            probe_res = probe_openai_compat_cluster(
                cluster_endpoint,
                allowlisted_hosts=allowlisted_hosts,
                allow_cgnat=allow_cgnat,
            )
            if probe_res.get("verified"):
                is_cluster_verified = True
                norm_cluster = probe_res.get("endpoint")

    os_name = platform.system()
    arch = platform.machine()
    legacy_tier = compute_hardware_tier(gpus, ram_total)
    summary = compute_vram_summary(gpus, ram_total, os_name=os_name, arch=arch)
    m_tier, m_tier_id = compute_model_tier(
        gpus,
        ram_total,
        cluster_verified=is_cluster_verified,
        os_name=os_name,
        arch=arch,
    )

    return HardwareProfile(
        os_name=os_name,
        cpu_model=cpu_model,
        cpu_logical_cores=logical_cores,
        cpu_physical_cores=physical_cores,
        ram_total_gb=ram_total,
        ram_available_gb=ram_avail,
        disk_free_gb=disk_free,
        gpus=gpus,
        hardware_tier=legacy_tier,
        gpu_count=summary["gpu_count"],
        total_vram_gb=summary["total_vram_gb"],
        max_single_vram_gb=summary["max_single_vram_gb"],
        unified_memory_gb=summary["unified_memory_gb"],
        effective_vram_gb=summary["effective_vram_gb"],
        model_tier=m_tier,
        model_tier_id=m_tier_id,
        cluster_verified=is_cluster_verified,
        cluster_endpoint=norm_cluster,
    )


if __name__ == "__main__":
    import json
    p = profile_system()
    print(json.dumps(p.to_dict(), indent=2))
