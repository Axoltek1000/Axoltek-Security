# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""
Axoltek Ollama Installer & Model Pull Streamer
==============================================
Provides platform-specific installation instructions and streaming model download
via Ollama's local loopback /api/pull API.
"""

from __future__ import annotations

import json
import os
import platform
import shutil
import urllib.request
import urllib.error
from typing import Dict, Any, Generator, Optional


def get_ollama_install_instruction() -> Dict[str, str]:
    """Return platform-specific official Ollama installation command and URL."""
    system = platform.system().lower()
    if system == "windows":
        return {
            "platform": "windows",
            "command": "winget install Ollama.Ollama",
            "url": "https://ollama.com/download/windows",
            "description": "Install Ollama on Windows using Windows Package Manager (winget) or direct installer."
        }
    elif system == "darwin":
        return {
            "platform": "macos",
            "command": "brew install ollama",
            "url": "https://ollama.com/download/mac",
            "description": "Install Ollama on macOS using Homebrew or direct .dmg download."
        }
    else:
        return {
            "platform": "linux",
            # P3 (CWE-494): never suggest piping a download into a shell. Download, review, then run.
            "command": "curl -fsSLo ollama-install.sh https://ollama.com/install.sh && less ollama-install.sh && sh ollama-install.sh",
            "url": "https://ollama.com/download/linux",
            "description": "Install Ollama on Linux: download the official install script, read it, then run it "
                           "(or use your distribution's package, see the download page)."
        }


def is_ollama_installed() -> bool:
    """Check if the ollama binary is on PATH."""
    return shutil.which("ollama") is not None


def pull_model_stream(
    model_id: str,
    base_url: str = "http://127.0.0.1:11434",
    timeout: float = 300.0,
) -> Generator[Dict[str, Any], None, None]:
    """
    Stream download progress for an Ollama model via /api/pull.
    Yields dictionary updates:
      {
        "status": str,
        "completed": int,
        "total": int,
        "percent": float,
        "done": bool,
        "error": Optional[str]
      }
    """
    url = f"{base_url.rstrip('/')}/api/pull"
    payload = json.dumps({"name": model_id, "stream": True}).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=payload,
        headers={
            "Content-Type": "application/json",
            "User-Agent": "AxoltekPlatform/1.0"
        }
    )

    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            for line in resp:
                line_str = line.decode("utf-8").strip()
                if not line_str:
                    continue
                try:
                    data = json.loads(line_str)
                except json.JSONDecodeError:
                    continue

                if "error" in data:
                    yield {
                        "status": "error",
                        "completed": 0,
                        "total": 0,
                        "percent": 0.0,
                        "done": True,
                        "error": data["error"]
                    }
                    return

                status_str = data.get("status", "downloading")
                completed = int(data.get("completed", 0))
                total = int(data.get("total", 0))
                percent = round((completed / total) * 100.0, 1) if total > 0 else 0.0
                is_done = status_str == "success"

                yield {
                    "status": status_str,
                    "completed": completed,
                    "total": total,
                    "percent": percent,
                    "done": is_done,
                    "error": None
                }
                if is_done:
                    return

    except urllib.error.URLError as e:
        yield {
            "status": "error",
            "completed": 0,
            "total": 0,
            "percent": 0.0,
            "done": True,
            "error": f"Failed to connect to Ollama at {base_url}: {e}"
        }
    except Exception as e:
        yield {
            "status": "error",
            "completed": 0,
            "total": 0,
            "percent": 0.0,
            "done": True,
            "error": f"Ollama model pull failed: {e}"
        }

