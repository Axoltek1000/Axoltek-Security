# Native installers (roadmap #3)

These build **self-contained installers** so an operator can run the platform **without a developer
setup**. The platform is a tree of Python + PowerShell + data that the GUI orchestrates, so each
installer ships the whole tree plus a Python runtime and a desktop launcher that starts the real
`tools/gui_server.py` (its `REPO_DIR` = parent of `tools/`, which resolves to the install root).

Installers are **per-OS build artifacts**: each must be built on its target OS with that OS's
toolchain. They are produced at release time and are not checked into the repo.

| OS      | Script                 | Toolchain needed                         | Output                         |
|---------|------------------------|------------------------------------------|--------------------------------|
| Windows | `build-windows.ps1`    | Inno Setup 6 (`iscc` on PATH); internet  | `dist\Axoltek-Setup-<ver>.exe` |
| Linux   | `build-deb.sh`         | `dpkg-deb` (Debian/Ubuntu)               | `dist/axoltek_<ver>_all.deb`   |
| macOS   | `build-pkg.sh`         | `pkgbuild` (Xcode CLT)                    | `dist/Axoltek-<ver>.pkg`       |

Shared pieces:
- `axoltek_launcher.py` — the entry point every installer wires its shortcut to. Puts `tools/` on
  `sys.path`, `chdir`s to the app root, and runs `gui_server.main()`.
- `runtime-requirements.txt` — the **runtime** Python deps (GUI + report engine) only; no `pytest`
  or dev-only packages. Keep in sync with `tools/axoltek/requirements.txt`.

## Build commands

```bash
# Windows (PowerShell): bundles the official embeddable Python, verified by SHA-256.
tools\packaging\build-windows.ps1 -PythonVersion <newest 3.13+ patch> -PythonSha256 <sha256-of-its-embed-amd64.zip> `
  -GetPipSha256 <sha256> -SignCommand 'signtool sign /fd sha256 /tr <timestamp-url> /td sha256 /a $f'
# (-AllowUnsigned instead of -SignCommand for a local test build only.) The build writes
# SHA256SUMS-windows.txt and bundled-runtime-windows.json (runtime version for the SBOM).

# Linux (Debian/Ubuntu):
bash tools/packaging/build-deb.sh            # version from ./VERSION or 0.1.0

# macOS:
bash tools/packaging/build-pkg.sh
```

## Runtime model per OS
- **Windows**: a verified **embeddable Python** is bundled inside the installer (zero external
  dependency). Shortcut runs `python\pythonw.exe tools\packaging\axoltek_launcher.py`.
- **Linux/.deb**: depends on system `python3`; the `postinst` creates a per-install venv at
  `/opt/axoltek/venv` and installs the runtime deps. Launcher: `/usr/bin/axoltek-gui`.
- **macOS/.pkg**: depends on a system `python3`; the `postinstall` creates `/usr/local/axoltek/venv`.
  Launcher: `/usr/local/bin/axoltek-gui`.

PowerShell (`pwsh`) and scanning tools (nmap, nuclei, …) are **not** bundled — they are installed
on demand from the GUI's **Security Tools** card (roadmap #4), and the .deb lists them as
`Recommends`. The heavy NVD raw feed is synced post-install via `Update-Utilities.ps1 -UpdateCveFeed`;
only the small intel-cache seed is shipped.

## Signing & notarization (release checklist, not automated here)
- Windows: Authenticode-sign `Axoltek-Setup-<ver>.exe` (`signtool`).
- macOS: sign with a Developer ID, then `productsign` + `notarytool` + staple the `.pkg`.
- Linux: provide a detached GPG signature / an apt repo with a signed `Release`.
