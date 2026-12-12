# Install

Two things get "installed": the **playbook skills** (into Claude Code) and the
**assessment tools** (onto the operator's machine). You can use either without the
other, but together they're the full experience.

## Normal use: the installer and the app

Install Axoltek with its installer, or double-click `easy-gui.bat` (Windows) or start `./easy-gui.sh` (macOS, Linux) in the Axoltek folder. In the app, the **Security Tools** card installs scanning tools with **Install** and shows the steps for each tool under its **i** button, and step 5 of the credentialed wizard downloads the vulnerability data. The sections marked Advanced below are for installing and checking from a console.

The war room, the nine warning checks and Axoltek's own safety check need nothing extra: they are part of the app
(**Defence console** tab). The optional **AI helper** needs a local model server (Ollama) and a model; the app's
**AI helper** card shows the model size that suits this computer and your AI policy, and installs it with your
confirmation. Without a model, everything still works with the built-in plain-language text. A phone or tablet joins
the war room over the same local network through the alert service (see [Alert service and phone approvals](docs/GUIDE.md#alert-service-and-phone-approvals) in the
full guide); no app is installed on the phone.

## Advanced: Prerequisites <!-- advanced -->

- **Claude Code** (CLI, desktop, or IDE) to use the skills.
- **Windows PowerShell 5.1+** (7+ recommended) — the scripts' primary shell.
  Linux/macOS operators can use the `.sh` equivalents (need `jq`). If Windows says
  "running scripts is disabled on this system", run
  `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` once (or start a script with
  `powershell -ExecutionPolicy Bypass -File <script>`), and `Unblock-File` the
  scripts if the repository came from a downloaded ZIP.
- **Python 3.11+** (tested on 3.11, 3.12 and 3.13) for the Web GUI (`easy-gui`) and the report
  engine. The GUI launcher starts on Python 3.8+, but the report engine is not tested below
  3.11. On Windows, install it from
  python.org or `winget install Python.Python.3.12`; the Microsoft Store `python`
  alias stub is not enough.
- A **package manager** for auto-installing tools: winget (Win11), scoop, or
  chocolatey; pip/git for some tools.
- **Python packages** for the report engine and the GUI's trust/intel panels (jinja2,
  jsonschema, cryptography; hash-locked). Install them once, ideally in a virtual environment:

  ```powershell
  py -3.12 -m venv .venv            # optional; macOS/Linux: python3 -m venv .venv
  .venv\Scripts\Activate.ps1        # macOS/Linux: source .venv/bin/activate
  python -m pip install --require-hashes -r tools/axoltek/requirements.txt
  ```

  The launchers (`easy-gui`, `check-prereqs`) use the activated virtual environment's Python
  when one is active, so the GUI runs on the interpreter you installed the packages into.
- Run `tools\check-prereqs.ps1` to see what's present and what's missing (it also reports
  whether the Python packages above import).

### Optional: credentialed checks (reading inside your computers)

Only needed if you want Axoltek to sign in to computers and read installed software, updates and
settings (Tier 2 and above, with a written authorization record). Nothing extra is installed on the
computers being checked.

- **Windows computers (WinRM):** on the computers being checked, WinRM must be switched on,
  preferably with an **HTTPS listener** (port 5986) or reachable **by name with Kerberos** inside
  the domain. Create a **dedicated scanning account** with local administrator rights on just the
  in-scope computers (for example a Restricted Groups policy on that OU), **not Domain Admin**;
  restrict where it can sign in and disable it when you are not scanning. Axoltek never changes
  TrustedHosts, WinRM settings, the firewall or services, and never uses CredSSP, Basic or
  unencrypted connections. On the computer running Axoltek, Windows PowerShell 5.1 or PowerShell 7
  is used to connect.
- **Linux / Unix servers (SSH):** the **OpenSSH client, version 8.0 or later**, on the computer
  running Axoltek (Windows 10/11: *Settings > System > Optional features > OpenSSH Client*;
  Linux: the `openssh-client` package; macOS has it built in). Axoltek uses this system client
  only, no extra Python package. Sign-in is by **key only** (your SSH agent, a key file, or a scan
  key the GUI can create at `~/.ssh/axoltek_scan_ed25519`); give the matching public key to the
  server admin. **sudo is optional and off by default**; if used, the admin allows only the five
  read-only commands the GUI lists.

Step-by-step guidance is in the GUI and in [`docs/user/`](docs/user/README.md); the technical
contract is [`docs/CREDENTIALED-DEPTH-DESIGN.md`](docs/CREDENTIALED-DEPTH-DESIGN.md).

### Optional: vulnerability data

Vendor vulnerability data (Microsoft MSRC, OSV.dev for Linux distributions, endoflife.date) is
**not shipped** with Axoltek. Download it when you need it, from the GUI's vulnerability data
button or with:

```powershell
tools\Update-Utilities.ps1 -UpdateVulnContent
```

It is stored in `data/intel-cache/msrc/`, `data/intel-cache/osv/` and `data/intel-cache/eol/`
(git-ignored, never included in exports or installers) and
downloaded over HTTPS from `api.msrc.microsoft.com`, `osv-vulnerabilities.storage.googleapis.com`
and `endoflife.date` only. If your network uses an allow-list, allow those hosts. After the
download, matching runs offline.

### Platform support

| Feature | Windows | Linux | macOS |
|---|---|---|---|
| GUI and report engine | Yes | Yes | Yes |
| Assessment runner (`easy-run`) | Yes (PowerShell 7 recommended) | Yes (needs `pwsh`) | Yes (needs `pwsh`) |
| Device over USB serial | Yes (built in) | Needs the optional `pyserial` package (`pip install pyserial`); without it the bridge falls back to the device's Wi-Fi pairing AP and prints a warning | Same as Linux |
| Protection of stored secrets at rest | Windows DPAPI (per-user) | Passphrase-based | Passphrase-based |
| Native installer | `.exe` (Inno Setup) | `.deb` | `.pkg` |

Environment variables that change behaviour are listed in
[docs/CONFIGURATION.md](docs/CONFIGURATION.md); none are needed for normal use.

## 1. Install the playbook (skills)

Add this repository as a Claude Code plugin marketplace, then install the router
first and whichever plugins you need:

```
/plugin marketplace add <path-or-url-to-this-repo>

/plugin install security-router@axoltek
/plugin install assessment-orchestrator@axoltek
/plugin install assessment-tooling@axoltek
/plugin install network-assessment@axoltek
/plugin install identity-assessment@axoltek
/plugin install cloud-assessment@axoltek
/plugin install application-security@axoltek
/plugin install purple-team@axoltek
/plugin install security-architecture@axoltek
/plugin install resilience-and-response@axoltek
/plugin install reporting-and-benchmark@axoltek
/plugin install ai-adversary-defense@axoltek
```

Install `security-router` first — it routes every task to the right skill and
enforces the authorization gate. Add the rest as needed (identity-only engagement?
just router + orchestrator + identity-assessment + reporting).

## Advanced: 2. Install the assessment tools <!-- advanced -->

```powershell
cd <repo>
tools\install.ps1 -List
tools\install.ps1 -Category core -DryRun
tools\install.ps1 -Category core
```

Only free/open-source tools auto-install. Commercial/freeware tools (Nessus, Burp
Pro, PingCastle, Purple Knight) are listed with guidance — obtain them yourself under
the right licence. *(Linux/macOS: `tools/install.sh`.)*

How the installers choose (the GUI's **Install** button uses the same rules):

- Windows order: winget (pinned `--version`), an official GitHub release (`release` entries:
  downloaded to a private temporary folder, the pinned SHA-256 checked **before** the archive
  is opened and through the same locked file handle, only the named binary is extracted into
  `~/.axoltek-tools/bin`, nothing is executed), a publisher's official installer
  (`installer` entries), Scoop, Chocolatey (only from an Administrator session), pipx, pip,
  PowerShell Gallery, Go (pinned `@vX.Y.Z`), git.
- **Nmap on Windows** uses the official `nmap-7.993-setup.exe` from nmap.org (winget only has
  Nmap 7.80 from 2019). The installer checks the SHA-256 published in nmap.org's digest file
  **and** the Authenticode signature (*Nmap Software LLC*), then opens Nmap's own installer
  window. That window needs your clicks and **administrator approval (UAC)**; keep **Npcap**
  ticked. Cancelling the permission prompt or the installer is reported as *cancelled*.
- **ZAP on Windows** installs through winget (ZAP 2.17.0), which asks for administrator
  approval and also installs the Java 17 runtime it needs; the GUI says so before it starts.
  Without administrator rights, use Scoop's Extras bucket instead
  (`scoop bucket add extras; scoop install extras/zaproxy`; needs Java 17 or later). Axoltek
  never adds a Scoop bucket for you: until you have added `extras` yourself, the plan says
  *Needs Scoop extras bucket* and shows that command.
- Some Python tools do not support the newest Python yet: `tools.json` names the Python
  version pipx uses for them (`pipx install --python 3.13 prowler==5.53.0`), so have that
  Python version installed (python.org) before installing them.
- `~/.axoltek-tools/bin` is added to the end of the PATH of the GUI, `easy-run.ps1`,
  `run-engagement.ps1` and `check-prereqs.ps1`. To use those tools in your own terminal,
  add it yourself, for example in PowerShell:
  `$env:PATH += ";$HOME\.axoltek-tools\bin"` (or add it to your user PATH in Windows
  Settings).
- Linux/macOS: apt / snap only when already root (never a sudo prompt; otherwise the
  exact `sudo apt install ...` command is shown), Homebrew, pipx, pip, Go, git.
- A tool can move managers to the front of that order for one operating system with
  `"prefer"` in `tools.json` (only names from that OS's order count; anything else is
  ignored). **Nikto and testssl.sh on Linux** use `"prefer": ["git"]`: the **Install**
  button clones the pinned upstream tag (Nikto 2.6.1, testssl.sh 3.2.5) into
  `~/.axoltek-tools/<tool>`, checks that the clone is exactly the pinned commit (`git_commit`;
  otherwise the clone is deleted, so a moved tag or a same-named branch cannot install other
  code) and writes a small launcher in `~/.axoltek-tools/bin` (`nikto`, `testssl.sh`).
  Both are identity-checked, so both the GUI and the scan runners look in that folder
  first. The distribution package (for example Debian's Nikto 2.1.5) is used only when git is
  not available. Nothing from the clone is run during install. The git versions need their
  runtime pieces: Perl with `XML::Writer` for Nikto (Debian / Ubuntu: `libxml-writer-perl`) and
  bash, OpenSSL and `hexdump` for testssl.sh (`bsdextrautils`); the installer warns when one is
  missing and the tools panel then says the tool "does not start yet" instead of reporting a
  different program. The launchers refuse to run as root while the clone belongs to a normal
  user. The Nikto launcher pins Nikto's program folder, so Nikto never loads plugins from the
  folder it is started in. macOS keeps Homebrew.
- **Lynis on Linux installs only from the distribution package** (`apt`), never from git:
  Lynis audits run as root, and a clone or launcher owned by your user could be swapped by any
  process running as you. The GUI never runs as root, so it shows *Needs apt* and the exact
  command, `sudo apt-get install -y lynis` (`install.sh --tool lynis --allow-sudo` runs it for
  you). For the newer upstream release (Lynis 3.1.7) the **i** guide gives optional manual
  steps: as root, `git clone --depth 1 --branch 3.1.7` into a new `/opt/lynis` (a folder only
  root can change; stop if the clone fails or the folder already exists), check that only root
  owns and can change it (`sudo find /opt/lynis ! -type l \( ! -user root -o -perm /022 \) -print`
  must print nothing), check that `git -C /opt/lynis rev-parse HEAD` prints
  `2e99f92265760b73fd6b139868eb8d4116624030`, then run `./lynis audit system` as root from that
  folder. No launcher is written for Lynis. The GUI detects the distribution package (also in
  `/usr/sbin`, which Debian leaves off a normal user's `PATH`).
- **One-click downloads of official GitHub release files are Windows-only** (Nuclei, Subfinder,
  httpx, naabu, TruffleHog, Amass, and Gitleaks on Linux). On macOS and Linux, **Install** uses Homebrew, apt, snap,
  pipx or Go when they are on the computer, and the Security Tools card says so at the top.
  For those tools the **i** button also shows the exact official files for your processor
  (amd64 or arm64) and a short walkthrough: download the archive and the publisher's
  checksums file with `curl`, check it with `sha256sum -c` (Linux) or `shasum -a 256 -c`
  (macOS) against both the pinned SHA-256 and the publisher's checksums file (both must print
  `OK`), extract only the binary, and
  copy it to `~/.local/bin`. Make sure `~/.local/bin` is on your `PATH`.
- A missing package manager is **never installed for you**: the tool is reported as
  *Needs Go / Scoop* and the GUI's **i** button shows manual steps.
- One tool at a time: `tools\install.ps1 -Tool nuclei` (or `tools/install.sh --tool nuclei`)
  prints `AXOLTEK_RESULT {...}` and exits 0 installed, 1 failed, 2 nothing installed,
  3 refused by a supply-chain rule.

Manual steps for every tool and operating system live in `tools/tool-install-guides.json`
plus the install methods in `tools/tools.json`. Install only from the official
publisher or the exact package id shown, verify checksums or signatures, read scripts
before running them, never pipe a download into a shell, and avoid Administrator unless
the vendor requires it.

Packages from open registries (pip, pipx, PowerShell Gallery) install only when `tools.json`
pins their version. Every shipped winget, pip/pipx, PowerShell Gallery, Go, git, release and
installer entry is pinned (all versions were checked against the official releases on
2026-11-27), so no install asks for an extra confirmation. apt, snap, brew, Chocolatey and
Scoop install the version their channel carries. On Linux, Nikto and testssl.sh
install from their pinned git tag first, because the apt packages are older; apt is only the
fallback when git is not available, which the (i) notes say. Lynis on Linux uses only the
distribution package (its audits run as root); its pinned git tag is a manual (i) option.
Gophish has no official checksums file, so it is never installed with one click. An entry you
add without a pin is refused unless you pass `-AllowUnpinned` (`install.ps1`) or
`--allow-unpinned` (`install.sh`, also in `--category` mode); the GUI asks you to confirm
instead. That switch accepts the newest release from the registry.

Version pins are a reviewed baseline. To move to a newer release, check the publisher's
release notes, take the new SHA-256 from the publisher's checksums file (or the GitHub API
asset digest), and update `tools/tools.json` deliberately; the tests in
`tools/axoltek/tests/test_tool_pins_and_platforms.py` check that every entry stays pinned.

The tools are third-party software under their own licences (the `license` field in
`tools/tools.json`; see `THIRD-PARTY-NOTICES.md`, section 4). Axoltek does not distribute
them; you install them from their publishers and must follow their licences.

Prefer a **dedicated assessment workstation** — installing security tooling on a
managed corporate device may need approval and can trigger EDR.

**Keep engagement data out of synced folders.** Prefer a local, non-synced, encrypted
clone (for example `C:\work\security-playbook`). If the clone is under OneDrive
(including Windows "Known Folder Move" of Documents/Desktop), Dropbox, iCloud Drive or
Google Drive, the GUI keeps engagements in a private per-user folder instead
(`%LOCALAPPDATA%\Axoltek\engagements` on Windows) and blocks any run whose engagement
folder is synced, with a one-click **Use a local folder** fix.
See [docs/DATA-HANDLING.md](docs/DATA-HANDLING.md).

## Advanced: 3. Verify <!-- advanced -->

```powershell
tools\check-prereqs.ps1
```

Then follow [QUICKSTART.md](QUICKSTART.md) to run your first assessment. Plain-language user
guides are in [`docs/user/`](docs/user/README.md).

### Verifying a downloaded installer

> **Applies to future binary releases.** The first community release is source-only: there are
> no prebuilt installers or `SHA256SUMS-*` files to download yet. Build an installer yourself with
> `tools/packaging/` if you need one.

Each binary release comes with a checksum file (`SHA256SUMS-windows.txt`, `SHA256SUMS-deb.txt`,
`SHA256SUMS-pkg.txt`). Check the file you downloaded before you run it:

```powershell
(Get-FileHash .\Axoltek-Setup-<version>.exe -Algorithm SHA256).Hash.ToLower()   # must match SHA256SUMS-windows.txt
Get-AuthenticodeSignature .\Axoltek-Setup-<version>.exe                          # Status must be Valid
```

```bash
sha256sum -c SHA256SUMS-deb.txt && gpg --verify SHA256SUMS-deb.txt.asc SHA256SUMS-deb.txt
shasum -a 256 -c SHA256SUMS-pkg.txt && pkgutil --check-signature Axoltek-<version>.pkg
```

Do not run an installer if its checksum or signature does not verify.

## Notes

- This repository is public. Keep any clone or fork that holds real engagement data private
  (see [SECURITY.md](SECURITY.md)).
- Live engagement data under `engagement/` is git-ignored and must never be committed.
  Retention, close-out and destruction rules are in
  [docs/DATA-HANDLING.md](docs/DATA-HANDLING.md).
- To validate the repo itself (JSON + skill structure) as a maintainer, the checks are
  simple `python -c "import json"` / frontmatter greps — see the plugins layout in the
  [full guide](docs/GUIDE.md#-repository-structure).
