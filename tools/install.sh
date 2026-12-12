#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
# Installs the free / open-source assessment tools referenced by the Enterprise
# Security Posture Playbook, driven by tools.json. Linux / macOS.
#
# Only tools flagged cost=free are auto-installed. Commercial/freeware tools are
# listed with guidance but never auto-installed. Requires `jq`.
#
# Supply-chain rules (SEC-25 / CQ-19):
#   - tools.json values are never eval'd: each manager is called with an argument array
#     and package ids are validated first.
#   - go entries must pin a version (@vX.Y.Z); @latest / unpinned entries are refused.
#   - git entries need an https URL, a "git_ref" tag and "git_commit" (the 40-hex commit the tag points to);
#     the shallow clone goes to <tools-home>/<id> (default ~/.axoltek-tools), never the current directory.
#     After cloning, HEAD must be exactly git_commit or the clone is deleted and the install fails: a tag name
#     alone is not an integrity check (a moved tag, or a same-named branch, which 'git clone --branch' prefers,
#     would install other code). An entry without git_commit is refused before anything is cloned. A folder
#     already at <tools-home>/<id> is reused only when it is a plain git clone whose HEAD file names that same
#     commit (read as text; git is not run in it), so only the launcher is (re)written; otherwise it is refused.
#   - "download" entries need url (https) + sha256; an empty sha256 is refused (fail closed)
#     and a mismatch deletes the file. Downloads are saved only, never executed.
#   - apt/snap need root: sudo is only used with --allow-sudo (otherwise the command is
#     printed as manual guidance).
#   - Every exit code is checked; the script exits 1 if any install failed.
#   - pip / pipx entries without a <manager>_version pin are refused unless --allow-unpinned is passed
#     (the operator accepts "newest release from the public registry" explicitly, as in install.ps1).
#   - A missing package manager is never installed for you.
#   - "pipx_python" (for example 3.13) becomes 'pipx install --python 3.13' for tools that do not support the
#     newest Python yet; "brew_cask": true becomes 'brew install --cask'; "git_submodules": true adds
#     --recurse-submodules --shallow-submodules to the pinned shallow clone.
#   - "prefer" (optional, per OS block): an ordered list of manager names tried BEFORE the global PRIORITY
#     order below; the rest of the global order follows unchanged and without duplicates. Only names that are
#     in this OS's global order count: anything else (unknown manager, non-string, duplicate, a non-list value)
#     is ignored, so the reviewed global order is the fallback. Example: Nikto / testssl.sh on Linux use
#     "prefer": ["git"], so the pinned upstream tag wins and apt is only used when git is not available. Lynis is
#     deliberately apt-only on Linux (its audits run as root, and a clone owned by the user must not run as root):
#     the pinned tag + commit is manual guidance in tool-install-guides.json (clone as root into /opt/lynis).
#     Same rule in install.ps1 and gui_server.install_order (tests check parity).
#   - "git_bin" (optional, git entries): the entry script inside the clone (relative path such as testssl.sh,
#     program/nikto.pl). It must match a strict charset (no '..', no leading '-' or '/', at most four
#     segments) or the git method is refused before anything is cloned. After the clone it must be a regular,
#     executable file reached without any symbolic link, or the clone is removed and the install fails. Then a
#     small sh launcher <tools-home>/bin/<name> is written (name = the tool's first detect.bin, default its id)
#     that execs the absolute entry path with "$@" (paths single-quoted; "git_bin_cwd": true makes it cd into
#     the clone first, for a tool that finds its include/ folder from the working directory; "git_bin_pwd": true
#     sets PWD to the entry script's folder without changing the working directory, for Nikto, which otherwise
#     loads its plugins from $PWD/plugins, i.e. from whatever folder it is started in). Every launcher refuses to
#     run as root unless the clone and the launcher are owned by root and not writable by group or others (a
#     user-owned clone run by root would let any process of that user run code as root). Nothing from the clone
#     is executed during install; an existing file of that name is replaced only if it is one of these launchers.
#   - "git_requires" (optional, git entries): runtime commands (or perl:<Module::Name>) the cloned tool needs;
#     after a git install they are checked (command -v, or 'perl -M<Module> -e 1' from /) and a missing one is
#     reported as a warning. The install still counts as installed.
#   - One-click downloads of GitHub release archives ("release") are Windows-only (install.ps1). On Linux and
#     macOS the same official assets are listed as "release_manual" data: the GUI (i) guide shows the exact
#     download, SHA-256 check against the publisher's checksums file, extract and PATH steps. This script
#     never downloads or extracts release archives.
#   - --tool <id> (one-click install from the GUI) installs exactly one tool and ends with one line
#       AXOLTEK_RESULT {"status":"installed|manual|needs_manager|refused|failed|dryrun","reason":"..."}
#     exiting 0 installed / dry run, 1 failed, 2 nothing installed, 3 refused. Optional fields: "needs" (installed,
#     but git_requires pieces are missing) and "folder" (an existing folder at the clone path is not the pinned clone).
#
# Usage:
#   ./install.sh --list
#   ./install.sh --category core --dry-run
#   ./install.sh --category recon,cloud,identity [--allow-sudo]
#   ./install.sh --category all --dry-run [--tools-home /opt/axoltek-tools]
#   ./install.sh --tool nuclei [--allow-unpinned]
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$DIR/.." && pwd)"
MANIFEST="$DIR/tools.json"
CATEGORY="core"; LIST=0; DRYRUN=0; ALLOW_SUDO=0; TOOL=""; ALLOW_UNPINNED=0
TOOLS_HOME="${AXOLTEK_TOOLS_HOME:-$HOME/.axoltek-tools}"
LAUNCHER_MARK="# axoltek-launcher v1"

need_val() { [[ $# -ge 2 && -n "$2" ]] || { echo "Missing value for $1" >&2; exit 1; }; }
while [[ $# -gt 0 ]]; do
  case "$1" in
    --category) need_val "$@"; CATEGORY="$2"; shift 2;;
    --tools-home) need_val "$@"; TOOLS_HOME="$2"; shift 2;;
    --allow-sudo) ALLOW_SUDO=1; shift;;
    --tool) need_val "$@"; TOOL="$2"; shift 2;;
    --allow-unpinned) ALLOW_UNPINNED=1; shift;;
    --list) LIST=1; shift;;
    --dry-run) DRYRUN=1; shift;;
    -h|--help) grep '^#' "$0" | sed 's/^# \{0,1\}//'; exit 0;;
    *) echo "Unknown arg: $1" >&2; exit 1;;
  esac
done

command -v jq >/dev/null 2>&1 || { echo "Please install jq first (apt install jq / brew install jq)." >&2; exit 1; }
[[ -f "$MANIFEST" ]] || { echo "tools.json not found." >&2; exit 1; }
# Categories are plain words; they are passed to jq as data (--arg), never spliced into the filter.
[[ "$CATEGORY" =~ ^[A-Za-z0-9_,\ -]+$ ]] || { echo "Invalid --category value: $CATEGORY" >&2; exit 1; }
if [[ -n "$TOOL" && ! "$TOOL" =~ ^[a-z0-9][a-z0-9_.-]{0,48}$ ]]; then echo "Invalid --tool value: $TOOL" >&2; exit 1; fi

# Clones and downloads never land inside the playbook repository (checked before anything is created).
[[ "$TOOLS_HOME" == /* ]] || TOOLS_HOME="$PWD/$TOOLS_HOME"
if [[ -d "$TOOLS_HOME" ]]; then TOOLS_HOME="$(cd "$TOOLS_HOME" && pwd)"; fi
# Control characters (newlines included) are refused: the path is written into launcher scripts.
if [[ "$TOOLS_HOME" == *[[:cntrl:]]* ]]; then echo "--tools-home contains control characters; choose a plain folder." >&2; exit 1; fi
case "$TOOLS_HOME/" in
  "$REPO_ROOT"/*|*/../*|*/./*) echo "--tools-home '$TOOLS_HOME' is inside the playbook repository (or not a plain path); choose a folder outside it." >&2; exit 1;;
esac

OS="linux"; [[ "$(uname -s)" == "Darwin" ]] && OS="macos"
has() { command -v "$1" >/dev/null 2>&1; }
IS_ROOT=0; [[ "$(id -u)" == "0" ]] && IS_ROOT=1

# manager preference per OS
if [[ "$OS" == "macos" ]]; then PRIORITY=(brew pipx pip go git download); else PRIORITY=(apt brew pipx pip go snap git download); fi

echo "OS: $OS"; echo "Managers:"; for m in "${PRIORITY[@]}"; do [[ "$m" == "download" ]] && continue; printf "  %-6s %s\n" "$m" "$(has "$m" && echo yes || echo no)"; done
echo "Tools home (git clones / downloads): $TOOLS_HOME"; echo

if [[ -n "$TOOL" ]]; then FILTER='.tools[] | select((.id | ascii_downcase) == $tool)'; else FILTER='.tools[] | . as $t | select(($cats | split(",") | map(ascii_downcase | ltrimstr(" ") | rtrimstr(" "))) as $c | (any($c[]; . == "all") or any($c[]; . == ($t.category | ascii_downcase))))'; fi

if [[ $LIST -eq 1 ]]; then
  jq -r --arg cats "$CATEGORY" --arg tool "$TOOL" "$FILTER | \"  [\(.category)] \(.name) [\(.cost)] - \(.purpose)\"" "$MANIFEST"
  echo; echo "Commercial / reference only (never auto-installed):"
  jq -r '.commercial_reference_only[] | "  \(.name) - \(.note)"' "$MANIFEST"
  exit 0
fi

echo "WARNING: install only tools you are authorized to run on this machine."
echo "Mode: $([[ $DRYRUN -eq 1 ]] && echo 'DRY RUN' || echo INSTALL)"; echo

SAFE_ID='^[A-Za-z0-9][A-Za-z0-9._@/:+=-]{0,199}$'   # no spaces, quotes, ';', '&', '|', '$' or leading '-'
SAFE_VER='^[A-Za-z0-9][A-Za-z0-9._+~-]{0,63}$'
SAFE_GIT_BIN='^[A-Za-z0-9][A-Za-z0-9._-]{0,63}(/[A-Za-z0-9][A-Za-z0-9._-]{0,63}){0,3}$'   # relative, no '..', no leading '-'
SAFE_NAME='^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$'
SAFE_REQUIRE='^([A-Za-z0-9][A-Za-z0-9._+-]{0,63}|perl:[A-Za-z][A-Za-z0-9_]{0,63}(::[A-Za-z][A-Za-z0-9_]{0,63}){0,5})$'   # a command, or perl:<Module>
PLAN_REQUIRES=()
PRIORITY_JSON="$(printf '%s\n' "${PRIORITY[@]}" | jq -R . | jq -sc .)"
field() { jq -r --arg k "$2" '.[$k] // empty | tostring' <<<"$1"; }

# manager_order <os-block-json>: the block's valid "prefer" names (exact matches of this OS's PRIORITY, first
# occurrence only) followed by the rest of PRIORITY. Anything else in "prefer" is ignored.
manager_order() {
  local p m seen=" "; local -a out=()
  while IFS= read -r p; do
    p="${p%$'\r'}"   # a native Windows jq.exe (Git Bash) ends lines with CRLF
    [[ "$seen" == *" $p "* ]] && continue
    out+=("$p"); seen+="$p "
  done < <(jq -r --argjson base "$PRIORITY_JSON" '.prefer | if type == "array" then .[] | select(type == "string") | . as $p | select(any($base[]; . == $p)) else empty end' <<<"$1")
  for m in "${PRIORITY[@]}"; do [[ "$seen" == *" $m "* ]] || out+=("$m"); done
  printf '%s\n' "${out[@]}"
}

# sh_quote <string>: one single-quoted shell word ('...' with each ' written as '\'').
sh_quote() { local q="'\\''"; printf "'%s'" "${1//\'/$q}"; }

# resolve <os-block-json> <tool-id> [launcher-name]: sets PLAN_MGR and PLAN_ARGS (an argument array, never a
# command string). PLAN_MGR=refused with PLAN_WHY set when an entry exists but is unsafe/unpinned.
resolve() {
  local blk="$1" tid="$2" lname="${3:-$2}" m id ver ref sha file py gbin gcommit q why="" missing=""
  local -a order=()
  PLAN_MGR=""; PLAN_ARGS=(); PLAN_WHY=""; PLAN_URL=""; PLAN_SHA=""; PLAN_DEST=""
  PLAN_GIT_BIN=""; PLAN_LAUNCHER=""; PLAN_GIT_CWD=0; PLAN_GIT_PWD=0; PLAN_REF=""; PLAN_COMMIT=""; PLAN_REQUIRES=()
  while IFS= read -r m; do order+=("$m"); done < <(manager_order "$blk")   # no mapfile: macOS ships bash 3.2
  for m in "${order[@]}"; do
    if [[ "$m" == "download" ]]; then
      [[ "$(jq -r 'has("download")' <<<"$blk")" == "true" ]] || continue
      PLAN_URL="$(jq -r '.download.url // empty' <<<"$blk")"
      sha="$(jq -r '.download.sha256 // empty' <<<"$blk" | tr 'A-F' 'a-f')"
      file="$(jq -r '.download.file // empty' <<<"$blk")"
      if [[ ! "$PLAN_URL" =~ ^https:// ]]; then why+="download URL is not https; "; continue; fi
      if [[ ! "$sha" =~ ^[0-9a-f]{64}$ ]]; then why+="download has no pinned sha256 in tools.json (refused: fail closed); "; continue; fi
      [[ "$file" =~ ^[A-Za-z0-9._-]+$ ]] || file="$(basename "${PLAN_URL%%\?*}")"
      PLAN_MGR="download"; PLAN_SHA="$sha"; PLAN_DEST="$TOOLS_HOME/$tid/$file"
      return 0
    fi
    id="$(field "$blk" "$m")"
    [[ -z "$id" ]] && continue
    if [[ "$m" == "apt" ]]; then has apt-get || { missing+="$m "; continue; }; else has "$m" || { missing+="$m "; continue; }; fi
    if [[ ! "$id" =~ $SAFE_ID ]]; then why+="$m id '$id' contains unsafe characters; "; continue; fi
    ver="$(field "$blk" "${m}_version")"
    if [[ -n "$ver" && ! "$ver" =~ $SAFE_VER ]]; then why+="$m version '$ver' is invalid; "; continue; fi
    if [[ -z "$ver" && ( "$m" == "pip" || "$m" == "pipx" ) && $ALLOW_UNPINNED -eq 0 ]]; then
      why+="$m package '$id' has no ${m}_version pin in tools.json (refused; pass --allow-unpinned to accept the newest release); "
      continue
    fi
    case "$m" in
      apt|snap)
        if [[ $IS_ROOT -eq 0 && $ALLOW_SUDO -eq 0 ]]; then
          why+="$m needs root: re-run with --allow-sudo, or run: sudo $([[ $m == apt ]] && echo 'apt-get install -y' || echo 'snap install') $id; "
          missing+="$m "
          continue
        fi
        if [[ "$m" == "apt" ]]; then PLAN_ARGS=(apt-get install -y "${id}${ver:+=$ver}"); else PLAN_ARGS=(snap install "$id"); fi
        [[ $IS_ROOT -eq 0 ]] && PLAN_ARGS=(sudo "${PLAN_ARGS[@]}");;
      brew)
        if [[ "$(field "$blk" brew_cask)" == "true" ]]; then PLAN_ARGS=(brew install --cask "$id"); else PLAN_ARGS=(brew install "$id"); fi;;
      pipx)
        py="$(field "$blk" pipx_python)"
        if [[ -n "$py" && ! "$py" =~ ^3\.[0-9]{1,2}$ ]]; then why+="pipx_python '$py' is invalid; "; continue; fi
        PLAN_ARGS=(pipx install ${py:+--python "$py"} "${id}${ver:+==$ver}");;
      pip)  PLAN_ARGS=(pip install --user "${id}${ver:+==$ver}");;
      go)
        # Pinned versions only: '@latest' (or no version) silently installs whatever is newest.
        if [[ ! "$id" =~ @v[0-9]+(\.[0-9]+){0,2}([-+][A-Za-z0-9.]+)?$ ]]; then why+="go module '$id' is not pinned to a version (refused); "; continue; fi
        PLAN_ARGS=(go install "$id");;
      git)
        ref="$(field "$blk" git_ref)"
        if [[ ! "$id" =~ ^https:// ]]; then why+="git URL is not https; "; continue; fi
        if [[ ! "$ref" =~ ^[A-Za-z0-9][A-Za-z0-9._/-]{0,99}$ ]]; then why+="git clone of '$id' has no pinned git_ref tag (refused); "; continue; fi
        gcommit="$(field "$blk" git_commit)"
        if [[ ! "$gcommit" =~ ^[0-9a-f]{40}$ ]]; then why+="git clone of '$id' has no pinned git_commit (40 hex characters; refused); "; continue; fi
        PLAN_COMMIT="$gcommit"
        PLAN_REQUIRES=()
        while IFS= read -r q; do
          q="${q%$'\r'}"   # CRLF from a native Windows jq.exe
          [[ "$q" =~ $SAFE_REQUIRE ]] && PLAN_REQUIRES+=("$q")
        done < <(jq -r '.git_requires | if type == "array" then .[] | select(type == "string") else empty end' <<<"$blk")
        gbin="$(field "$blk" git_bin)"
        # a non-string, or a string with control characters ($(...) would silently drop a trailing newline), is refused
        case "$(jq -r '.git_bin | if type == "null" then "ok" elif type != "string" then "bad" elif (explode | any(. < 32)) then "bad" else "ok" end' <<<"$blk")" in
          ok) ;; *) why+="git_bin is not a safe relative path inside the clone (refused); "; continue;;
        esac
        if [[ -n "$gbin" ]]; then
          if [[ ! "$gbin" =~ $SAFE_GIT_BIN ]]; then why+="git_bin '$gbin' is not a safe relative path inside the clone (refused); "; continue; fi
          if [[ ! "$lname" =~ $SAFE_NAME ]]; then why+="launcher name '$lname' is invalid (refused); "; continue; fi
          PLAN_GIT_BIN="$gbin"; PLAN_LAUNCHER="$TOOLS_HOME/bin/$lname"; PLAN_REF="$ref"
          [[ "$(jq -r '.git_bin_cwd == true' <<<"$blk")" == "true" ]] && PLAN_GIT_CWD=1
          [[ "$(jq -r '.git_bin_pwd == true' <<<"$blk")" == "true" ]] && PLAN_GIT_PWD=1
        fi
        if [[ "$(field "$blk" git_submodules)" == "true" ]]; then
          PLAN_ARGS=(git clone --depth 1 --recurse-submodules --shallow-submodules --branch "$ref" -- "$id" "$TOOLS_HOME/$tid")
        else
          PLAN_ARGS=(git clone --depth 1 --branch "$ref" -- "$id" "$TOOLS_HOME/$tid")
        fi;;
      *) continue;;
    esac
    PLAN_MGR="$m"
    return 0
  done
  if [[ -n "$missing" ]]; then PLAN_MGR="needs_manager"; PLAN_WHY="needs ${missing% } (not available or not usable here; Axoltek never installs a package manager for you)${why:+: ${why%; }}"; return 0; fi
  if [[ -n "$why" ]]; then PLAN_MGR="refused"; PLAN_WHY="${why%; }"; return 0; fi
  return 1
}

sha256_of() { if has sha256sum; then sha256sum "$1" | awk '{print $1}'; else shasum -a 256 "$1" | awk '{print $1}'; fi; }

run_plan() { # returns 0 only when the installer itself reported success
  if [[ "$PLAN_MGR" == "download" ]]; then
    has curl || { echo "    curl is required for verified downloads" >&2; return 1; }
    mkdir -p -- "$(dirname "$PLAN_DEST")"
    curl -fsSL --proto '=https' --tlsv1.2 -o "$PLAN_DEST" "$PLAN_URL" || { rm -f -- "$PLAN_DEST"; return 1; }
    local got; got="$(sha256_of "$PLAN_DEST")"
    if [[ "$got" != "$PLAN_SHA" ]]; then
      rm -f -- "$PLAN_DEST"
      echo "    SHA-256 mismatch for $PLAN_URL (expected $PLAN_SHA, got $got); file deleted." >&2
      return 1
    fi
    echo "    verified and saved to $PLAN_DEST (not executed)"
    return 0
  fi
  if [[ "$PLAN_MGR" != "git" ]]; then
    "${PLAN_ARGS[@]}"
    return
  fi
  local dest="${PLAN_ARGS[${#PLAN_ARGS[@]}-1]}" reused=0 got
  if [[ -e "$dest" || -L "$dest" ]]; then
    # An earlier install (for example one that stopped before its launcher) left the clone: reuse it only when it
    # is a plain clone at the pinned commit; anything else is left alone and named in the result.
    if clone_at_commit "$dest" "$PLAN_COMMIT"; then
      echo "    $dest is already the pinned clone ($PLAN_COMMIT); keeping it"
      reused=1
    else
      echo "    $dest already exists and is not the pinned clone; remove it (or move it away) and install again." >&2
      PLAN_FAIL_REASON="the folder $dest already exists and is not the pinned clone; remove it (or move it away) and install again"
      RESULT_FOLDER="$dest"
      return 1
    fi
  else
    mkdir -p -- "$TOOLS_HOME"
    "${PLAN_ARGS[@]}" || return 1
    # The tag is only a name: the clone must be exactly the reviewed commit, or it is deleted (fail closed).
    got="$(git -C "$dest" rev-parse --verify -q 'HEAD^{commit}' 2>/dev/null || true)"
    if [[ "$got" != "$PLAN_COMMIT" ]]; then
      rm -rf -- "$dest"
      echo "    the clone is commit '${got:-unknown}', not the pinned $PLAN_COMMIT; it was deleted." >&2
      PLAN_FAIL_REASON="the cloned tag $PLAN_REF is not the pinned commit $PLAN_COMMIT (deleted)"
      return 1
    fi
    echo "    verified: HEAD is the pinned commit $PLAN_COMMIT"
  fi
  if [[ -n "$PLAN_GIT_BIN" ]]; then
    if ! write_launcher "$dest" "$PLAN_GIT_BIN" "$PLAN_LAUNCHER" "$PLAN_GIT_CWD" "$TID" "$PLAN_REF" "$PLAN_GIT_PWD"; then
      # a fresh clone without a usable entry point is removed, so a corrected re-run starts clean
      [[ $reused -eq 1 ]] || rm -rf -- "$dest"
      return 1
    fi
  fi
  check_requires
  return 0
}

# clone_at_commit <dir> <commit>: true when <dir> is a plain folder (no symbolic link) holding a plain .git folder
# whose HEAD file is exactly <commit> (a detached checkout, as a pinned clone is). Reads the file only: git is
# never run inside an existing folder.
clone_at_commit() {
  local d="$1" c="$2" head=""
  [[ -d "$d" && ! -L "$d" && -d "$d/.git" && ! -L "$d/.git" && -f "$d/.git/HEAD" && ! -L "$d/.git/HEAD" ]] || return 1
  IFS= read -r head <"$d/.git/HEAD" || [[ -n "$head" ]] || return 1
  [[ "$head" =~ ^[0-9a-f]{40}$ && "$head" == "$c" ]]
}

# check_requires: warns (never fails) when a runtime piece the cloned tool needs (git_requires) is missing.
check_requires() {
  local q missing=""
  for q in ${PLAN_REQUIRES[@]+"${PLAN_REQUIRES[@]}"}; do
    if [[ "$q" == perl:* ]]; then
      ( cd / && perl -M"${q#perl:}" -e 1 ) >/dev/null 2>&1 || missing+="${q#perl:} (Perl module) "
    else
      has "$q" || missing+="$q "
    fi
  done
  if [[ -n "$missing" ]]; then
    echo "    WARNING: installed, but it needs ${missing% } to run; install it first (the (i) guide names the packages)." >&2
    RESULT_WARNING="installed, but it needs ${missing% } to run"; RESULT_NEEDS="${missing% }"
  fi
}

# write_launcher <clone> <git_bin> <launcher> <cd:0|1> <id> <ref> [<pwd:0|1>]: checks the entry script without
# running it, then writes a small sh launcher. Nothing from the clone is executed here. The launcher:
#   - refuses to run as root unless the clone and the launcher are owned by root and not group/other-writable
#     (find ... | head; no -quit, which older BSD find lacks);
#   - with cd=1 changes into the clone (git_bin_cwd); with pwd=1 sets PWD to the entry script's folder without changing
#     the working directory (Nikto takes EXECDIR, and so its plugins, from $PWD/plugins when that exists);
#   - execs the absolute entry path with the caller's arguments.
write_launcher() {
  local root="$1" rel="$2" lf="$3" cwd="$4" id="$5" ref="$6" pwd="${7:-0}" cur seg tmp bindir qroot qlf
  local -a segs=()
  if [[ ! "$rel" =~ $SAFE_GIT_BIN ]]; then echo "    git_bin '$rel' is not a safe relative path (refused)." >&2; return 1; fi
  if [[ ! -d "$root" || -L "$root" ]]; then echo "    $root is not a plain folder; no launcher written." >&2; return 1; fi
  IFS='/' read -r -a segs <<<"$rel"
  cur="$root"
  for seg in "${segs[@]}"; do
    cur="$cur/$seg"
    if [[ -L "$cur" ]]; then echo "    git_bin '$rel' passes through a symbolic link in the clone (refused)." >&2; return 1; fi
  done
  if [[ ! -f "$cur" || ! -x "$cur" ]]; then echo "    git_bin '$rel' is not an executable file in the clone (refused)." >&2; return 1; fi
  bindir="$(dirname -- "$lf")"
  if [[ -L "$bindir" ]]; then echo "    $bindir is a symbolic link; no launcher written." >&2; return 1; fi
  mkdir -p -- "$bindir"
  if [[ -e "$lf" || -L "$lf" ]]; then
    if [[ -L "$lf" || ! -f "$lf" ]] || [[ "$(sed -n -e 2p -- "$lf")" != "$LAUNCHER_MARK"* ]]; then
      echo "    $lf already exists and is not an Axoltek launcher; remove it or rename it first." >&2; return 1
    fi
  fi
  tmp="$(mktemp "$bindir/.launcher.XXXXXX")" || return 1
  qroot="$(sh_quote "$root")"; qlf="$(sh_quote "$lf")"
  {
    printf '#!/bin/sh\n'
    printf '%s %s %s (written by tools/install.sh; starts the pinned git clone)\n' "$LAUNCHER_MARK" "$id" "$ref"
    printf 'if [ "$(id -u)" = 0 ] && [ -n "$(find %s %s \\( ! -user 0 -o -perm -0002 -o \\( -perm -0020 ! -group 0 \\) \\) -print 2>/dev/null | head -n 1)" ]; then echo "refusing to run as root: this git clone or its launcher can be changed by a non-root user; use the distribution package, or a clone made by root in a folder only root can change" >&2; exit 1; fi\n' \
      "$qroot" "$qlf"
    if [[ "$cwd" == "1" ]]; then printf 'cd -- %s || exit 1\n' "$qroot"; fi
    if [[ "$pwd" == "1" ]]; then printf 'PWD=%s; export PWD\n' "$(sh_quote "$(dirname -- "$cur")")"; fi
    printf 'exec %s "$@"\n' "$(sh_quote "$cur")"
  # No '--' after the mode: BSD/macOS chmod stops reading options at the mode, so a later '--' is taken as a file
  # name ($tmp is always an absolute path under $TOOLS_HOME, so it can never look like an option).
  } >"$tmp" && chmod 0755 "$tmp" && mv -f -- "$tmp" "$lf" || { rm -f -- "$tmp"; return 1; }
  echo "    launcher $lf -> $cur (not run during install)"
}

declare -a DONE=() MANUAL=() FAILED=() SKIPPED=()
RESULT_STATUS=""; RESULT_REASON=""; RESULT_WARNING=""; RESULT_NEEDS=""; RESULT_FOLDER=""; PLAN_FAIL_REASON=""
while IFS= read -r tool; do
  name=$(jq -r '.name' <<<"$tool"); cost=$(jq -r '.cost' <<<"$tool"); url=$(jq -r '.url' <<<"$tool"); tid=$(jq -r '.id' <<<"$tool")
  osblock=$(jq -c --arg os "$OS" '.install[$os] // {}' <<<"$tool")
  if [[ "$cost" != "free" ]]; then MANUAL+=("$name [$cost] - $url"); continue; fi
  if [[ ! "$tid" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$ ]]; then MANUAL+=("$name - invalid tool id in tools.json; see $url"); continue; fi
  # launcher name for a git_bin entry = the first detect.bin (default the id); control characters make it invalid
  lname=$(jq -r '(.detect.bin // [.id]) | (if type == "array" then (.[0] // empty) else . end) | tostring | if (explode | any(. < 32)) then "-invalid" else . end' <<<"$tool")
  TID="$tid"
  if resolve "$osblock" "$tid" "${lname:-$tid}"; then
    if [[ "$PLAN_MGR" == "refused" || "$PLAN_MGR" == "needs_manager" ]]; then
      echo "x $name  not auto-installed: $PLAN_WHY"
      MANUAL+=("$name - not auto-installed ($PLAN_WHY); see $url")
      RESULT_STATUS="$PLAN_MGR"; RESULT_REASON="$PLAN_WHY"
      continue
    fi
    echo "-> $name ($PLAN_MGR)"
    if [[ "$PLAN_MGR" == "download" ]]; then echo "    download $PLAN_URL (sha256 $PLAN_SHA)"; else echo "    ${PLAN_ARGS[*]}"; fi
    if [[ "$PLAN_MGR" == "git" ]]; then echo "    then check that HEAD is the pinned commit $PLAN_COMMIT (otherwise the clone is deleted)"; fi
    if [[ -n "$PLAN_LAUNCHER" ]]; then echo "    then launcher $PLAN_LAUNCHER -> $TOOLS_HOME/$tid/$PLAN_GIT_BIN (nothing from the clone runs during install)"; fi
    if [[ $DRYRUN -eq 0 ]]; then
      PLAN_FAIL_REASON=""
      if run_plan; then DONE+=("$name"); else echo "    FAILED" >&2; FAILED+=("$name"); MANUAL+=("$name - install failed, do manually: $url"); RESULT_REASON="${PLAN_FAIL_REASON:-the $PLAN_MGR install failed}"; fi
    else
      SKIPPED+=("$name")
    fi
  else
    note=$(jq -r '.note // empty' <<<"$osblock"); [[ -z "$note" ]] && note="no $OS package method; see $url"
    MANUAL+=("$name - $note")
    RESULT_STATUS="manual"; RESULT_REASON="$note"
  fi
done < <(jq -c --arg cats "$CATEGORY" --arg tool "$TOOL" "$FILTER" "$MANIFEST")

echo; echo "===== Summary ====="
if [[ ${#DONE[@]}   -gt 0 ]]; then echo "Installed (${#DONE[@]}): ${DONE[*]}"; fi
if [[ ${#FAILED[@]} -gt 0 ]]; then echo "FAILED (${#FAILED[@]}): ${FAILED[*]}"; fi
if [[ ${#MANUAL[@]} -gt 0 ]]; then echo "Manual / guidance:"; for m in "${MANUAL[@]}"; do echo "  - $m"; done; fi
if [[ -n "$TOOL" ]]; then
  # One-click mode: one machine-readable result line; never exit 0 when nothing was installed.
  if [[ ${#FAILED[@]} -gt 0 ]]; then st="failed"; elif [[ ${#DONE[@]} -gt 0 ]]; then st="installed"; RESULT_REASON="$RESULT_WARNING"; elif [[ ${#SKIPPED[@]} -gt 0 ]]; then st="dryrun"; else st="${RESULT_STATUS:-manual}"; fi
  # optional: "needs" (installed, but git_requires pieces are missing) and "folder" (an existing non-pinned clone)
  jq -cn --arg s "$st" --arg r "${RESULT_REASON:0:400}" --arg t "$TOOL" --arg n "${RESULT_NEEDS:0:200}" --arg f "${RESULT_FOLDER:0:300}" '{status:$s, reason:$r, tool:$t} + (if $n != "" then {needs:$n} else {} end) + (if $f != "" then {folder:$f} else {} end)' | sed 's/^/AXOLTEK_RESULT /'
  case "$st" in installed|dryrun) exit 0;; failed) exit 1;; refused) exit 3;; *) exit 2;; esac
fi
if [[ ${#FAILED[@]} -gt 0 ]]; then exit 1; fi
exit 0
