#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
# Hardened Scope Guard (bash port of Invoke-SafeScan.ps1) for Linux/macOS scan hosts.
# EVERY active command the runner issues must go through this gate. It refuses
# anything out of scope, outside the testing window, blocked by a STOP flag or
# past the engagement's retention destroy-by date (retention.json destroyBy, DOM-15),
# exceeding the tier its tool/arguments require without approval, or using a
# prohibited or target-injecting flag. Policy parity with Invoke-SafeScan.ps1:
#   - mandatory, zone-qualified testing window (+ blackouts), fail closed
#   - canonical IPv4/CIDR math with real containment/overlap (no prefix matching);
#     leading-zero/octal/hex forms and IPv6 are refused (SEC-26, DOM-17)
#   - out-of-scope hostnames are also excluded by their resolved IPv4 addresses (SEC-12)
#   - names resolve before use (failure = deny); inScopeDomains match exactly
#     ("*.example.com" for subdomains) and every resolved IPv4 must be inside
#     inScopeCidrs/inScopeHosts (no third-party CNAMEs, DOM-13)
#   - a name in inScopeHosts may resolve outside inScopeCidrs (external SaaS) but never to
#     loopback/link-local (incl. cloud metadata)/RFC1918/CGNAT/0.0.0.0/8/multicast/reserved space
#     unless that address is itself in scope; a public address there needs allowPublicTargets
#   - DNS TOCTOU/rebinding: a name is resolved once and every address checked; nmap and other
#     positional-target tools run against the pinned IP, URL tools (nuclei/httpx -u) are
#     re-resolved just before execution and refused if the re-resolution is empty/IPv6-only or any
#     address fails the same checks (a changed but fully in-scope set, e.g. CDN round-robin, is logged)
#   - tool allowlist with a minimum tier derived from tool + args, no extra targets
#     in the args, scope.maxRatePps enforced (SEC-02, DOM-18, SEC-13)
#   - Tier-2/3 approvals match taskId + tool + target + tier exactly, need an approver
#     and an unexpired zone-qualified expiresAt (SEC-11, DOM-09)
#   - arguments are passed as a real argv array, never word-split or globbed (SEC-05)
#   - append-only hash-chained evidence manifest (evidence/evidence-manifest.jsonl, DOM-26)
#   - AI-adversary defence additions: S-2 defensive read-only tools
#     (data/guard/defensive-tools.json, shared with Invoke-SafeScan.ps1), OAST (no public interactsh;
#     -ni added unless -iserver = scope.oast.server), S-7 nuclei exploit-payload denylist, OWN ownership
#     gate for public/cloud targets, AI-3 approvals bound to argsSha256 (+ engagementId)
#
# Usage:
#   invoke-safescan.sh --tool nmap --target 10.20.5.0/24 [--tier 1] [--task-id ID]
#       [--scope ./engagement/scope.json] [--engagement ./engagement]
#       [--output-file FILE] [--dry-run | --check-only]
#       [--args "-sV -T3"]  [-- -sV -T3 ...]
# Tool arguments after "--" are passed exactly as given (preferred). --args is split
# on whitespace only (no globbing, no quote processing) for backward compatibility.
#
# Exit codes: 0 = approved and (if executed) the tool exited 0; 2 = denied by policy
# (reserved: never a tool result); 10 = the tool itself exited 2 (e.g. an argparse usage error);
# 1 = usage/environment error; any other value = the tool's own exit code. The raw tool exit
# code is always kept in the manifest entry and the DONE log line.
set -uo pipefail
set -f

TOOL=""; TARGET=""; ARGS_STR=""; TIER=1; TASKID=""; SCOPE="./engagement/scope.json"; ENGDIR="./engagement"
DRY=0; CHECK=0; OUTFILE=""
ARGV=()
need_val() { [[ $# -ge 2 ]] || { echo "missing value for $1" >&2; exit 1; }; }
while [[ $# -gt 0 ]]; do
  case "$1" in
    --tool) need_val "$@"; TOOL="$2"; shift 2;;
    --target) need_val "$@"; TARGET="$2"; shift 2;;
    --args) need_val "$@"; ARGS_STR="$2"; shift 2;;
    --tier) need_val "$@"; TIER="$2"; shift 2;;
    --task-id) need_val "$@"; TASKID="$2"; shift 2;;
    --scope) need_val "$@"; SCOPE="$2"; shift 2;;
    --engagement) need_val "$@"; ENGDIR="$2"; shift 2;;
    --output-file) need_val "$@"; OUTFILE="$2"; shift 2;;
    --dry-run) DRY=1; shift;;
    --check-only) CHECK=1; shift;;
    --) shift; while [[ $# -gt 0 ]]; do ARGV+=("$1"); shift; done;;
    *) echo "Unknown arg: $1" >&2; exit 1;;
  esac
done
if [[ -n "$ARGS_STR" ]]; then
  read -r -a _split <<< "$ARGS_STR"
  ARGV=(${_split[@]+"${_split[@]}"} ${ARGV[@]+"${ARGV[@]}"})
fi
[[ "$TIER" =~ ^[123]$ ]] || { echo "--tier must be 1, 2 or 3" >&2; exit 1; }
[[ -n "$TOOL" && -n "$TARGET" ]] || { echo "--tool and --target are required" >&2; exit 1; }
command -v jq >/dev/null 2>&1 || { echo "jq is required" >&2; exit 1; }
NL=$'\n'; CR=$'\r'
# Windows bash (Git Bash/MSYS2/Cygwin) with a native jq.exe: jq writes text-mode CRLF, so every value read
# back from it would end in '\r' (subcommand/flag lists, denylist ids, timestamps, engagementId) and the
# policy checks would silently compare against the wrong strings. jq -b/--binary writes plain LF there.
# A jq.exe without -b gets its CRs stripped instead (values containing CR are refused by the guard anyway).
case "$(uname -s 2>/dev/null)" in
  MINGW*|MSYS*|CYGWIN*)
    if [[ "$(command jq -b -n '"x"' 2>/dev/null)" == '"x"' ]]; then
      jq() { command jq -b "$@"; }
    else
      jq() { command jq "$@" | tr -d '\r'; }   # pipefail keeps jq's own exit status (-e checks)
    fi;;
esac
GUARD_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" 2>/dev/null && pwd -P)
DATA_GUARD_DIR="$GUARD_DIR/../../data/guard"

# ---- Approval argument binding (AI-3, requirement row 6) ----------------------
# Canonical argument-vector hash, identical to Invoke-SafeScan.ps1, runner/Get-ArgsSha256.ps1 and
# tools/axoltek/guard/args_hash.py: each argument followed by one NUL byte, SHA-256, lower-case hex.
# It covers the arguments the CALLER passed, before the guard adds its own safety arguments.
args_sha256() {
  local a
  { for a in ${ARGV[@]+"${ARGV[@]}"}; do printf '%s\0' "$a"; done; } |
    { if command -v sha256sum >/dev/null 2>&1; then sha256sum; else shasum -a 256; fi; } | awk '{print $1}'
}
ARGS_SHA=$(args_sha256)
[[ "$ARGS_SHA" =~ ^[0-9a-f]{64}$ ]] || { echo "DENIED: cannot hash the tool arguments for approval binding (sha256sum/shasum missing)" >&2; exit 2; }
# Values of these flags are secrets (a self-hosted interactsh token): never shown, logged or stored
display_argline() {
  local out="" i=0 n=${#ARGV[@]} a fn
  while (( i < n )); do
    a="${ARGV[i]}"; fn="${a%%=*}"; fn="${fn#-}"; fn="${fn#-}"
    if [[ "$a" == -* && ( "$fn" == "itoken" || "$fn" == "interactsh-token" ) ]]; then
      if [[ "$a" == *=* ]]; then out="$out ${a%%=*}=***"; else out="$out $a"; (( i + 1 < n )) && { out="$out ***"; i=$((i + 1)); }; fi
    else
      out="$out $a"
    fi
    i=$((i + 1))
  done
  printf '%s' "${out# }"
}

# ---- Logging / denial -------------------------------------------------------
# Returns non-zero when the append-only log could not be written
log() {
  local f="$ENGDIR/activity-log.md" m="${1//$NL/ }"
  m="${m//$CR/ }"
  mkdir -p "$ENGDIR" 2>/dev/null || return 1
  [[ -f "$f" ]] || printf '# Activity Log (append-only)\n\n' >> "$f" || return 1
  printf -- '- %s  %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$m" >> "$f"
}
log_required() { log "$1" || { echo "DENIED: the append-only activity log is not writable (fail closed)" >&2; exit 2; }; }
deny() {
  local r="${1//$NL/ }"
  echo "DENIED: ${r//$CR/ }" >&2
  log "DENIED  tier=$TIER tool=$TOOL target=$TARGET task=$TASKID reason=$r" || true
  exit 2
}
# Planning (--dry-run) only warns; a real run or --check-only is an authorization decision and denies
PLANONLY=0; (( DRY == 1 && CHECK == 0 )) && PLANONLY=1
# PLAN_WARNS: the plan line says WOULD BE REFUSED instead of APPROVED when a real run would deny.
PLAN_WARNS=0
deny_or_warn() { if (( PLANONLY )); then PLAN_WARNS=$((PLAN_WARNS + 1)); echo "WARN [DryRun]: $1" >&2; else deny "$1"; fi; }

[[ -f "$SCOPE" ]] || deny "scope file not found at $SCOPE (fail closed)"
jq -e 'type == "object"' "$SCOPE" >/dev/null 2>&1 || deny "scope.json is not valid JSON"
sj() { jq -r "$1" "$SCOPE"; }   # scalar from scope (filters below always yield strings)

# ---- Helpers ----------------------------------------------------------------
lc() { printf '%s' "$1" | tr '[:upper:]' '[:lower:]'; }
# One "same person" rule everywhere (Python governance.person_key, Invoke-SafeScan.ps1, run-engagement.ps1,
# gui_server.py, easy-run.ps1): lower-case, then drop every character that is not a letter or digit, so
# 'Jane Doe' = 'jane  doe' = 'Jane.Doe' = 'JaneDoe'. bash cannot NFKC-normalise, so the key is built in
# the C locale: every non-ASCII byte is dropped (fail closed - a fullwidth or non-Latin-only name yields
# an EMPTY key, which callers refuse as 'no named person'; use an ASCII transliteration for Tier 3 here).
pkey() { local LC_ALL=C s; s=$(printf '%s' "$1" | LC_ALL=C tr '[:upper:]' '[:lower:]'); printf '%s' "${s//[^a-z0-9]/}"; }
# hasname: true when a name has any character left after dropping ASCII whitespace/punctuation/control
# (non-ASCII letters count), so '-' / '...' are refused as 'no name' at every tier.
hasname() { local LC_ALL=C s="$1"; s="${s//[[:space:][:punct:][:cntrl:]]/}"; [[ -n "$s" ]]; }
# Case-insensitive ERE match (PowerShell -match semantics). Returns 2 for an invalid pattern.
imatch() { local r; shopt -s nocasematch; [[ "$1" =~ $2 ]]; r=$?; shopt -u nocasematch; return $r; }

# Canonical dotted quad only: no leading zeros (inet_aton reads 012 as octal, SEC-26)
is_ipv4() {
  [[ "$1" =~ ^(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})$ ]] || return 1
  local i; for i in 1 2 3 4; do (( 10#${BASH_REMATCH[i]} <= 255 )) || return 1; done
}
is_cidr() {
  [[ "$1" =~ ^([0-9.]+)/([0-9]|[12][0-9]|3[0-2])$ ]] || return 1
  is_ipv4 "${BASH_REMATCH[1]}"
}
# Anything a resolver or scanner could read as a numeric IPv4 literal (octal/hex/short/integer)
looks_like_ip() { [[ "$1" =~ ^(0[xX][0-9a-fA-F]*|[0-9]+)(\.(0[xX][0-9a-fA-F]*|[0-9]+)){0,3}(/[0-9]+)?$ ]]; }
looks_like_ipv6() { local c="${1//[^:]/}"; [[ "$1" == \[* || ${#c} -ge 2 ]]; }
is_hostname() {
  (( ${#1} <= 253 )) && [[ "$1" =~ [A-Za-z] ]] &&
    [[ "$1" =~ ^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.?$ ]]
}
ip2int() { local IFS=.; local a b c d; read -r a b c d <<< "$1"; echo $(( (10#$a<<24) + (10#$b<<16) + (10#$c<<8) + 10#$d )); }
# "lo hi" for a canonical IPv4 or CIDR; fails for anything else
range_of() {
  local v="$1" n b m lo
  if is_ipv4 "$v"; then n=$(ip2int "$v"); echo "$n $n"; return 0; fi
  is_cidr "$v" || return 1
  n="${v%/*}"; b=$((10#${v#*/}))
  m=$(( b == 0 ? 0 : (0xFFFFFFFF << (32 - b)) & 0xFFFFFFFF ))
  lo=$(( $(ip2int "$n") & m ))
  echo "$lo $(( lo | (~m & 0xFFFFFFFF) ))"
}
range_contained() { local a1 a2 b1 b2; read -r a1 a2 <<< "$1"; read -r b1 b2 <<< "$2"; (( a1 >= b1 && a2 <= b2 )); }
range_overlaps()  { local a1 a2 b1 b2; read -r a1 a2 <<< "$1"; read -r b1 b2 <<< "$2"; (( a1 <= b2 && b1 <= a2 )); }

# "example.com" = that exact name; "*.example.com" = any subdomain (not the apex). Case-insensitive.
name_matches() {
  local n e; n=$(lc "${1%.}"); e=$(lc "${2%.}")
  [[ -n "$n" && -n "$e" ]] || return 1
  if [[ "$e" == \*.* ]]; then local suf="${e#\*}"; [[ ${#n} -gt ${#suf} && "$n" == *"$suf" ]]; return; fi
  [[ "$n" == "$e" ]]
}
# IPv4 addresses of a name, one per line. Non-zero when it does not resolve (callers fail closed).
resolve_v4() {
  local out="" ip ok=""
  if command -v getent >/dev/null 2>&1; then out=$(getent ahostsv4 "$1" 2>/dev/null | awk '{print $1}' | sort -u)
  elif command -v dscacheutil >/dev/null 2>&1; then out=$(dscacheutil -q host -a name "$1" 2>/dev/null | awk '/^ip_address:/{print $2}' | sort -u)
  elif command -v host >/dev/null 2>&1; then out=$(host -t A "$1" 2>/dev/null | awk '/has address/{print $NF}' | sort -u)
  else return 2; fi
  while IFS= read -r ip; do [[ -n "$ip" ]] && is_ipv4 "$ip" && { printf '%s\n' "$ip"; ok=1; }; done <<< "$out"
  [[ -n "$ok" ]]
}
# Special-use IPv4 space a scoped NAME must never silently point at (DNS rebinding / internal pivot).
# Prints the label (status 0) for such an address; status 1 for a public address.
special_use_label() {
  local r e
  r=$(range_of "$1") || { echo "unparseable address"; return 0; }
  for e in "0.0.0.0/8|0.0.0.0/8 this-network" "10.0.0.0/8|10.0.0.0/8 RFC1918" "100.64.0.0/10|100.64.0.0/10 CGNAT" \
           "127.0.0.0/8|127.0.0.0/8 loopback" "169.254.0.0/16|169.254.0.0/16 link-local/cloud metadata" \
           "172.16.0.0/12|172.16.0.0/12 RFC1918" "192.168.0.0/16|192.168.0.0/16 RFC1918" \
           "224.0.0.0/4|224.0.0.0/4 multicast" "240.0.0.0/4|240.0.0.0/4 reserved/broadcast"; do
    range_contained "$r" "$(range_of "${e%%|*}")" && { echo "${e#*|}"; return 0; }
  done
  return 1
}
# Zone-qualified ISO 8601 only (trailing Z or +hh:mm/-hh:mm, DOM-14); prints epoch seconds
to_epoch() {
  local v="$1" base off out
  [[ "$v" =~ ^([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2})(:[0-9]{2})?(\.[0-9]+)?(Z|[+-][0-9]{2}:[0-9]{2})$ ]] || return 1
  base="${BASH_REMATCH[1]}${BASH_REMATCH[2]:-:00}"; off="${BASH_REMATCH[4]}"
  [[ "$off" == "Z" ]] && off="+00:00"
  if out=$(date -u -d "${base}${off}" +%s 2>/dev/null) && [[ "$out" =~ ^-?[0-9]+$ ]]; then echo "$out"; return 0; fi
  if out=$(date -u -j -f '%Y-%m-%dT%H:%M:%S%z' "${base}${off/:/}" +%s 2>/dev/null) && [[ "$out" =~ ^-?[0-9]+$ ]]; then echo "$out"; return 0; fi
  return 1
}
# Values given to any of the space-separated option names (dashes stripped), one per line
flag_values() {
  local names=" $1 " i=0 n=${#ARGV[@]} a nm
  while (( i < n )); do
    a="${ARGV[i]}"
    if [[ "$a" == -* ]]; then
      nm="${a%%=*}"; nm="${nm#-}"; nm="${nm#-}"
      if [[ "$names" == *" $nm "* ]]; then
        if [[ "$a" == *=* ]]; then printf '%s\n' "${a#*=}"; elif (( i + 1 < n )); then printf '%s\n' "${ARGV[i+1]}"; fi
      fi
    fi
    i=$((i + 1))
  done
}
sha_file() {
  [[ -f "$1" ]] || { echo ""; return; }
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then shasum -a 256 "$1" | awk '{print $1}'
  else echo ""; fi
}
sha_text() {
  if command -v sha256sum >/dev/null 2>&1; then printf '%s' "$1" | sha256sum | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then printf '%s' "$1" | shasum -a 256 | awk '{print $1}'
  else echo ""; fi
}
US=$'\037'   # field separator for jq output (never collapses empty fields)

# ---- Stop conditions ----------------------------------------------------------
for sf in "$ENGDIR/STOP" "$(sj '.stopFlagPath // "" | tostring')"; do
  [[ -n "$sf" && -e "$sf" ]] && deny "STOP flag present at $sf"
done

# Retention (DOM-15): an engagement past its destroy-by date is closed out, never scanned again. Applies to
# --dry-run and --check-only as well. A malformed retention.json fails closed. No retention.json = no date recorded.
RETFILE="$ENGDIR/retention.json"
if [[ -e "$RETFILE" ]]; then
  CLOSEOUT_HINT="Close it out with: tools\\new-engagement.ps1 -EngagementDir \"$ENGDIR\" -Archive -ArchiveDestination <non-synced folder> [-DestroyAfterArchive] (see docs/DATA-HANDLING.md). Only a human may move destroyBy, and only if the contract allows it."
  jq -e 'type == "object"' "$RETFILE" >/dev/null 2>&1 || deny "retention.json at $RETFILE is not valid JSON (fail closed). Fix it, or $CLOSEOUT_HINT"
  DESTROY_BY=$(jq -r '.destroyBy // "" | tostring' "$RETFILE")
  if ! [[ "$DESTROY_BY" =~ ^([0-9]{4})-([0-9]{2})-([0-9]{2})$ ]] || (( 10#${BASH_REMATCH[2]} < 1 || 10#${BASH_REMATCH[2]} > 12 || 10#${BASH_REMATCH[3]} < 1 || 10#${BASH_REMATCH[3]} > 31 )); then
    deny "retention.json destroyBy '$DESTROY_BY' is missing or not a yyyy-MM-dd date (fail closed). Fix it, or $CLOSEOUT_HINT"
  fi
  # yyyy-MM-dd strings compare in date order; "today" is the local date, as in Invoke-SafeScan.ps1
  [[ "$DESTROY_BY" < "$(date +%Y-%m-%d)" ]] && deny "engagement retention has ended: retention.json destroyBy $DESTROY_BY is in the past, so no further scans are allowed. $CLOSEOUT_HINT"
fi

# Authorization basics (defence in depth; Test-Scope.ps1 is the full linter)
AUTHBY=$(sj '.authorizedBy // "" | tostring')
if [[ -z "${AUTHBY//[[:space:]]/}" ]] || imatch "$AUTHBY" '^[[:space:]]*(REPLACE|EXAMPLE|TODO|TBD|CHANGEME)([^A-Za-z0-9_]|$)'; then
  deny_or_warn "scope.authorizedBy is empty or a template placeholder ('$AUTHBY')"
fi

# ---- Testing window: mandatory, zone-qualified, blackouts honoured (DOM-14) ----
window_issue() {
  local ws we s e now bs be br bse bee
  ws=$(sj '.window.start // "" | tostring'); we=$(sj '.window.end // "" | tostring')
  [[ -n "$ws" && -n "$we" ]] || { echo "testing window is mandatory (window.start and window.end; fail closed)"; return 0; }
  s=$(to_epoch "$ws") || { echo "window.start '$ws' is unparseable or has no explicit time zone offset (e.g. 2026-08-01T18:00:00+12:00)"; return 0; }
  e=$(to_epoch "$we") || { echo "window.end '$we' is unparseable or has no explicit time zone offset (e.g. 2026-08-15T06:00:00+12:00)"; return 0; }
  (( e > s )) || { echo "window.end is not after window.start"; return 0; }
  now=$(date -u +%s)
  (( now < s )) && { echo "testing window has not started ($ws)"; return 0; }
  (( now > e )) && { echo "testing window has expired ($we)"; return 0; }
  while IFS="$US" read -r bs be br; do
    bse=$(to_epoch "$bs") && bee=$(to_epoch "$be") || { echo "window.blackouts entry '$bs'..'$be' is unparseable or zone-less (fail closed)"; return 0; }
    (( now >= bse && now <= bee )) && { echo "inside a blackout period ($bs .. $be) $br"; return 0; }
  done < <(jq -r '(.window.blackouts // []) | if type == "array" then .[] else empty end | select(type == "object")
                  | [(.start // "" | tostring), (.end // "" | tostring), (.reason // "" | tostring)] | map(gsub("[\r\n\u001f]"; " ")) | join("\u001f")' "$SCOPE")
  return 1
}
if WI=$(window_issue); then deny_or_warn "$WI"; fi

# ---- Hard rate ceiling (DOM-16) -------------------------------------------------
RATE_RAW=$(sj '.maxRatePps // "" | tostring')
if [[ -z "$RATE_RAW" ]]; then CAP=1000
elif [[ "$RATE_RAW" =~ ^[1-9][0-9]{0,8}$ ]]; then CAP=$((10#$RATE_RAW))
else deny "scope.maxRatePps '$RATE_RAW' is not a positive integer"; fi
(( CAP <= 5000 )) || deny "scope.maxRatePps $CAP exceeds the 5000 pps hard cap"

# ---- Tier-3 Prohibited (destructive) argument screen -----------------------------
ARGLINE=$(display_argline)
SCREEN=""
i=0; n=${#ARGV[@]}
while (( i < n )); do
  a="${ARGV[i]}"; SCREEN="$SCREEN $a"
  # values of exclusion/output flags are not screened as prose (CQ-03)
  case "$a" in -etags|-exclude-tags|-o|-oN|-oG|-oX|-oA|--exclude|-jsonl-output) i=$((i + 1));; esac
  i=$((i + 1))
done
PROHIBITED=('--script=?dos' '(^|[^A-Za-z0-9_])dos([^A-Za-z0-9_]|$)' 'ddos' '--min-rate[[:space:]]*[1-9][0-9]{4,}'
            'vulscan.*exploit' '-T5' 'flood' 'stress' '--drop-table' 'rm[[:space:]]+-rf')
if (( TIER == 1 )); then
  PROHIBITED+=('(^|[^A-Za-z0-9_])brute([^A-Za-z0-9_]|$)' '(^|[^A-Za-z0-9_])exploit([^A-Za-z0-9_]|$)' '-sC([^A-Za-z0-9_]|$).*unsafe' '--fuzz')
fi
while IFS= read -r p; do [[ -n "$p" ]] && PROHIBITED+=("$p"); done < <(jq -r '(.prohibitedPatterns // []) | if type == "array" then .[] else empty end | tostring' "$SCOPE")
for p in "${PROHIBITED[@]}"; do
  imatch "$SCREEN" "$p"; rc=$?
  (( rc == 0 )) && deny "argument matches prohibited pattern '$p' for Tier $TIER -> '$ARGLINE'"
  (( rc == 2 )) && deny "prohibited pattern '$p' is not a valid regular expression (fail closed)"
done

# ---- Tool allowlist + derived minimum tier (caller cannot under-declare) ----------
case "$TOOL" in */*|*\\*) deny "tool '$TOOL' must be a bare allowlisted name (PATH tool), not a path";; esac
TOOL_LEAF=$(lc "$TOOL"); TOOL_LEAF="${TOOL_LEAF%.exe}"
NMAP_VF="p e S g T oN oG oX oA oS oM top-ports port-ratio exclude exclude-ports script script-args script-timeout max-rate min-rate max-retries host-timeout source-port data-length data data-string version-intensity min-hostgroup max-hostgroup min-parallelism max-parallelism min-rtt-timeout max-rtt-timeout initial-rtt-timeout scan-delay max-scan-delay ttl mtu stylesheet datadir dns-servers max-os-tries spoof-mac scanflags stats-every servicedb versiondb"
NUCLEI_VF="t templates tags etags exclude-tags et exclude-templates it include-templates itags include-tags w workflows tc template-condition tu template-url wu workflow-url id template-id eid exclude-id s severity es exclude-severity pt type ept exclude-type a author o output rl rate-limit rlm rate-limit-minute c concurrency bs bulk-size timeout retries H header V var eh exclude-hosts mhe max-host-error ss scan-strategy me markdown-export se sarif-export je json-export jle jsonl-export ai iserver interactsh-server itoken interactsh-token"
# Defensive read-only tools (S-2): policy from data/guard/defensive-tools.json, shared with Invoke-SafeScan.ps1.
# Missing/unreadable file = not allowlisted (fail closed). DEF_SPEC holds the tool's spec as compact JSON.
DEF_FILE="$DATA_GUARD_DIR/defensive-tools.json"
DEF_SPEC=""; MULTI_FLAGS=""
def_load() {
  [[ -f "$DEF_FILE" ]] || return 1
  DEF_SPEC=$(jq -c --arg t "$1" '.tools as $T | ($T[$t] // empty) | if has("aliasOf") then ($T[.aliasOf] // empty | select(has("aliasOf") | not)) else . end' "$DEF_FILE" 2>/dev/null) || DEF_SPEC=""
  [[ -n "$DEF_SPEC" && "$DEF_SPEC" != "null" ]]
}
dj() { jq -r "$1" <<< "$DEF_SPEC"; }                         # scalar/lines from the tool spec
djf() { jq -r --arg f "$2" "$1" <<< "$DEF_SPEC"; }          # same, with $f bound to a flag name
HTTPX_VF="o output rl rate-limit rlm t threads timeout retries H header p ports path mc match-code fc filter-code"
case "$TOOL_LEAF" in
  # nmap: -sI (idle-scan zombie), -b (FTP bounce relay) and --proxies also send traffic to hosts other than --target
  nmap)   MIN_TIER=1; TARGET_FLAGS='^-{1,2}(iL|iR|resu|excludef|script-args-f|sI|prox|b$)'; VALUE_FLAGS="$NMAP_VF";;
  nuclei) MIN_TIER=1; TARGET_FLAGS='^-{1,2}(u|target|l|list|resume|uncover|uc|uq|uncover-query|uncover-engine|ue)$'; VALUE_FLAGS="$NUCLEI_VF";;
  httpx)  MIN_TIER=1; TARGET_FLAGS='^-{1,2}(u|target|l|list|resume|rr|request)$'; VALUE_FLAGS="$HTTPX_VF";;
  hydra|medusa|ncrack|crackmapexec|netexec|kerbrute|aireplay-ng|mdk4|sqlmap|responder)
          # no value-flag table: every bare token is denied (fail closed)
          MIN_TIER=2; TARGET_FLAGS='^-{1,2}(M|H|iL|l|list)$'; VALUE_FLAGS="";;
  *.ps1)  deny "PowerShell validation scripts run only through Invoke-SafeScan.ps1 (pwsh), not the bash guard";;
  *)      if def_load "$TOOL_LEAF"; then
            # defensive tool: bare tokens other than its subcommand and flag values are denied as targets
            MIN_TIER=$(dj '.minTier // 1'); [[ "$MIN_TIER" =~ ^[1-3]$ ]] || MIN_TIER=1
            TARGET_FLAGS='^$'; VALUE_FLAGS=$(dj '(.valueFlags // []) | join(" ")'); MULTI_FLAGS=$(dj '(.multiValueFlags // []) | join(" ")')
          else
            deny "tool '$TOOL_LEAF' is not in the guard allowlist (fail closed)"
          fi;;
esac
raise_tier() { (( $1 > MIN_TIER )) && MIN_TIER=$1; return 0; }
# nmap parses its argv with getopt_long_only: a single-dash token that is not a long option is
# a CLUSTER of short options, and a short option's value may be attached (-bhost, -nbhost, -6n,
# -D1.2.3.4). Exact long names below are treated as long options; every other single-dash token
# is walked character by character with nmap's short-option spec (fail closed on unknown letters).
NMAP_LONG=" open packet-trace reason traceroute iflist append-output noninteractive stylesheet webxml no-stylesheet privileged unprivileged send-eth send-ip badsum data data-string data-length ip-options ttl randomize-hosts spoof-mac source-port mtu scanflags top-ports port-ratio allports version-intensity version-light version-all version-trace osscan-limit osscan-guess max-os-tries script script-args script-trace script-updatedb script-help script-timeout min-hostgroup max-hostgroup min-parallelism max-parallelism min-rtt-timeout max-rtt-timeout initial-rtt-timeout max-retries host-timeout scan-delay max-scan-delay min-rate max-rate defeat-rst-ratelimit defeat-icmp-ratelimit nsock-engine dns-servers system-dns resolve-all unique exclude exclude-ports discovery-ignore-rst disable-arp-ping datadir servicedb versiondb stats-every log-errors release-memory oN oX oS oG oA oM oH rH vv ff "
# body has_next next -> sets NS_REASON (non-empty = deny), NS_CONSUME (value is the next argv element), NS_VALUE
nmap_short() {
  local body="$1" k c rest
  NS_REASON=""; NS_CONSUME=0; NS_VALUE=""
  for (( k = 0; k < ${#body}; k++ )); do
    c="${body:k:1}"; rest="${body:k+1}"
    case "$c" in
      6) NS_REASON="nmap -6 (IPv6) in '-$body' is not supported by the scope guard (fail closed)"; return;;
      b) NS_REASON="nmap -b (FTP bounce relay) in '-$body' sends traffic to a host other than --target"; return;;
      [46AFfhInRrVq]) continue;;
      [dOPv])
        # optional-argument letters take only an attached value, never the next argv element
        [[ "$rest" == *[6b]* ]] && NS_REASON="nmap option cluster '-$body' is ambiguous (contains 6/b after -$c; fail closed)"
        NS_VALUE="$rest"; return;;
      [DegiMmopSsT])
        if [[ -z "$rest" ]]; then
          (( $2 )) || { NS_REASON="flag '-$body' is missing its value"; return; }
          rest="$3"; NS_CONSUME=1
        fi
        [[ "$c" == "i" && "$rest" == [LR]* ]] && { NS_REASON="target-injecting flag '-$body' (-iL/-iR) is not allowed; pass targets via --target only"; return; }
        [[ "$c" == "s" && "$rest" == I* ]] && { NS_REASON="nmap -sI (idle-scan zombie) in '-$body' sends traffic to a host other than --target"; return; }
        [[ "$c" == "T" ]] && imatch "$rest" '^(5|insane)' && { NS_REASON="timing template T5/insane is prohibited"; return; }
        NS_VALUE="$rest"; return;;
      *) NS_REASON="nmap option '-$body' is neither a known long option nor a valid short-option cluster (use the --long form)"; return;;
    esac
  done
}
if [[ "$TOOL_LEAF" == "nmap" ]]; then
  # nmap adds up every --script (getopt_long_only also accepts -script); collect them all
  i=0
  while (( i < n )); do
    a="${ARGV[i]}"
    if [[ "$a" =~ ^-{1,2}script(=|$) ]]; then
      if [[ "$a" == *=* ]]; then sv="${a#*=}"; elif (( i + 1 < n )); then sv="${ARGV[i+1]}"; else sv=""; fi
      # boolean expressions / wildcards can select any script: Tier 2
      if [[ "$sv" =~ [*+()] ]] || imatch "$sv" '(^|[[:space:]])(or|and|not)([[:space:]]|$)'; then raise_tier 2; fi
      for sc in $(printf '%s' "$sv" | tr ',' ' '); do
        case "$sc" in default|safe|version|banner|ssl-enum-ciphers|http-title) ;; *) raise_tier 2;; esac
      done
    fi
    i=$((i + 1))
  done
  imatch "$ARGLINE" 'newtargets' && deny "nmap script argument 'newtargets' would add targets outside --target"
fi
if [[ "$TOOL_LEAF" == "nuclei" ]]; then
  # template modes that fuzz, run local code/browsers, chain workflows or contact their own hosts: Tier 2
  NUC_T2=" dast fuzz code headless itags include-tags it include-templates w workflows tc template-condition esc enable-self-contained tu template-url wu workflow-url ai "
  i=0
  while (( i < n )); do
    a="${ARGV[i]}"
    if [[ "$a" == -* ]]; then
      nn="${a%%=*}"; nn="${nn#-}"; nn="${nn#-}"
      if [[ "$NUC_T2" == *" $nn "* ]]; then raise_tier 2
      elif [[ " t templates tags id template-id " == *" $nn "* ]]; then
        if [[ "$a" == *=* ]]; then nv="${a#*=}"; elif (( i + 1 < n )); then nv="${ARGV[i+1]}"; else nv=""; fi
        imatch "$nv" 'dast|fuzz|intrusive|brute|dos' && raise_tier 2
      fi
    fi
    i=$((i + 1))
  done
fi
# ---- Defensive read-only tools (S-2): subcommand, flag validators, live-verification gate ----
# TARGET_KIND: network (scope-checked below), path (local filesystem), image (container reference) or
# cloud ('<provider>:<account id>' listed in scope.cloudAccounts). Only these tools set a non-network kind.
TARGET_KIND="network"; TARGET_VIA="positional"; SUB_TOKENS=0; DEF_SUB=""; DEF_VERIFY=0
DEF_SEEN=" "; DV_NAMES=(); DV_VALUES=()
in_list() { [[ " $2 " == *" $1 "* ]]; }     # word $1 in space-separated list $2 (case-sensitive)
if [[ -n "$DEF_SPEC" ]]; then
  case "$(uname -s 2>/dev/null)" in Darwin) PLAT=macos;; *) PLAT=linux;; esac
  [[ "$(djf '(.platforms // []) | index($f) != null' "$PLAT")" == "true" ]] || deny "$TOOL_LEAF runs only on $(dj '(.platforms // []) | join("/")') (this guard runs on $PLAT; use Invoke-SafeScan.ps1 on Windows)"
  # Subcommand: the longest declared token sequence that prefixes the args ('(none)' = no subcommand)
  BEST=""; BEST_LEN=-1
  while IFS= read -r sub; do
    [[ -z "$sub" ]] && continue
    if [[ "$sub" == "(none)" ]]; then toks=(); else read -r -a toks <<< "$sub"; fi
    (( ${#toks[@]} <= n )) || continue
    ok=1; k=0
    while (( k < ${#toks[@]} )); do [[ "${ARGV[k]}" == "${toks[k]}" ]] || { ok=0; break; }; k=$((k + 1)); done
    if (( ok && ${#toks[@]} > BEST_LEN )); then BEST="$sub"; BEST_LEN=${#toks[@]}; fi
  done < <(dj '.subcommands | keys[]')
  [[ -n "$BEST" ]] || deny "$TOOL_LEAF needs one of its allowed read-only subcommands first ($(dj '.subcommands | keys | join(", ")'))"
  DEF_SUB="$BEST"; SUB_TOKENS=$BEST_LEN
  TARGET_KIND=$(djf '.subcommands[$f].targetKind // ""' "$DEF_SUB"); TARGET_VIA=$(djf '.subcommands[$f].targetVia // "positional"' "$DEF_SUB")
  case "$TARGET_KIND" in network|path|image|cloud) ;; *) deny "$TOOL_LEAF subcommand '$DEF_SUB' has an unknown targetKind '$TARGET_KIND' in $DEF_FILE (fail closed)";; esac
  ALLOWED=$(dj '(.allowedFlags // []) | join(" ")')
  # denyArgPrefixes: kingpin (trufflehog) expands any '@file' argument into more arguments read from that
  # file, which would bypass every check here. argparse: the tool accepts unambiguous long-option
  # abbreviations (--output-buck = --output-bucket) and attached/combined short options (-Bbucket, -bB x).
  ARG_PFX=$(dj '(.denyArgPrefixes // [])[]'); ARGPARSE=$(dj '.argparse == true')
  DENIED_KEYS=$(dj '(.deniedFlags // {}) | keys[]'); LVD0=$(dj '.liveVerification.disableFlag // empty')
  i=$SUB_TOKENS
  while (( i < n )); do
    a="${ARGV[i]}"
    while IFS= read -r pfx; do
      [[ -n "$pfx" && "$a" == "$pfx"* ]] && deny "$TOOL_LEAF argument '$a' starts with '$pfx', which the tool expands into further arguments from a file (fail closed)"
    done <<< "$ARG_PFX"
    if [[ "$a" == -* ]]; then
      fn="${a%%=*}"; fn="${fn#-}"; fn="${fn#-}"
      DEF_SEEN="$DEF_SEEN$fn "
      fv=""; hasv=0
      if [[ "$a" == *=* ]]; then fv="${a#*=}"; hasv=1
      elif in_list "$fn" "$VALUE_FLAGS" && (( i + 1 < n )); then fv="${ARGV[i+1]}"; hasv=1; fi
      (( hasv )) && { DV_NAMES+=("$fn"); DV_VALUES+=("$fv"); }
      why=$(djf '.deniedFlags[$f] // empty' "$fn")
      [[ -n "$why" ]] && deny "$TOOL_LEAF flag '${a%%=*}' is refused: $why"
      if [[ "$ARGPARSE" == "true" ]]; then
        [[ "$a" != --* ]] && (( ${#fn} > 1 )) && deny "$TOOL_LEAF short option '${a%%=*}' carries an attached value or combined options; pass each option separately (-X value)"
        if [[ "$a" == --* ]]; then
          while IFS= read -r dk; do
            (( ${#dk} > 1 )) && [[ "$dk" != "$fn" && "$dk" == "$fn"* ]] && deny "$TOOL_LEAF flag '${a%%=*}' abbreviates the refused flag --$dk: $(djf '.deniedFlags[$f]' "$dk")"
          done <<< "$DENIED_KEYS"
        fi
      fi
      # kingpin negation (--no-<flag>) and an explicit value would turn the forced disable flag off again
      if [[ -n "$LVD0" ]] && { [[ "$fn" == "no-$LVD0" ]] || [[ "$fn" == "$LVD0" && "$a" == *=* && "${a#*=}" != "true" ]]; }; then
        deny "$TOOL_LEAF argument '$a' would re-enable live secret verification; use --$LVD0"
      fi
      if [[ -n "$ALLOWED" ]] && ! in_list "$fn" "$ALLOWED"; then deny "$TOOL_LEAF accepts only these flags: $ALLOWED (got '${a%%=*}')"; fi
      [[ -n "$(djf '.tier2Flags[$f] // empty' "$fn")" ]] && raise_tier 2
      rule=$(djf '.valueRules[$f] // empty' "$fn")
      if [[ -n "$rule" ]] && (( hasv )) && ! imatch "$fv" "$rule"; then deny "$TOOL_LEAF value '$fv' for '${a%%=*}' is not allowed (must match $rule)"; fi
      rule=$(djf '.valueDenyRules[$f] // empty' "$fn")
      if [[ -n "$rule" ]] && (( hasv )) && imatch "$fv" "$rule"; then deny "$TOOL_LEAF value '$fv' for '${a%%=*}' is refused (matches $rule)"; fi
    fi
    i=$((i + 1))
  done
  while IFS= read -r rf; do
    [[ -n "$rf" ]] && ! in_list "$rf" "$DEF_SEEN" && deny "$TOOL_LEAF requires --$rf (only that read-only mode is allowed)"
  done < <(dj '(.requiredFlags // [])[]')
  # Live secret verification calls third-party APIs with discovered secrets: never at Tier 1. Only when
  # explicitly requested, at Tier 2, with scope.<scopeOptIn>.enabled = true and an argsSha256-bound approval.
  LV_DISABLE=$(dj '.liveVerification.disableFlag // empty')
  if [[ -n "$LV_DISABLE" ]]; then
    LV_REQ=0
    while IFS= read -r rq; do [[ -n "$rq" ]] && in_list "$rq" "$DEF_SEEN" && LV_REQ=1; done < <(dj '(.liveVerification.requestFlags // [])[]')
    while IFS="$US" read -r rk rx; do
      [[ -z "$rk" ]] && continue
      k=0
      while (( k < ${#DV_NAMES[@]} )); do
        [[ "${DV_NAMES[k]}" == "$rk" ]] && imatch "${DV_VALUES[k]}" "$rx" && LV_REQ=1
        k=$((k + 1))
      done
    done < <(dj '(.liveVerification.requestValueRules // {}) | to_entries[] | "\(.key)\u001f\(.value)"')
    (( LV_REQ )) && in_list "$LV_DISABLE" "$DEF_SEEN" && deny "$TOOL_LEAF arguments both request and disable live secret verification"
    if (( LV_REQ )); then
      raise_tier 2
      OPTIN=$(dj '.liveVerification.scopeOptIn // ""')
      [[ "$(jq -r --arg k "$OPTIN" '((.[$k] // {}) | .enabled // false) == true' "$SCOPE")" == "true" ]] ||
        deny "$TOOL_LEAF live secret verification (it authenticates to third-party APIs with the discovered secrets) needs Tier 2 AND scope.json $OPTIN.enabled = true; run with --$LV_DISABLE instead"
      DEF_VERIFY=1
    fi
  fi
fi
(( TIER >= MIN_TIER )) || deny "$TOOL_LEAF $ARGLINE requires Tier $MIN_TIER (declared $TIER)"

# ---- No extra targets via args: everything must go through --target (SEC-02) ------
# A bare token is accepted only as the value consumed by a value-taking flag (separate form).
has_quote_or_nl() { case "$1" in *\"*|*"$NL"*|*"$CR"*) return 0;; esac; return 1; }
ADDR_RE='(^|,)[[:space:]]*([0-9]{1,3}(\.[0-9]{1,3}){3}(/[0-9]{1,2}|-[0-9]{1,3})?(,|$)|[a-z][a-z0-9+.-]*://)'
# GUARD-02 (parity with GUARD-01 in Invoke-SafeScan.ps1): flags that load a config/profile file or
# route traffic through a proxy/resolver are refused in EVERY form. Go flags (nuclei/httpx) are exact,
# case-sensitive names; nmap's getopt_long_only accepts unambiguous prefixes (matched by minimal prefix).
DENIED_NUCLEI=" config tp profile template-profile proxy p http-proxy resolvers r sf secret-file "
DENIED_HTTPX=" config proxy http-proxy resolvers r "
# Defensive tools: the leading subcommand token(s) (SUB_TOKENS, validated above) are not targets
i=$SUB_TOKENS
while (( i < n )); do
  a="${ARGV[i]}"; name="${a%%=*}"
  [[ "$a" == "--" || "$a" == "-" ]] && deny "argument '$a' ends option parsing; everything after it would be a target"
  if [[ "$a" == -* ]]; then
    dn="${name#-}"; dn="${dn#-}"
    if { [[ "$TOOL_LEAF" == "nuclei" && "$DENIED_NUCLEI" == *" $dn "* ]] || [[ "$TOOL_LEAF" == "httpx" && "$DENIED_HTTPX" == *" $dn "* ]]; }; then
      deny "$TOOL_LEAF flag '$name' is refused: it loads a config/profile file or routes traffic through another host, which bypasses --target scoping (GUARD-02)"
    fi
    if [[ "$TOOL_LEAF" == "nmap" && "$name" =~ ^-{1,2}(datad|ser|versiond|dn) ]]; then
      deny "nmap flag '$name' is refused: --datadir/--servicedb/--versiondb/--dns-servers load files or send traffic outside --target scoping (GUARD-02)"
    fi
  fi
  has_quote_or_nl "$a" && deny "argument '$a' contains quote or newline characters"
  imatch "$name" "$TARGET_FLAGS" && deny "target-injecting flag '$a' is not allowed; pass targets via --target only"
  [[ "$a" == -* ]] || deny "positional argument '$a' would be treated as an extra target"
  if [[ "$TOOL_LEAF" == "nmap" && "$a" != --* && "$NMAP_LONG" != *" ${name#-} "* ]]; then
    # short-option cluster (getopt_long_only): -bhost, -nbhost, -6n, -D1.2.3.4, -p 80
    hn=0; nx=""; (( i + 1 < n )) && { hn=1; nx="${ARGV[i+1]}"; }
    nmap_short "${a#-}" "$hn" "$nx"
    [[ -n "$NS_REASON" ]] && deny "$NS_REASON"
    (( NS_CONSUME )) && i=$((i + 1))
    has_quote_or_nl "$NS_VALUE" && deny "argument '$NS_VALUE' contains quote or newline characters"
    if imatch "$NS_VALUE" '(^|,)[[:space:]]*([0-9]{1,3}(\.[0-9]{1,3}){3}(/[0-9]{1,2}|-[0-9]{1,3})?(,|$)|[a-z][a-z0-9+.-]*://)'; then
      deny "argument '$a' carries a value '$NS_VALUE' that names an address; pass targets via --target only"
    fi
    i=$((i + 1)); continue
  fi
  if [[ "$a" == *=* ]]; then
    # GUARD-02: '--flag=value' gets the same value checks as the separate '--flag value' form
    v="${a#*=}"
    has_quote_or_nl "$v" && deny "argument '$a' contains quote or newline characters"
    if ! imatch "$name" '^-{1,2}(exclude|exclude-hosts|eh)$' &&
       ! { [[ "$TOOL_LEAF" == "nuclei" ]] && imatch "$name" '^-{1,2}(iserver|interactsh-server)$'; } &&
       imatch "$v" "$ADDR_RE"; then
      deny "argument '$a' carries a value '$v' that names an address; pass targets via --target only"
    fi
  fi
  if [[ "$a" != *=* ]]; then
    fl="${name#-}"; fl="${fl#-}"
    if [[ -n "$VALUE_FLAGS" && " $VALUE_FLAGS " == *" $fl "* ]]; then
      (( i + 1 < n )) || deny "flag '$a' is missing its value"
      i=$((i + 1)); v="${ARGV[i]}"
      has_quote_or_nl "$v" && deny "argument '$v' contains quote or newline characters"
      # an option value that names an address is a target unless it is an exclusion list (or nuclei's
      # self-hosted interactsh server, which the OAST gate below checks against scope.oast.server)
      if ! imatch "$a" '^-{1,2}(exclude|exclude-hosts|eh)$' &&
         ! { [[ "$TOOL_LEAF" == "nuclei" ]] && imatch "$a" '^-{1,2}(iserver|interactsh-server)$'; } &&
         imatch "$v" '(^|,)[[:space:]]*([0-9]{1,3}(\.[0-9]{1,3}){3}(/[0-9]{1,2}|-[0-9]{1,3})?(,|$)|[a-z][a-z0-9+.-]*://)'; then
        deny "argument '$v' after '$a' names an address; pass targets via --target only"
      fi
      # multi-value flags (prowler --checks a b c): every following bare token is a value, checked the same way
      if [[ -n "$MULTI_FLAGS" ]] && in_list "$fl" "$MULTI_FLAGS"; then
        while (( i + 1 < n )) && [[ "${ARGV[i+1]}" != -* ]]; do
          i=$((i + 1)); v="${ARGV[i]}"
          has_quote_or_nl "$v" && deny "argument '$v' contains quote or newline characters"
          imatch "$v" "$ADDR_RE" && deny "argument '$v' after '$a' names an address; pass targets via --target only"
        done
      fi
    fi
  fi
  i=$((i + 1))
done

# ---- Output files stay inside <engagement>/evidence or /assets (GUARD-04 parity) ----
# A tool-written output file must never overwrite the hash-chained evidence manifest, the activity log,
# scope/approvals/retention or anything outside the engagement's evidence/assets folders.
norm_path() {  # absolute, lexically normalised path (no symlink resolution; portable, no realpath -m)
  local p="$1" out="" seg
  [[ "$p" == /* ]] || p="$PWD/$p"
  local IFS='/'; local -a parts=() res=()
  read -r -a parts <<< "$p"
  for seg in "${parts[@]}"; do
    case "$seg" in
      ''|.) ;;
      ..) (( ${#res[@]} )) && unset 'res[${#res[@]}-1]';;
      *) res+=("$seg");;
    esac
  done
  out="/${res[*]-}"   # '-': an empty array is "unbound" under set -u in bash < 4.4 (macOS /bin/bash 3.2)
  printf '%s' "$out"
}
case "$TOOL_LEAF" in
  nmap) OUT_FLAGS=" oN oG oX oA oS oM oH ";;
  nuclei) OUT_FLAGS=" o output me markdown-export se sarif-export je json-export jle jsonl-export trace-log error-log srd store-resp-dir ";;
  httpx) OUT_FLAGS=" o output srd store-response-dir ";;
  gitleaks) OUT_FLAGS=" r report-path ";;
  prowler) OUT_FLAGS=" o output-directory log-file ";;
  scout|scoutsuite) OUT_FLAGS=" report-dir ";;
  testssl.sh|testssl) OUT_FLAGS=" jsonfile jsonfile-pretty csvfile htmlfile logfile outFile outfile oJ oj oC oH oL oA outprefix ";;
  trivy) OUT_FLAGS=" o output ";;
  osv-scanner) OUT_FLAGS=" output output-file ";;
  *) OUT_FLAGS="";;
esac
if [[ "$TOOL_LEAF" == "nmap" ]]; then
  for a in ${ARGV[@]+"${ARGV[@]}"}; do
    if [[ "$a" =~ ^-[46AFfhInRrVqv]*o[NXGSAMH]. && "$NMAP_LONG" != *" ${a#-} "* ]]; then
      deny "nmap output option '$a' carries an attached path; pass it separately ('-oN <path>') so the guard can confine it"
    fi
  done
fi
if [[ -n "$OUT_FLAGS" ]]; then
  ENG_NORM=$(norm_path "$ENGDIR"); SCOPE_NORM=$(norm_path "$SCOPE")
  i=0
  while (( i < n )); do
    a="${ARGV[i]}"
    if [[ "$a" == -* ]]; then
      on="${a%%=*}"; on="${on#-}"; on="${on#-}"
      if [[ "$OUT_FLAGS" == *" $on "* ]]; then
        ov=""
        if [[ "$a" == *=* ]]; then ov="${a#*=}"; elif (( i + 1 < n )); then ov="${ARGV[i+1]}"; fi
        if [[ -n "$ov" && "$ov" != "-" ]]; then
          imatch "$ov" '^[a-z][a-z0-9+.-]*://' && deny "output flag '${a%%=*}' value '$ov' is a URL; outputs must be files under the engagement evidence/assets folders"
          of=$(norm_path "$ov")
          [[ "$of" == "$ENG_NORM/evidence/"* || "$of" == "$ENG_NORM/assets/"* ]] ||
            deny "output path '$ov' for '${a%%=*}' is outside the engagement evidence/assets folders (GUARD-04)"
          leaf="${of##*/}"
          for nm in "$leaf" "$leaf.nmap" "$leaf.gnmap" "$leaf.xml"; do
            if [[ "$nm" != "$leaf" ]] && ! [[ "$TOOL_LEAF" == "nmap" && "$on" == "oA" ]]; then continue; fi
            case "$nm" in
              evidence-manifest.jsonl|evidence-manifest.json|activity-log.md|scope.json|approvals.json|retention.json|ownership-verification.json)
                deny "output path '$ov' for '${a%%=*}' would overwrite the protected engagement file '$nm' (GUARD-04)";;
            esac
          done
          [[ "$of" == "$SCOPE_NORM" ]] && deny "output path '$ov' would overwrite the scope file (GUARD-04)"
          [[ "$of" == */ownership/* ]] && deny "output path '$ov' points into the ownership cache folder (GUARD-04)"
        fi
      fi
    fi
    i=$((i + 1))
  done
fi

# ---- IPv6 is outside the guard's range math: refuse flags that switch tools to it (DOM-17) ----
for a in ${ARGV[@]+"${ARGV[@]}"}; do
  [[ "$TOOL_LEAF" == "nmap" && "$a" == "-6" ]] && deny "nmap -6 (IPv6) is not supported by the scope guard (fail closed)"
  [[ "$TOOL_LEAF" == "httpx" ]] && imatch "$a" '^-{1,2}(pa|probe-all-ips)(=|$)' && deny "httpx -probe-all-ips may reach IPv6/unscoped addresses (fail closed)"
done
if [[ "$TOOL_LEAF" == "nuclei" ]] && flag_values "iv ip-version" | grep -q 6; then
  deny "nuclei IPv6 scanning (-ip-version 6) is not supported by the scope guard (fail closed)"
fi

# ---- nuclei OAST (requirement row 17): never ProjectDiscovery's public interactsh servers ----
# A run either disables interactsh (-ni) or points -iserver at scope.oast.server (self-hosted, see
# runner/Start-Interactsh.ps1). Neither given: the guard adds -ni (or refuses when scope.oast.requireExplicit).
PUBLIC_OAST="oast.pro oast.live oast.site oast.online oast.fun oast.me interact.sh interactsh.com"
oast_host() { local h="$1"; h="${h#*://}"; h="${h%%[/?#]*}"; h="${h##*@}"; h="${h%:*}"; h="${h%.}"; lc "$h"; }
is_public_oast() { local d; for d in $PUBLIC_OAST; do [[ "$1" == "$d" || "$1" == *".$d" ]] && return 0; done; return 1; }
OAST_ADD_NI=0
if [[ "$TOOL_LEAF" == "nuclei" ]]; then
  OAST_CFG=$(sj '.oast.server // "" | tostring'); OAST_CFG_HOST=""
  [[ -n "${OAST_CFG//[[:space:]]/}" ]] && OAST_CFG_HOST=$(oast_host "$OAST_CFG")
  if [[ -n "$OAST_CFG_HOST" ]] && is_public_oast "$OAST_CFG_HOST"; then
    deny "scope.oast.server '$OAST_CFG' is a public ProjectDiscovery interactsh host; configure a self-hosted interactsh server (runner/Start-Interactsh.ps1)"
  fi
  NI=0; NIS=0
  for a in ${ARGV[@]+"${ARGV[@]}"}; do
    # -ni=false after a -ni would switch interactsh (and its public default servers) back on
    if imatch "$a" '^-{1,2}(ni|no-interactsh)=' && ! imatch "$a" '^-{1,2}(ni|no-interactsh)=true$'; then
      deny "nuclei '$a' would re-enable interactsh; use -ni (or -iserver <scope.oast.server>)"
    fi
    [[ "$a" =~ ^-{1,2}(ni|no-interactsh)(=true)?$ ]] && NI=1
  done
  while IFS= read -r iv; do
    NIS=1; ih=$(oast_host "$iv")
    if [[ -z "$ih" ]] || is_public_oast "$ih"; then
      deny "nuclei -iserver '$iv' is a public (or empty) interactsh/OAST host; target names would reach a third party. Use -ni, or a self-hosted server set in scope.oast.server (runner/Start-Interactsh.ps1)"
    fi
    [[ -n "$OAST_CFG_HOST" ]] || deny "nuclei -iserver '$iv' requires scope.oast.server to name the same self-hosted interactsh server (fail closed)"
    [[ "$ih" == "$OAST_CFG_HOST" ]] || deny "nuclei -iserver '$iv' does not match scope.oast.server '$OAST_CFG' (only the engagement's own interactsh server is allowed)"
  done < <(flag_values "iserver interactsh-server")
  if (( NI == 0 && NIS == 0 )); then
    [[ "$(sj '.oast.requireExplicit == true')" == "true" ]] && deny "nuclei must run with -ni or -iserver <scope.oast.server> (scope.oast.requireExplicit = true)"
    OAST_ADD_NI=1
  fi

  # ---- S-7: exploit-payload template denylist (KEV fast-lane checks stay version detection only) ----
  NUC_IDS=$(flag_values "id template-id t templates it include-templates")
  NUC_TAGS=$(flag_values "tags itags include-tags")
  if [[ -n "$NUC_IDS$NUC_TAGS" ]]; then
    DENY_FILE="$DATA_GUARD_DIR/nuclei-payload-denylist.json"
    jq -e '(.templateIds | type == "array" and length > 0) and (.tags | type == "array" and length > 0)' "$DENY_FILE" >/dev/null 2>&1 ||
      deny "nuclei template selection cannot be checked: exploit-payload denylist $DENY_FILE is missing or unreadable (fail closed)"
    DENY_IDS=" $(jq -r '(.templateIds // [])[] | ascii_downcase' "$DENY_FILE" | tr '\n' ' ') $(sj '(.nucleiPayloadDenylistExtra.templateIds // [])[] | tostring | ascii_downcase' | tr '\n' ' ') "
    DENY_TAGS=" $(jq -r '(.tags // [])[] | ascii_downcase' "$DENY_FILE" | tr '\n' ' ') $(sj '(.nucleiPayloadDenylistExtra.tags // [])[] | tostring | ascii_downcase' | tr '\n' ' ') "
    for one in $(printf '%s' "$NUC_IDS" | tr ',\n' '  '); do
      leaf="${one//\\//}"; leaf="${leaf%/}"; leaf="${leaf##*/}"; leaf=$(lc "$leaf"); leaf="${leaf%.yaml}"; leaf="${leaf%.yml}"
      if [[ "$DENY_IDS" == *" $leaf "* || "$DENY_IDS" == *" $(lc "$one") "* ]]; then
        deny "nuclei template '$one' is on the exploit-payload denylist (data/guard/nuclei-payload-denylist.json); KEV fast-lane checks are version detection only"
      fi
      while IFS= read -r pp; do
        [[ -n "$pp" ]] && imatch "$one" "$pp" && deny "nuclei template path '$one' matches exploit-payload denylist pattern '$pp'"
      done < <(jq -r '(.pathPatterns // [])[]' "$DENY_FILE")
    done
    for one in $(printf '%s' "$NUC_TAGS" | tr ',\n' '  '); do
      one=$(lc "$one")
      [[ "$DENY_TAGS" == *" $one "* ]] && deny "nuclei tag '$one' selects exploit-payload templates (data/guard/nuclei-payload-denylist.json); KEV fast-lane checks are version detection only"
    done
  fi
fi

# ---- Rate cap from scope (SEC-13) -----------------------------------------------
HAS_MAXRATE=0; HAS_RL=0
i=0
while (( i < n )); do
  a="${ARGV[i]}"
  if [[ "$a" == -* ]]; then
    rn="${a%%=*}"; rn="${rn#-}"; rn="${rn#-}"
    if imatch "$rn" '^(max-ra(te?)?|min-ra(te?)?|rate|rl|rate-limit)$'; then
      if [[ "$a" == *=* ]]; then rv="${a#*=}"; elif (( i + 1 < n )); then i=$((i + 1)); rv="${ARGV[i]}"; else rv=""; fi
      # every rate value must be a plain decimal <= cap (no exponent/hex)
      [[ "$rv" =~ ^[0-9]+(\.[0-9]+)?$ ]] || deny "${a%%=*} '$rv' is not a plain decimal rate (scope maxRatePps $CAP)"
      ri="${rv%%.*}"; rf=""; [[ "$rv" == *.* ]] && rf="${rv#*.}"
      ri="${ri#"${ri%%[!0]*}"}"; [[ -z "$ri" ]] && ri=0
      if (( ${#ri} > 9 )) || (( 10#$ri > CAP )) || { (( 10#$ri == CAP )) && [[ "$rf" =~ [1-9] ]]; }; then
        deny "${a%%=*} $rv exceeds scope maxRatePps $CAP"
      fi
      [[ "$rn" == "max-rate" ]] && HAS_MAXRATE=1
      [[ "$rn" == "rl" || "$rn" == "rate-limit" ]] && HAS_RL=1
    fi
  fi
  i=$((i + 1))
done
NORM="${ARGLINE//=/ }"
imatch " $NORM " '(^|[[:space:]])(-T[[:space:]]*(5|insane)|--timing[[:space:]]+5)([^A-Za-z0-9_]|$)' && deny "timing template T5/insane is prohibited"
[[ "$TOOL_LEAF" == "nmap" ]] && (( HAS_MAXRATE == 0 )) && ARGV+=("--max-rate" "$CAP")
if [[ "$TOOL_LEAF" == "nuclei" ]]; then
  (( HAS_RL == 0 )) && ARGV+=("-rl" "$(( CAP < 50 ? CAP : 50 ))")
  if (( TIER == 1 )); then
    # Tier 1 never runs the default template set unfiltered: always exclude disruptive tags
    ET=",$(flag_values "etags exclude-tags" | tr '\n' ','),"
    for t in dos intrusive fuzz brute; do
      [[ "$ET" == *",$t,"* ]] || { ARGV+=("-etags" "dos,intrusive,fuzz,brute"); break; }
    done
  fi
fi
if (( OAST_ADD_NI )); then
  ARGV+=("-ni")
  log "NOTE    nuclei OAST: neither -ni nor -iserver given; added -ni (no third-party interactsh callbacks) task=$TASKID" || true
fi
# Defensive tools: forced safety arguments (no live verification, no self-update, no browser, redaction)
# and one normalised JSON output under evidence/defensive/<tool>/ for the discovery-lane parsers.
DEF_OUT=""; DEF_OUT_KIND=""
if [[ -n "$DEF_SPEC" ]]; then
  CUR=" "; for a in ${ARGV[@]+"${ARGV[@]}"}; do [[ "$a" == -* ]] && { fn="${a%%=*}"; fn="${fn#-}"; fn="${fn#-}"; CUR="$CUR$fn "; }; done
  if [[ -n "$LV_DISABLE" ]] && (( DEF_VERIFY == 0 )) && ! in_list "$LV_DISABLE" "$CUR"; then ARGV+=("--$LV_DISABLE"); fi
  while IFS="$US" read -r unl aargs; do
    hit=0; for u in $unl; do in_list "$u" "$CUR" && hit=1; done
    if (( hit == 0 )) && [[ -n "$aargs" ]]; then while IFS= read -r x; do ARGV+=("$x"); done < <(jq -r '.[]' <<< "$aargs"); fi
  done < <(dj '(.autoAppend // [])[] | "\((.unless // []) | join(" "))\u001f\(.args // [] | tojson)"')
  JO_KIND=$(dj '.jsonOutput.kind // ""')
  if [[ -n "$JO_KIND" ]]; then
    hit=0; for u in $(dj '(.jsonOutput.unless // []) | join(" ")'); do in_list "$u" "$CUR" && hit=1; done
    if (( hit == 0 )); then
      DEF_OUT_KIND="$JO_KIND"
      if [[ -n "$TASKID" ]]; then lbl="${TASKID}_${TARGET}"; else lbl="${TOOL_LEAF}_${TARGET}"; fi
      lbl=$(printf '%s' "$lbl" | tr -cs 'A-Za-z0-9._-' '_' | cut -c1-80)_$(date -u +%Y%m%dT%H%M%S)
      ENG_ABS0=$(cd "$ENGDIR" 2>/dev/null && pwd -P || printf '%s' "$ENGDIR")
      DEF_BASE="$ENG_ABS0/evidence/defensive/$(printf '%s' "$TOOL_LEAF" | tr -cs 'A-Za-z0-9._-' '_')"
      case "$JO_KIND" in
        file) DEF_OUT="$DEF_BASE/$lbl.$(dj '.jsonOutput.ext // "json"')";;
        dir|cwd) DEF_OUT="$DEF_BASE/$lbl";;
        *) DEF_OUT="";;
      esac
      while IFS= read -r x; do ARGV+=("${x//\{out\}/$DEF_OUT}"); done < <(dj '(.jsonOutput.args // [])[]')
    fi
  fi
fi
n=${#ARGV[@]}
ARGLINE=$(display_argline)

# ---- Tier-2 & Tier-3 Governance Gates (SEC-11 / DOM-09) ----------------------------
# approvals.json is approval STATE only: an entry counts only when taskId, tool, target and tier
# all match exactly, it is APPROVED by a recorded (non-placeholder) approver, expiresAt is in the
# future, and approvedAt is recorded, not in the future and at most 24h (Tier 2) / 4h (Tier 3) earlier.
APPFILE="$ENGDIR/approvals.json"
APP_BY=""; APP_AT=""; APP_EXP=""; APP_CISO=""; APP_BOUND=0
SCOPE_ENGID=$(sj '.engagementId // "" | tostring')
# AI-3 (row 6): an entry carrying argsSha256 is bound to that exact argument vector, one carrying
# engagementId to that engagement (scope.engagementId); a mismatch skips the entry. Entries without
# argsSha256 still match (backward compatible): warned at Tier 2, refused at Tier 3.
PLACEHOLDER_RE='^[[:space:]]*(REPLACE|EXAMPLE|TODO|TBD|CHANGEME)([^A-Za-z0-9_]|$)'
find_approval() { # tier -> sets APP_*; prints the reason and returns 1 when nothing matches
  local want="$1" why="no APPROVED entry with taskId='$TASKID', tool='$TOOL', target='$TARGET', tier=$1"
  local t tg ti st by ex ci rb at as en now e a maxs
  now=$(date -u +%s)
  while IFS="$US" read -r t tg ti st by ex ci rb at as en; do
    if [[ "$(lc "$t")" != "$(lc "$TOOL")" || "$(lc "$tg")" != "$(lc "$TARGET")" ]]; then why="approval for '$TASKID' names a different tool/target"; continue; fi
    [[ "$ti" =~ ^[0-9]+$ ]] && (( 10#$ti == want )) || { why="approval for '$TASKID' is for tier '$ti', not $want"; continue; }
    [[ "$st" == "APPROVED" ]] || { why="task '$TASKID' status is '$st'"; continue; }
    { [[ -n "${by//[[:space:]]/}" ]] && hasname "$by"; } || { why="approval for '$TASKID' has no recorded approver"; continue; }
    e=$(to_epoch "$ex") || { why="approval for '$TASKID' has no valid zone-qualified expiresAt"; continue; }
    (( now <= e )) || { why="approval for '$TASKID' expired at $ex"; continue; }
    # bounded lifecycle: recorded non-future approvedAt, window <= 24h (Tier 2) / 4h (Tier 3), real approver names
    a=$(to_epoch "$at") || { why="approval for '$TASKID' has no valid zone-qualified approvedAt"; continue; }
    (( a <= now + 300 )) || { why="approval for '$TASKID' has approvedAt in the future ($at)"; continue; }
    maxs=86400; (( want == 3 )) && maxs=14400
    (( e - a <= maxs + 60 )) || { why="approval for '$TASKID' spans more than $(( maxs / 3600 ))h from approvedAt to expiresAt"; continue; }
    imatch "$by" "$PLACEHOLDER_RE" && { why="approval for '$TASKID' names a template placeholder approver"; continue; }
    (( want == 3 )) && imatch "$ci" "$PLACEHOLDER_RE" && { why="Tier-3 approval for '$TASKID' names a template placeholder cisoSignoffBy"; continue; }
    if (( want == 3 )); then
      { [[ -n "${ci//[[:space:]]/}" && -n "${rb//[[:space:]]/}" ]] && hasname "$ci"; } || { why="Tier-3 approval for '$TASKID' lacks cisoSignoffBy or rollbackPlan"; continue; }
      # bash cannot NFKC-fold, so a Tier-3 signer whose same-person key is empty (only non-ASCII letters,
      # e.g. fullwidth 'Jane') cannot be compared safely: refuse it (fail closed; transliterate to ASCII).
      [[ -n "$(pkey "$by")" && -n "$(pkey "$ci")" ]] || { why="Tier-3 approval for '$TASKID' approvedBy/cisoSignoffBy cannot be compared as distinct people (no ASCII letters or digits; the bash guard cannot normalise non-ASCII names, use an ASCII transliteration)"; continue; }
      [[ "$(pkey "$by")" != "$(pkey "$ci")" ]] || { why="Tier-3 approval for '$TASKID' has the same person as approvedBy and cisoSignoffBy"; continue; }
    fi
    if [[ -n "${en//[[:space:]]/}" && "$en" != "$SCOPE_ENGID" ]]; then why="approval for '$TASKID' is bound to engagementId '$en', not this engagement ('$SCOPE_ENGID')"; continue; fi
    as=$(lc "${as//[[:space:]]/}")
    if [[ -n "$as" && "$as" != "$ARGS_SHA" ]]; then why="approval for '$TASKID' is bound to a different argument vector (argsSha256 $as, these arguments hash to $ARGS_SHA; compute it with runner/Get-ArgsSha256.ps1)"; continue; fi
    APP_BY="$by"; APP_AT="$at"; APP_EXP="$ex"; APP_CISO="$ci"; APP_BOUND=0; [[ -n "$as" ]] && APP_BOUND=1
    return 0
  done < <(jq -r --arg tid "$TASKID" '(.tasks // []) | if type == "array" then .[] else empty end | select(type == "object")
             | select((.taskId // "" | tostring) == $tid)
             | [(.tool // "" | tostring), (.target // "" | tostring), (.tier // "" | tostring), (.status // "" | tostring),
                (.approvedBy // "" | tostring), (.expiresAt // "" | tostring), (.cisoSignoffBy // "" | tostring),
                (.rollbackPlan // "" | tostring), (.approvedAt // "" | tostring), (.argsSha256 // "" | tostring),
                (.engagementId // "" | tostring)]
             | map(gsub("[\r\n\u001f]"; " ")) | join("\u001f")' "$APPFILE")
  echo "$why"; return 1
}
if (( TIER >= 2 )); then
  [[ -n "$TASKID" ]] || deny "Tier-$TIER requires --task-id (approvals are matched per task)"
  [[ -f "$APPFILE" ]] || deny "Tier-$TIER action requires an approval in $APPFILE (none found)"
  jq -e 'type == "object"' "$APPFILE" >/dev/null 2>&1 || deny "approvals.json unreadable (not a JSON object)"
fi
if (( TIER == 2 )); then
  WHY=$(find_approval 2) || deny "Tier-2 action requires explicit, unexpired human approval in $APPFILE ($WHY)"
  find_approval 2 >/dev/null
  if (( APP_BOUND == 0 )); then
    (( DEF_VERIFY )) && deny "live secret verification needs an approval bound to the exact arguments (argsSha256 $ARGS_SHA; runner/Get-ArgsSha256.ps1)"
    echo "WARN: Tier-2 approval for '$TASKID' is not bound to an argument vector (no argsSha256); these arguments hash to $ARGS_SHA" >&2
    log "APPROVAL-UNBOUND task=$TASKID tier=2 argsSha256=$ARGS_SHA (approval has no argsSha256; accepted for backward compatibility)" || true
  fi
  log "TIER2-APPROVED  task=$TASKID approvedBy='$APP_BY' approvedAt='$APP_AT' expiresAt='$APP_EXP'" || true
fi
if (( TIER == 3 )); then
  [[ "$(sj '.tier3Governance.enabled == true')" == "true" ]] || deny "Tier-3 execution is locked in $SCOPE (set tier3Governance.enabled = true for final hardening review)"
  [[ "$(sj '.tier3Governance.socNotified == true')" == "true" ]] || deny "Tier-3 execution requires scope.tier3Governance.socNotified = true"
  T3TKT=$(sj '.tier3Governance.changeWindowTicket // "" | tostring')
  [[ -n "${T3TKT//[[:space:]]/}" ]] || deny "Tier-3 execution requires a valid scope.tier3Governance.changeWindowTicket reference"
  WHY=$(find_approval 3) || deny "Tier-3 final hardening verification requires unexpired dual approval (approvedBy + cisoSignoffBy + rollbackPlan) in $APPFILE ($WHY)"
  find_approval 3 >/dev/null
  (( APP_BOUND )) || deny "Tier-3 approval for '$TASKID' must carry argsSha256 (these arguments hash to $ARGS_SHA; runner/Get-ArgsSha256.ps1)"
  MAXMIN=$(sj '.tier3Governance.maxDurationMinutes // "" | tostring')
  if [[ "$MAXMIN" =~ ^[1-9][0-9]{0,6}$ ]]; then
    AT_E=$(to_epoch "$APP_AT") || deny "Tier-3 approval for '$TASKID' has no valid zone-qualified approvedAt (needed for maxDurationMinutes)"
    (( $(date -u +%s) <= AT_E + 10#$MAXMIN * 60 )) || deny "Tier-3 approval for '$TASKID' is older than tier3Governance.maxDurationMinutes ($MAXMIN min since $APP_AT)"
  fi
  log "TIER3-DUAL-APPROVED  task=$TASKID admin='$APP_BY' executive='$APP_CISO' approvedAt='$APP_AT' expiresAt='$APP_EXP' ticket='$T3TKT'" || true
fi

# ---- Ownership verification (OWN, release blocker; requirement rows 3 and 16) ----------
# Private/non-routable targets need no proof at any tier. A public target (IPv4, CIDR, or a name resolving to
# any public address) and every cloud target needs a VALID record in <engagement>/ownership/
# ownership-verification.json: verified, made with the current scope.json ownership.token, at most 30 days
# old. tools/Test-Ownership.ps1 / python -m axoltek.ownership.verify write it; the guard only reads it.
NON_GLOBAL_V4="0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.0.0.0/24 192.0.2.0/24 192.88.99.0/24 192.168.0.0/16 198.18.0.0/15 198.51.100.0/24 203.0.113.0/24 224.0.0.0/4 240.0.0.0/4"
# 0 (true) when an IPv4 address/CIDR is (partly) public: not inside ONE non-global range (fail closed)
is_public_v4() {
  local r c; r=$(range_of "$1") || return 0
  for c in $NON_GLOBAL_V4; do range_contained "$r" "$(range_of "$c")" && return 1; done
  return 0
}
OWN_CACHE="$ENGDIR/ownership/ownership-verification.json"
OWN_TOKEN=$(sj '.ownership.token // "" | tostring'); OWN_TOKEN="${OWN_TOKEN//[[:space:]]/}"
# Valid records as "kind<US>subject" lines
own_valid_records() {
  [[ -n "$OWN_TOKEN" && -f "$OWN_CACHE" ]] || return 0
  local tsha k s at e now
  tsha=$(sha_text "$OWN_TOKEN"); now=$(date -u +%s)
  while IFS="$US" read -r k s at; do
    e=$(to_epoch "$at") || continue
    (( e <= now + 300 && now - e <= 30 * 86400 )) || continue
    printf '%s%s%s\n' "$k" "$US" "$s"
  done < <(jq -r --arg t "$tsha" '(.records // []) | .[] | select(type == "object") | select(.verified == true)
             | select(((.tokenSha256 // "") | ascii_downcase) == $t)
             | [(.kind // "" | tostring), (.subject // "" | tostring), (.verifiedAt // "" | tostring)] | map(gsub("[\r\n\u001f]"; " ")) | join("\u001f")' "$OWN_CACHE" 2>/dev/null)
}
own_hint() { # kind subject -> exactly what the operator must publish
  local kind="$1" sub="$2" tok="$OWN_TOKEN" want o n parent
  [[ -n "$tok" ]] || tok="<token: run tools/Test-Ownership.ps1 -NewToken first>"
  want="axoltek-verify=$tok"
  if [[ "$kind" == "cloud" ]]; then
    echo "record the tenant/account id your own read-only credentials see: tools/Test-Ownership.ps1 -RecordCloud -CloudTarget $sub -ObservedAccountId <id> -RecordedBy <name>"; return
  fi
  if [[ "$kind" == "ip" || "$kind" == "cidr" ]]; then
    IFS=. read -r -a o <<< "${sub%/*}"
    local more="" alt=""
    [[ "$kind" == "cidr" ]] && (( ${sub#*/} < 24 )) && more=" and in every other /24 reverse zone of $sub"
    [[ "$kind" == "ip" ]] && alt=", or serve http(s)://$sub/.well-known/axoltek-verify.txt containing $tok"
    echo "add DNS TXT \"$want\" at _axoltek-verify.${o[2]}.${o[1]}.${o[0]}.in-addr.arpa$more$alt; then run tools/Test-Ownership.ps1 -Verify"; return
  fi
  n=$(lc "${sub%.}"); parent="$n"
  [[ "$n" =~ ([^.]+\.[^.]+)$ ]] && parent="${BASH_REMATCH[1]}"
  echo "add DNS TXT \"$want\" at _axoltek-verify.$n (or at _axoltek-verify.$parent to cover all of $parent), or serve https://$n/.well-known/axoltek-verify.txt containing $tok; then run tools/Test-Ownership.ps1 -Verify"
}
own_issue() { # kind subject -> prints the deny reason (status 0) or nothing (status 1) when covered
  local kind="$1" sub="$2" recs k s n tr lo hi u ul covered hit b
  if [[ -z "$OWN_TOKEN" ]]; then
    echo "target $sub is public/cloud and needs proof of ownership, but scope.json has no ownership.token. In the app, open AI-Adversary Defence > Ownership verification (public targets) and press Create token (if missing), then $(own_hint "$kind" "$sub") (Advanced: tools/Test-Ownership.ps1 -NewToken)"; return 0
  fi
  recs=$(own_valid_records)
  covered=0
  if [[ "$kind" == "cloud" ]]; then
    while IFS="$US" read -r k s; do [[ "$k" == "cloud" && "$(lc "$s")" == "$(lc "$sub")" ]] && covered=1; done <<< "$recs"
  elif [[ "$kind" == "name" ]]; then
    n=$(lc "${sub%.}")
    while IFS="$US" read -r k s; do
      s=$(lc "${s%.}"); [[ -z "$s" ]] && continue
      [[ "$k" == "domain" && ( "$n" == "$s" || "$n" == *".$s" ) ]] && covered=1
      [[ "$k" == "host" && "$n" == "$s" ]] && covered=1
    done <<< "$recs"
  else
    tr=$(range_of "$sub") || { echo "target $sub cannot be parsed for the ownership check (fail closed)"; return 0; }
    if [[ "$sub" == */* ]] && (( 10#${sub#*/} < 16 )); then echo "public target $sub is broader than /16; ownership is proven per /24 reverse zone, split the range"; return 0; fi
    if [[ "$kind" == "ip" ]]; then
      while IFS="$US" read -r k s; do [[ "$k" == "host" && "$s" == "$sub" ]] && covered=1; done <<< "$recs"
    fi
    if (( covered == 0 )); then
      read -r lo hi <<< "$tr"
      covered=1
      if [[ "$sub" == */* ]] && (( 10#${sub#*/} < 24 )); then u=$lo; else u=-1; fi
      while :; do
        if (( u == -1 )); then ul="$lo $hi"; else ul="$u $(( u + 255 ))"; fi
        hit=0
        while IFS="$US" read -r k s; do
          [[ "$k" == "ipblock" ]] || continue
          b=$(range_of "$s") || continue
          range_contained "$ul" "$b" && { hit=1; break; }
        done <<< "$recs"
        (( hit )) || { covered=0; break; }
        (( u == -1 )) && break
        u=$(( u + 256 )); (( u > hi )) && break
      done
    fi
  fi
  (( covered )) && return 1
  echo "public target $sub has no valid ownership verification (verified with the current ownership.token within the last 30 days; cache $OWN_CACHE). To prove ownership, $(own_hint "$kind" "$sub")"
  return 0
}

# ---- Target scope validation (fail closed) ------------------------------------------
# Accepted forms: canonical IPv4, canonical IPv4 CIDR, hostname, or scheme://host[:port]/path.
# Defensive tools whose target is a local path, a container image or a cloud account (S-2) skip this
# network block and are validated in the 'else' branch below.
TGT_IPS=(); PINNED_IPS=(); RERESOLVED_IPS=(); NAME_HOW=""; IS_URL=0; IS_NAME=0; IS_IP=0; IS_CIDR=0
TGT="$TARGET"; DEF_TARGET_VALUE=""; INSCOPE=0
if [[ "$TARGET_KIND" == "network" ]]; then
has_quote_or_nl "$TARGET" && deny "target contains quote or newline characters"
[[ "$TARGET" =~ [[:space:]] ]] && deny "target '$TARGET' contains whitespace"
TGT="$TARGET"; IS_URL=0
[[ "$TGT" =~ ^[A-Za-z][A-Za-z0-9+.-]*:// ]] && IS_URL=1
if (( IS_URL )); then
  rest="${TGT#*://}"; hostport="${rest%%[/?#]*}"
  case "$rest" in *\\*|*@*) deny "URL target '$TARGET' contains a backslash or userinfo ('@')";; esac
  looks_like_ipv6 "$hostport" && deny "IPv6 targets are not supported by the scope guard (fail closed); use an in-scope IPv4 address or name"
  TGT="${hostport%:*}"
  if [[ "$hostport" == *:* ]]; then [[ "${hostport##*:}" =~ ^[0-9]{1,5}$ ]] || deny "URL target '$TARGET' has an invalid port"; fi
  [[ -n "$TGT" ]] || deny "URL target '$TARGET' has no host"
else
  looks_like_ipv6 "$TGT" && deny "IPv6 targets are not supported by the scope guard (fail closed); use an in-scope IPv4 address or name"
fi
IS_CIDR=0; (( IS_URL == 0 )) && is_cidr "$TGT" && IS_CIDR=1
if (( IS_CIDR == 0 )) && ! is_ipv4 "$TGT" && looks_like_ip "$TGT"; then
  deny "target '$TGT' is not a canonical dotted-quad IPv4/CIDR (leading zeros/octal/hex/short forms are refused)"
fi
if (( IS_URL == 0 && IS_CIDR == 0 )) && [[ "$TGT" == *[/:?#]* ]]; then
  deny "target '$TARGET' must be a bare IPv4/CIDR/hostname or a full URL (scheme://host[:port]/path)"
fi
IS_IP=0; (( IS_CIDR == 0 )) && is_ipv4 "$TGT" && IS_IP=1
IS_NAME=0
if (( IS_CIDR == 0 && IS_IP == 0 )); then
  is_hostname "$TGT" || deny "target host '$TGT' contains characters that are not valid in a hostname"
  IS_NAME=1
fi

# Out-of-scope entries: canonical IPv4/CIDR ranges, exact names, or *.wildcards. A malformed or
# non-canonical IP-like entry would silently never match, so it fails closed instead.
OOS_R=(); OOS_L=(); OOS_NAMES=(); OOS_WILD=()
while IFS= read -r o; do
  o="${o#"${o%%[![:space:]]*}"}"; o="${o%"${o##*[![:space:]]}"}"
  [[ -z "$o" ]] && continue
  if looks_like_ipv6 "$o"; then log "NOTE    IPv6 outOfScope entry '$o' ignored (IPv6 targets are always refused)" || true; continue; fi
  if r=$(range_of "$o"); then OOS_R+=("$r"); OOS_L+=("$o"); continue; fi
  [[ "$o" == */* ]] || looks_like_ip "$o" && deny "outOfScope entry '$o' is not a canonical IPv4 address or CIDR (fail closed)"
  if [[ "$o" == \*.* ]] && is_hostname "${o#\*.}"; then OOS_WILD+=("$o"); continue; fi
  if is_hostname "$o"; then OOS_NAMES+=("$o"); continue; fi
  deny "outOfScope entry '$o' is not a valid IPv4, CIDR, hostname or *.wildcard (fail closed)"
done < <(jq -r '(.outOfScope // []) | if type == "array" then .[] else empty end | select(. != null) | tostring' "$SCOPE")

# 1a. Name-level exclusions (exact and wildcard)
if (( IS_NAME )); then
  for o in ${OOS_NAMES[@]+"${OOS_NAMES[@]}"} ${OOS_WILD[@]+"${OOS_WILD[@]}"}; do
    name_matches "$TGT" "$o" && deny "target $TGT is explicitly OUT of scope ($o)"
  done
fi
# 1b. Out-of-scope hostnames are excluded by address too: a DC excluded by name is not reachable
#     through its IP (SEC-12). If such a name does not resolve the guard cannot prove the target
#     is not that host, so it fails closed.
for o in ${OOS_NAMES[@]+"${OOS_NAMES[@]}"}; do
  if ips=$(resolve_v4 "$o"); then
    while IFS= read -r ip; do [[ -n "$ip" ]] && { OOS_R+=("$(range_of "$ip")"); OOS_L+=("$o ($ip)"); }; done <<< "$ips"
  else
    deny_or_warn "out-of-scope host '$o' does not resolve to IPv4; the guard cannot prove the target is not that host, so EVERY scan is refused while it does not resolve (listing its IP as well does not lift this). Fix DNS, or remove the name from outOfScope and list its IPv4 address(es) instead"
  fi
done

# 1c. Address set of the target
# DNS TOCTOU / rebinding: a name is resolved exactly ONCE here. Every check below uses this address
# set, and it is pinned (PINNED_IPS) for execution (see "DNS pinning" before the tool runs).
TGT_IPS=(); PINNED_IPS=(); RERESOLVED_IPS=(); NAME_HOW=""
EXCL_VALS=""
[[ "$TOOL_LEAF" == "nmap" ]] && EXCL_VALS=$(flag_values "exclude")
[[ "$TOOL_LEAF" == "nuclei" ]] && EXCL_VALS=$(flag_values "eh exclude-hosts")
if (( IS_IP )); then TGT_IPS=("$TGT")
elif (( IS_NAME )); then
  if ips=$(resolve_v4 "$TGT"); then
    while IFS= read -r ip; do [[ -n "$ip" ]] && TGT_IPS+=("$ip"); done <<< "$ips"
    PINNED_IPS=("${TGT_IPS[@]}")
    log "RESOLVE $TGT ipv4=$(printf '%s' "$ips" | tr '\n' ',') resolvedName=$TGT pinnedIps=$(IFS=,; printf '%s' "${PINNED_IPS[*]}")" || true
  else
    deny_or_warn "hostname $TGT does not resolve to IPv4; a name is only scanned once its addresses are checked (fail closed)"
  fi
fi
# True only when one canonical exclusion entry fully contains the out-of-scope range (no prefix look-alikes)
exclusion_covers() {
  local e er
  for e in $(printf '%s' "$EXCL_VALS" | tr ',\n' '  '); do
    er=$(range_of "$e") && range_contained "$1" "$er" && return 0
  done
  return 1
}

# 1d. Address-level exclusions: exact IPv4/CIDR containment, never substring or prefix matching
k=0
while (( k < ${#OOS_R[@]} )); do
  orr="${OOS_R[k]}"; ol="${OOS_L[k]}"
  if (( IS_CIDR )); then
    if range_overlaps "$(range_of "$TGT")" "$orr" && ! exclusion_covers "$orr"; then
      deny "target CIDR $TGT overlaps out-of-scope $ol and no exclusion entry covers it"
    fi
  else
    for ip in ${TGT_IPS[@]+"${TGT_IPS[@]}"}; do
      if range_contained "$(range_of "$ip")" "$orr"; then
        (( IS_NAME )) && deny "hostname $TGT resolves to $ip which falls in out-of-scope $ol"
        deny "target $ip falls in out-of-scope $ol"
      fi
    done
  fi
  k=$((k + 1))
done

# 2. In-scope inclusion check
IN_R=()
while IFS= read -r c; do
  c="${c//[[:space:]]/}"
  [[ -n "$c" ]] && r=$(range_of "$c") && IN_R+=("$r")
done < <(jq -r '((.inScopeCidrs // []) + (.inScopeHosts // [])) | .[] | select(. != null) | tostring' "$SCOPE" 2>/dev/null)
ip_in_scope_ranges() { local r rr; r=$(range_of "$1") || return 1; for rr in ${IN_R[@]+"${IN_R[@]}"}; do range_contained "$r" "$rr" && return 0; done; return 1; }
ALLOW_PUBLIC=$(jq -r '.allowPublicTargets // false | tostring' "$SCOPE" 2>/dev/null)
# Containment rules for EVERY address a target name resolves to: prints the deny reason (status 0),
# or nothing (status 1). Used for the check-time resolution and again for the pre-execution
# re-resolution of URL tools. $2 = host (listed in inScopeHosts) or domain (inScopeDomains).
name_address_issue() {
  local name="$1" how="$2" ip k sp; shift 2
  for ip in "$@"; do
    is_ipv4 "$ip" || { echo "hostname $name resolves to '$ip', which is not a canonical IPv4 address (fail closed)"; return 0; }
    k=0
    while (( k < ${#OOS_R[@]} )); do
      range_contained "$(range_of "$ip")" "${OOS_R[k]}" && { echo "hostname $name resolves to $ip which falls in out-of-scope ${OOS_L[k]}"; return 0; }
      k=$((k + 1))
    done
    ip_in_scope_ranges "$ip" && continue
    if [[ "$how" == "domain" ]]; then
      # Domain authorization covers names, not whatever infrastructure they point at (no third-party CNAMEs)
      echo "hostname $name matches inScopeDomains but resolves to $ip, which is outside inScopeCidrs/inScopeHosts (third-party or unlisted infrastructure; add the address to scope only with the owner's written authorization)"; return 0
    fi
    # inScopeHosts name outside the in-scope ranges (e.g. external SaaS): never internal/special-use space
    if sp=$(special_use_label "$ip"); then
      echo "inScopeHosts name $name resolves to $ip ($sp), which is outside inScopeCidrs/inScopeHosts; refusing a listed name that points at internal/special-use space (possible DNS rebinding; list the address in scope if it is genuinely authorized)"; return 0
    fi
    [[ "$ALLOW_PUBLIC" == "true" ]] || { echo "inScopeHosts name $name resolves to public address $ip outside inScopeCidrs/inScopeHosts; set allowPublicTargets:true only with written ownership evidence"; return 0; }
  done
  return 1
}
INSCOPE=0
if (( IS_IP )); then
  ip_in_scope_ranges "$TGT" && INSCOPE=1
elif (( IS_CIDR )); then
  TR=$(range_of "$TGT")
  while IFS= read -r c; do
    c="${c//[[:space:]]/}"
    [[ -n "$c" ]] && cr=$(range_of "$c") && range_contained "$TR" "$cr" && { INSCOPE=1; break; }
  done < <(jq -r '(.inScopeCidrs // []) | if type == "array" then .[] else empty end | select(. != null) | tostring' "$SCOPE")
else
  # A name listed in inScopeHosts is authorized by name, but EVERY resolved address must still pass
  # name_address_issue (outOfScope, and no internal/special-use space outside the in-scope ranges)
  BYHOST=0; BYDOMAIN=0
  while IFS= read -r h; do
    [[ -n "$h" && "$h" != \*.* ]] && name_matches "$TGT" "$h" && { BYHOST=1; break; }
  done < <(jq -r '(.inScopeHosts // []) | if type == "array" then .[] else empty end | select(. != null) | tostring' "$SCOPE")
  if (( BYHOST == 0 )); then
    while IFS= read -r d; do
      [[ -n "$d" ]] && name_matches "$TGT" "$d" && { BYDOMAIN=1; break; }
    done < <(jq -r '(.inScopeDomains // []) | if type == "array" then .[] else empty end | select(. != null) | tostring' "$SCOPE")
  fi
  (( BYHOST )) && NAME_HOW="host"; (( BYDOMAIN )) && NAME_HOW="domain"
  if [[ -n "$NAME_HOW" ]]; then
    INSCOPE=1
    (( ${#TGT_IPS[@]} == 0 && PLANONLY == 0 )) && INSCOPE=0
    if issue=$(name_address_issue "$TGT" "$NAME_HOW" ${TGT_IPS[@]+"${TGT_IPS[@]}"}); then deny "$issue"; fi
  fi
fi
(( INSCOPE == 1 )) || deny "target $TARGET is not within any in-scope CIDR, host, or domain (fail closed)"

# Ownership gate (OWN): only public targets need proof; private/LAN targets pass untouched
OWN_KIND=""
if (( IS_CIDR )); then is_public_v4 "$TGT" && OWN_KIND="cidr"
elif (( IS_IP )); then is_public_v4 "$TGT" && OWN_KIND="ip"
elif (( IS_NAME )); then
  for ip in ${TGT_IPS[@]+"${TGT_IPS[@]}"}; do is_public_v4 "$ip" && OWN_KIND="name"; done
fi
if [[ -n "$OWN_KIND" ]]; then
  if issue=$(own_issue "$OWN_KIND" "$TGT"); then deny_or_warn "$issue"
  else log "OWNERSHIP-VERIFIED $OWN_KIND $TGT (valid record in ownership/ownership-verification.json)" || true; fi
fi
else
  # ---- Non-network targets of defensive tools (S-2): local path, container image, cloud account ----
  TV="$TARGET"
  [[ -n "$TV" ]] && ! has_quote_or_nl "$TV" || deny "$TOOL_LEAF target '$TARGET' is empty or contains quote/newline characters"
  [[ "$TV" == -* ]] && deny "$TOOL_LEAF target '$TV' must not start with '-'"
  case "$TARGET_KIND" in
    path)
      [[ "$TV" =~ ^[A-Za-z][A-Za-z0-9+.-]*:// ]] && deny "$TOOL_LEAF target must be a local filesystem path, not a URL ('$TV'); clone/download it locally first"
      [[ "$TV" == //* || "$TV" == \\\\* ]] && deny "$TOOL_LEAF target '$TV' is a UNC/network path; copy or clone it locally first"
      [[ -e "$TV" ]] || deny "$TOOL_LEAF path target '$TV' does not exist"
      if [[ -d "$TV" ]]; then FULLP=$(cd "$TV" && pwd -P); else FULLP="$(cd "$(dirname "$TV")" && pwd -P)/$(basename "$TV")"; fi
      [[ -n "$FULLP" ]] || deny "$TOOL_LEAF path target '$TV' cannot be resolved (fail closed)"
      PATHS_N=$(sj '(.inScopePaths // []) | map(select(. != null and (tostring | length) > 0)) | length')
      if (( PATHS_N > 0 )); then
        POK=0
        while IFS= read -r sp; do
          [[ -z "$sp" || ! -e "$sp" ]] && continue
          SPF=$(cd "$sp" 2>/dev/null && pwd -P) || continue
          [[ "$FULLP" == "$SPF" || "$FULLP" == "$SPF/"* ]] && { POK=1; break; }
        done < <(sj '(.inScopePaths // [])[] | select(. != null) | tostring')
        (( POK )) || deny "$TOOL_LEAF path '$FULLP' is not inside any scope.inScopePaths entry (fail closed)"
      else
        log "NOTE    $TOOL_LEAF path target $FULLP (no scope.inScopePaths configured; local read-only scan)" || true
      fi
      DEF_TARGET_VALUE="$FULLP";;
    image)
      { [[ "$TV" =~ ^[A-Za-z0-9][A-Za-z0-9._/:@-]{0,254}$ ]] && [[ "$TV" != *://* && "$TV" != *..* ]]; } ||
        deny "$TOOL_LEAF image reference '$TV' is not a valid container image reference (registry/name[:tag][@sha256:digest])"
      IMG_N=$(sj '(.inScopeImages // []) | length')
      if (( IMG_N > 0 )); then
        IOK=0
        while IFS= read -r ip; do [[ -n "$ip" && "$(lc "$TV")" == "$(lc "$ip")"* ]] && IOK=1; done < <(sj '(.inScopeImages // [])[] | tostring')
        (( IOK )) || deny "$TOOL_LEAF image '$TV' does not start with any scope.inScopeImages prefix (fail closed)"
      fi
      DEF_TARGET_VALUE="$TV";;
    cloud)
      [[ "$TV" =~ ^(aws|azure|gcp|kubernetes|m365|github|aliyun|oci):[A-Za-z0-9._@/-]{1,128}$ ]] ||
        deny "$TOOL_LEAF cloud target '$TV' must be '<provider>:<account/tenant/project id>' (e.g. aws:123456789012)"
      CPROV=$(lc "${TV%%:*}"); CACCT="${TV#*:}"
      [[ "$CPROV" == "$DEF_SUB" ]] || deny "$TOOL_LEAF subcommand '$DEF_SUB' does not match the cloud target provider '$CPROV'"
      [[ "$(jq -r --arg p "$CPROV" --arg a "$(lc "$CACCT")" '[(.cloudAccounts // [])[] | select(type == "object")
            | select(((.provider // "") | tostring | ascii_downcase) == $p and ((.accountId // "") | tostring | ascii_downcase) == $a)] | length > 0' "$SCOPE")" == "true" ]] ||
        deny "cloud account '$TV' is not listed in scope.cloudAccounts ({provider, accountId}); add it only with the owner's written authorization"
      if issue=$(own_issue "cloud" "$(lc "$TV")"); then deny_or_warn "$issue"
      else log "OWNERSHIP-VERIFIED cloud $TV (tenant/account match recorded)" || true; fi
      DEF_TARGET_VALUE="$TV";;
  esac
  INSCOPE=1
fi

if (( CHECK )); then log "CHECKONLY-APPROVED tier=$TIER task=$TASKID tool=$TOOL_LEAF target=$TARGET" || true; exit 0; fi

# ---- DNS pinning (TOCTOU / rebinding) -------------------------------------------
# The scope decision above was made on ONE resolution (PINNED_IPS). Handing the tool the NAME would let
# it resolve again and a target-controlled DNS answer could change in between. So nmap and the other
# positional-target tools run against the pinned IP (nmap scans only a name's first address unless
# --resolve-all), while URL tools (nuclei/httpx -u) keep the name because an IP breaks TLS SNI and
# virtual hosts; they are re-resolved immediately before execution instead (below). RESIDUAL RISK: the
# URL tool still resolves the name itself, so a rebinding inside that last window is not caught here;
# full fix: P3 guard broker connects by IP.
IS_URL_TOOL=0; case "$TOOL_LEAF" in nuclei|httpx) IS_URL_TOOL=1;; esac
# Defensive network tools (testssl.sh) also keep the name: TLS SNI needs it (S-2)
KEEPS_NAME=$IS_URL_TOOL; [[ -n "$DEF_SPEC" && "$TARGET_KIND" == "network" ]] && KEEPS_NAME=1
EXEC_TARGETS=("$TARGET")
if (( IS_NAME && ${#PINNED_IPS[@]} > 0 && KEEPS_NAME == 0 && IS_URL == 0 )); then
  EXEC_TARGETS=("${PINNED_IPS[0]}")
  if [[ "$TOOL_LEAF" == "nmap" ]]; then
    for a in ${ARGV[@]+"${ARGV[@]}"}; do [[ "$a" =~ ^--?resolve-all$ ]] && EXEC_TARGETS=("${PINNED_IPS[@]}"); done
  fi
  log "PIN     $TGT -> $(IFS=,; printf '%s' "${EXEC_TARGETS[*]}") (tool=$TOOL_LEAF runs against the pinned IP; original name kept in the manifest)" || true
fi

# ---- Execute & record evidence ----------------------------------------------------
# nuclei/httpx take their target via -u (never from the args, see allowlist above)
if (( IS_URL_TOOL )); then TARGS=("-u" "$TARGET")
elif [[ -n "$DEF_SPEC" ]]; then
  # defensive tools: positional / flag:<name> / file-url / none, from data/guard/defensive-tools.json (S-2)
  if [[ "$TARGET_KIND" == "network" ]]; then TV2="$TARGET"; else TV2="$DEF_TARGET_VALUE"; fi
  case "$TARGET_VIA" in
    none) TARGS=();;
    file-url) TARGS=("file://$TV2");;
    flag:*) TARGS=("${TARGET_VIA#flag:}" "$TV2");;
    *) TARGS=("$TV2");;
  esac
else TARGS=("${EXEC_TARGETS[@]}"); fi
CMD="$TOOL ${ARGLINE} ${TARGS[*]-}"; CMD="${CMD//  / }"
if (( PLANONLY )) && (( PLAN_WARNS > 0 )); then
  echo "WOULD BE REFUSED [Tier-$TIER] ($PLAN_WARNS scope problem(s) above; a real run denies this until they are fixed): $CMD"
else
  echo "APPROVED [Tier-$TIER]: $CMD"
fi
if (( DRY )); then log "DRYRUN  tier=$TIER task=$TASKID cmd=$CMD" || true; exit 0; fi
# Tool identity (tools.json detect.identity; same rules as runner/ToolResolve.ps1 and gui_server.py): a
# same-named program (e.g. a Python venv's httpx, the HTTP-client CLI) must never run in place of the real
# tool. Candidates: ~/.axoltek-tools/bin first, then every absolute PATH folder; each is run once with ONLY
# the version flags from tools.json (stdin closed, killed after 5 s) and accepted when its output matches
# the regex (case-insensitive). The verified FULL PATH is executed; $TOOL stays the policy/approval key.
# Why not prepend ~/.axoltek-tools/bin to PATH: that folder is user-writable and would then shadow every
# other command for this process and its children.
TOOL_EXEC=""
IDENT_JSON=$(jq -c --arg n "$TOOL_LEAF" 'first(.tools[] | select(.id == $n or (((.detect.bin // []) | map(ascii_downcase)) | index($n)))) | .detect.identity // empty' "$GUARD_DIR/../tools.json" 2>/dev/null || true)
if [[ -n "$IDENT_JSON" ]]; then
  ID_MATCH=$(jq -r '.match // ""' <<<"$IDENT_JSON")
  # bash 3.2 (macOS /bin/bash) has no mapfile: read the lines one by one
  ID_ARGS=(); while IFS= read -r x; do ID_ARGS+=("$x"); done < <(jq -r '(.args // [])[] | tostring' <<<"$IDENT_JSON")
  ID_EXPECT=$(jq -r '.expect // ""' <<<"$IDENT_JSON")
  ID_OK=1
  (( ${#ID_ARGS[@]} >= 1 && ${#ID_ARGS[@]} <= 3 )) || ID_OK=0
  for a in ${ID_ARGS[@]+"${ID_ARGS[@]}"}; do [[ "$a" =~ ^-{1,2}[A-Za-z][A-Za-z-]{0,23}$ ]] || ID_OK=0; done
  (( ${#ID_MATCH} >= 1 && ${#ID_MATCH} <= 200 )) || ID_OK=0
  (( ID_OK )) || deny "tools.json detect.identity for '$TOOL' is malformed (fail closed)"
  IMPOSTOR=""
  IFS=':' read -r -a ID_DIRS <<<"$HOME/.axoltek-tools/bin:${PATH:-}"
  for d in ${ID_DIRS[@]+"${ID_DIRS[@]}"}; do
    [[ "$d" == /* ]] || continue
    cand="$d/$TOOL"
    [[ -f "$cand" && -x "$cand" ]] || continue
    idout=$(mktemp)
    # a fresh private working folder (never /tmp itself: Nikto loads plugins from $PWD/plugins), PWD pinned to it
    idwork=$(mktemp -d) || deny "cannot create a private folder for the identity check (fail closed)"
    ( cd "$idwork" || exit 1; PWD="$idwork"; export PWD; exec env -u ANTHROPIC_API_KEY -u GEMINI_API_KEY -u GOOGLE_API_KEY -u OPENAI_API_KEY "$cand" "${ID_ARGS[@]}" </dev/null >"$idout" 2>&1 ) &
    idpid=$!
    for _ in $(seq 1 50); do kill -0 "$idpid" 2>/dev/null || break; sleep 0.1; done
    if kill -0 "$idpid" 2>/dev/null; then kill -9 "$idpid" 2>/dev/null || true; wait "$idpid" 2>/dev/null || true; : >"$idout"
    else wait "$idpid" 2>/dev/null || true; fi
    rm -rf -- "$idwork"
    if head -c 65536 "$idout" | sed -E $'s/\x1b\[[0-9;?]*[A-Za-z]//g' | grep -Eiq -- "$ID_MATCH"; then rm -f "$idout"; TOOL_EXEC="$cand"; break; fi
    rm -f "$idout"
    [[ -n "$IMPOSTOR" ]] || IMPOSTOR="$cand"
  done
  if [[ -z "$TOOL_EXEC" ]]; then
    [[ -n "$IMPOSTOR" ]] && deny "a different program named '$TOOL' was found ($IMPOSTOR); install $ID_EXPECT"
    deny "tool '$TOOL' not found (install $ID_EXPECT)"
  fi
  log "TOOL    $TOOL -> $TOOL_EXEC (identity verified) task=$TASKID" || true
else
  command -v "$TOOL" >/dev/null 2>&1 || deny "tool '$TOOL' not found on PATH"
  TOOL_EXEC="$TOOL"
fi

# URL tools keep the name (SNI/vhosts): re-resolve as late as possible and require EVERY re-resolved
# address to pass the same rules (see "DNS pinning" above for the residual risk). The set may differ from
# the check-time set: round-robin names (ELB, CloudFront, other CDNs) rotate which A records each query
# returns, so an identical-set rule denied them intermittently. A changed set is logged (both sets and the
# difference); it is denied only when it is empty/IPv6-only or any address fails name_address_issue.
if (( IS_NAME && ${#PINNED_IPS[@]} > 0 && (IS_URL_TOOL || IS_URL || KEEPS_NAME) )); then
  PIN_CSV=$(IFS=,; printf '%s' "${PINNED_IPS[*]}")
  ips=$(resolve_v4 "$TGT") || deny "hostname $TGT no longer resolves to IPv4 at execution time (empty or IPv6-only); pinned=$PIN_CSV (fail closed)"
  while IFS= read -r ip; do [[ -n "$ip" ]] && RERESOLVED_IPS+=("$ip"); done <<< "$ips"
  (( ${#RERESOLVED_IPS[@]} > 0 )) || deny "hostname $TGT resolves to no IPv4 address at execution time; pinned=$PIN_CSV (fail closed)"
  RE_CSV=$(IFS=,; printf '%s' "${RERESOLVED_IPS[*]}")
  log_required "RESOLVE $TGT (pre-execution re-check) ipv4=$RE_CSV resolvedName=$TGT pinnedIps=$PIN_CSV"
  if issue=$(name_address_issue "$TGT" "$NAME_HOW" "${RERESOLVED_IPS[@]}"); then deny "pre-execution re-check (possible DNS rebinding, fail closed): $issue"; fi
  # a name that now resolves to public space needs ownership proof as well (OWN)
  for ip in "${RERESOLVED_IPS[@]}"; do
    if is_public_v4 "$ip"; then
      if issue=$(own_issue "name" "$TGT"); then deny "pre-execution re-check (fail closed): $issue"; fi
      break
    fi
  done
  # resolve_v4 output is sort -u, so equal address sets give equal strings
  if [[ "$RE_CSV" != "$PIN_CSV" ]]; then
    ADDED=""; REMOVED=""
    for ip in "${RERESOLVED_IPS[@]}"; do [[ ",$PIN_CSV," == *",$ip,"* ]] || ADDED="${ADDED:+$ADDED,}$ip"; done
    for ip in "${PINNED_IPS[@]}"; do [[ ",$RE_CSV," == *",$ip,"* ]] || REMOVED="${REMOVED:+$REMOVED,}$ip"; done
    log_required "RESOLVE-CHANGED $TGT address set differs between scope check and execution (checked=$PIN_CSV now=$RE_CSV added=$ADDED removed=$REMOVED); every re-resolved address passed the scope rules, allowed (round-robin/CDN rotation)"
    echo "WARN: hostname $TGT re-resolved to a different address set (checked=$PIN_CSV now=$RE_CSV); all addresses are in scope, continuing." >&2
  fi
fi

log_required "RUN     tier=$TIER task=$TASKID cmd=$CMD argsSha256=$ARGS_SHA"
EVI="$ENGDIR/evidence"
mkdir -p "$EVI" || { echo "Execution error: cannot create $EVI" >&2; exit 1; }
# Normalised defensive-tool output location (S-2): evidence/defensive/<tool>/ must exist before the tool runs
if [[ -n "$DEF_OUT" ]]; then
  if [[ "$DEF_OUT_KIND" == "file" ]]; then mkdir -p "$(dirname "$DEF_OUT")"; else mkdir -p "$DEF_OUT"; fi ||
    { echo "Execution error: cannot create the output folder for $DEF_OUT" >&2; exit 1; }
fi
if [[ -z "$OUTFILE" ]]; then
  if [[ -n "$TASKID" ]]; then label="${TASKID}_${TARGET}"; else label="$CMD"; fi
  safe=$(printf '%s' "$label" | tr -cs 'A-Za-z0-9._-' '_' | cut -c1-90)
  OUTFILE="$EVI/${safe}.txt"
fi
# Never overwrite earlier evidence on a rerun: add a timestamp suffix instead
if [[ -e "$OUTFILE" ]]; then
  base="${OUTFILE%.*}"; ext=""; [[ "$OUTFILE" == *.* ]] && ext=".${OUTFILE##*.}"
  [[ "$base" == "$OUTFILE" ]] && ext=""
  sfx=0
  while :; do
    cand="${base}_$(date -u +%Y%m%dT%H%M%S)_$$_${sfx}${ext}"
    [[ -e "$cand" ]] || break
    sfx=$((sfx + 1))
  done
  OUTFILE="$cand"
fi
# Hash the decision inputs before the tool runs (what the guard actually evaluated)
SCOPE_SHA=$(sha_file "$SCOPE"); APP_SHA=$(sha_file "$APPFILE")
START=$(date +%s)
# redactOutputJsonFields (S-2): JSON string fields of the tool's stdout that hold raw secrets (trufflehog)
# never reach the console or the evidence file
REDACT_SED=""
if [[ -n "$DEF_SPEC" ]]; then
  RDF=$(dj '[(.redactOutputJsonFields // [])[] | tostring | select(test("^[A-Za-z0-9_]+$"))] | join("|")')
  [[ -n "$RDF" ]] && REDACT_SED="s/\"($RDF)\"[[:space:]]*:[[:space:]]*\"([^\"\\\\]|\\\\.)*\"/\"\\1\":\"***\"/g"
fi
if [[ -n "$REDACT_SED" ]]; then
  "$TOOL_EXEC" ${ARGV[@]+"${ARGV[@]}"} ${TARGS[@]+"${TARGS[@]}"} 2>&1 | sed -E "$REDACT_SED" | tee "$OUTFILE"
else
  "$TOOL_EXEC" ${ARGV[@]+"${ARGV[@]}"} ${TARGS[@]+"${TARGS[@]}"} 2>&1 | tee "$OUTFILE"
fi
RC=${PIPESTATUS[0]}
DUR=$(( $(date +%s) - START ))
SHA=$(sha_file "$OUTFILE")

# Engagement-relative, forward-slash path so the manifest survives moving the folder
ENG_ABS=$(cd "$ENGDIR" 2>/dev/null && pwd -P)
relpath() {
  local d f; d=$(cd "$(dirname "$1")" 2>/dev/null && pwd -P) || { printf '%s' "$1"; return; }
  f="$d/$(basename "$1")"
  if [[ -n "$ENG_ABS" && "$f" == "$ENG_ABS/"* ]]; then printf '%s' "${f#"$ENG_ABS/"}"; else printf '%s' "$f"; fi
}
# Files the tool wrote itself (nmap -oN/-oG/-oX/-oS/-oA, nuclei/httpx -o and exports)
OUTPUTS='[]'
OUTS=$(flag_values "oN oG oX oS o output je json-export jle jsonl-export se sarif-export")
while IFS= read -r pfx; do [[ -n "$pfx" ]] && OUTS="$OUTS$NL$pfx.nmap$NL$pfx.gnmap$NL$pfx.xml"; done < <(flag_values "oA")
if [[ -n "$DEF_SPEC" ]]; then
  # defensive tools write their reports through these flags (gitleaks -r, testssl --jsonfile, ...) or a folder
  OUTS="$OUTS$NL$(flag_values "r report-path jsonfile jsonfile-pretty csvfile htmlfile logfile oJ oj oC oH oL output-file")"
  if [[ -n "$DEF_OUT" && "$DEF_OUT_KIND" != "file" && -d "$DEF_OUT" ]]; then
    OUTS="$OUTS$NL$(find "$DEF_OUT" -type f 2>/dev/null | head -n 500)"
  fi
fi
while IFS= read -r of; do
  [[ -n "$of" && -f "$of" ]] || continue
  OUTPUTS=$(jq -c --arg f "$(relpath "$of")" --arg s "$(sha_file "$of")" '. + [{file: $f, sha256: $s}] | unique_by(.file)' <<< "$OUTPUTS")
done <<< "$OUTS"

# Append-only, hash-chained JSONL manifest: each entry records the SHA-256 of the previous line,
# so an edited or deleted entry breaks the chain. evidence-manifest.json is a derived view.
JSONL="$EVI/evidence-manifest.jsonl"; LEGACY="$EVI/evidence-manifest.json"
CHAIN_RESTART='{}'
if [[ ! -f "$JSONL" && -f "$LEGACY" ]]; then
  # One-time import of a pre-JSONL manifest; an unparseable one is preserved, never reset
  if jq -e '[if type == "array" then .[] else . end | select(type == "object") | select(.schema == "axoltek.evidence/v1")] | length > 0' "$LEGACY" >/dev/null 2>&1; then
    # DOM-26: the view holds hash-chained v1 entries but the authoritative JSONL is gone. Never
    # rebuild a chain from the (editable) view: preserve it and start a new, flagged chain.
    ORPHAN="$LEGACY.orphan-$(date -u +%Y%m%dT%H%M%S)"
    mv -f "$LEGACY" "$ORPHAN" || { echo "Execution error: cannot preserve $LEGACY" >&2; exit 1; }
    OSHA=$(sha_file "$ORPHAN")
    CHAIN_RESTART=$(jq -nc --arg f "$(basename "$ORPHAN")" --arg s "$OSHA" '{chainRestart: true, orphanedView: $f, orphanedViewSha256: $s}')
    log "WARN    manifest JSONL missing; possible tampering. Derived view preserved as $(basename "$ORPHAN") (sha256=$OSHA); a new chain starts with chainRestart=true" || true
  elif jq -e . "$LEGACY" >/dev/null 2>&1; then
    prev=""
    while IFS= read -r le; do
      line=$(jq -c --arg p "$prev" '. + {legacyImport: true, prevEntrySha256: $p}' <<< "$le")
      printf '%s\n' "$line" >> "$JSONL" || { log "ERROR   task=$TASKID msg=cannot append to evidence manifest" || true; echo "Execution error: cannot append to $JSONL" >&2; exit 1; }
      prev=$(sha_text "$line")
    done < <(jq -c 'if type == "array" then .[] else . end | select(type == "object")' "$LEGACY")
  else
    cp "$LEGACY" "$LEGACY.unreadable-$(date -u +%Y%m%dT%H%M%S)"
    log "WARN    legacy evidence-manifest.json unreadable; preserved" || true
  fi
fi
PREV_LINE=""; SEQ=1
if [[ -f "$JSONL" ]]; then
  PREV_LINE=$(awk 'NF { l = $0 } END { print l }' "$JSONL")
  SEQ=$(( $(awk 'NF { c++ } END { print c + 0 }' "$JSONL") + 1 ))
fi
PREV_SHA=""; [[ -n "$PREV_LINE" ]] && PREV_SHA=$(sha_text "$PREV_LINE")
APPROVAL_JSON='null'
if (( TIER >= 2 )); then
  APPROVAL_JSON=$(jq -nc --arg b "$APP_BY" --arg a "$APP_AT" --arg e "$APP_EXP" --arg c "$APP_CISO" '{approvedBy: $b, approvedAt: $a, expiresAt: $e, cisoSignoffBy: $c}')
fi
# Optional axoltek.evidence/v1 fields for name targets (readers ignore unknown keys; the chain hashes
# whole lines): the name, the pinned check-time addresses, what the tool was handed, the re-resolution
RESOLUTION_JSON='{}'
if (( IS_NAME && ${#PINNED_IPS[@]} > 0 )); then
  if (( KEEPS_NAME )); then EXEC_T="$TARGET"; else EXEC_T=$(IFS=,; printf '%s' "${EXEC_TARGETS[*]}"); fi
  RE_T=""; (( ${#RERESOLVED_IPS[@]} > 0 )) && RE_T=$(IFS=,; printf '%s' "${RERESOLVED_IPS[*]}")
  RESOLUTION_JSON=$(jq -nc --arg n "$TGT" --arg p "$(IFS=,; printf '%s' "${PINNED_IPS[*]}")" --arg x "$EXEC_T" --arg r "$RE_T" \
    '{resolvedName: $n, pinnedIps: ($p | split(",")), executedTarget: $x} + (if $r == "" then {} else {reResolvedIps: ($r | split(","))} end)') || RESOLUTION_JSON='{}'
fi
# Optional fields (readers ignore unknown keys): the caller's argument hash (AI-3), whether the approval
# was bound to it, and for defensive tools (S-2) the target kind and the normalised output location
DEF_POLICY_SHA=$(sha_file "$DEF_FILE")
EXTRA_JSON=$(jq -nc --arg as "$ARGS_SHA" --argjson tier "$TIER" --argjson bound "$APP_BOUND" --arg def "${DEF_SPEC:+1}" \
  --arg kind "$TARGET_KIND" --arg tool "$TOOL_LEAF" --arg sub "$DEF_SUB" --arg okind "$DEF_OUT_KIND" \
  --arg opath "$( [[ -n "$DEF_OUT" ]] && relpath "$DEF_OUT" )" --arg psha "$DEF_POLICY_SHA" \
  '{argsSha256: $as} + (if $tier >= 2 then {approvalArgsBound: ($bound == 1)} else {} end)
   + (if $def == "1" then {targetKind: $kind, defensiveOutput: {tool: $tool, subcommand: $sub, kind: $okind, path: $opath, policySha256: $psha}} else {} end)') || EXTRA_JSON='{}'
LINE=$(jq -nc \
  --argjson seq "$SEQ" --arg ts "$(date -u +%Y-%m-%dT%H:%M:%SZ)" --arg task "$TASKID" --argjson tier "$TIER" \
  --arg tool "$TOOL" --arg target "$TARGET" --arg cmd "$CMD" --argjson rc "$RC" --argjson dur "$DUR" \
  --arg file "$(relpath "$OUTFILE")" --arg sha "$SHA" --argjson outputs "$OUTPUTS" \
  --arg ssha "$SCOPE_SHA" --arg asha "$APP_SHA" --argjson approval "$APPROVAL_JSON" \
  --arg by "${USER:-unknown}@$(hostname 2>/dev/null || echo unknown)" --arg prev "$PREV_SHA" --argjson restart "$CHAIN_RESTART" \
  --argjson resolution "$RESOLUTION_JSON" --argjson extra "$EXTRA_JSON" \
  '{schema: "axoltek.evidence/v1", seq: $seq, timestamp: $ts, taskId: $task, tier: $tier, tool: $tool, target: $target,
    command: $cmd, exitCode: $rc, durationSec: $dur, file: $file, sha256: $sha, outputs: $outputs,
    inputs: {scopeSha256: $ssha, approvalsSha256: $asha}, approval: $approval, collectedBy: $by, prevEntrySha256: $prev} + $restart + $resolution + $extra') ||
  { log "ERROR   task=$TASKID msg=cannot build manifest entry" || true; echo "Execution error: cannot build manifest entry" >&2; exit 1; }
printf '%s\n' "$LINE" >> "$JSONL" || { log "ERROR   task=$TASKID msg=cannot append to evidence manifest" || true; echo "Execution error: cannot append to $JSONL" >&2; exit 1; }
# Derived array view for existing readers, replaced atomically (CQ-09)
TMPV="$LEGACY.tmp-$$"
if jq -s '.' "$JSONL" > "$TMPV" 2>/dev/null && mv -f "$TMPV" "$LEGACY"; then :; else
  rm -f "$TMPV"; log "WARN    could not refresh evidence-manifest.json view (JSONL is authoritative)" || true
fi

log "DONE    exit=$RC duration=${DUR}s sha256=$SHA out=$(relpath "$OUTFILE") manifestSeq=$SEQ" || true
# exit 2 is reserved for policy denials; a tool that itself exits 2 is reported as 10 (CQ-04)
(( RC == 2 )) && exit 10
exit "$RC"
