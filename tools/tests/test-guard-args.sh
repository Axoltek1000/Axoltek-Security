#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
# Offline regression harness for the bash scope guard (tools/runner/invoke-safescan.sh): the bash twin
# of tools/tests/Test-GuardArgs.ps1 for the AI-adversary defence guard lane (S-2 defensive tools, OAST,
# S-7 nuclei payload denylist, OWN ownership gate, AI-3 approval argument binding) plus a few existing
# controls as positive/negative anchors.
#
# Every case runs the real guard with --check-only: it evaluates every policy check and exits before
# any tool is looked up or executed, so nothing is scanned and no network is used. Fixtures live in a
# throwaway temp folder; only RFC 5737/unused addresses and local folders are named.
#
# Usage: bash tools/tests/test-guard-args.sh        (needs bash, jq, sha256sum or shasum)
# Exit: 0 = every case passed (or jq missing: SKIP), 1 = at least one failure.
set -uo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
REPO=$(cd "$HERE/../.." && pwd -P)
command -v jq >/dev/null 2>&1 || { echo "SKIP: jq is not installed (the bash guard requires it)"; exit 0; }
# Windows bash (Git Bash/MSYS2) with a native jq.exe: -b stops CRLF output (the guard does the same), and
# MSYS path conversion is switched off for the harness's own jq calls. They only build JSON from values and
# never open files, and a POSIX path value (the repo folder as an approval target) must be stored exactly as
# the guard will see it, not rewritten to C:/... on its way into jq.exe.
case "$(uname -s 2>/dev/null)" in
  MINGW*|MSYS*|CYGWIN*)
    if [[ "$(command jq -b -n '"x"' 2>/dev/null)" == '"x"' ]]; then HJQ_B=(-b); else HJQ_B=(); fi
    jq() { MSYS2_ARG_CONV_EXCL='*' MSYS_NO_PATHCONV=1 command jq ${HJQ_B[@]+"${HJQ_B[@]}"} "$@"; };;
esac
TMP=$(mktemp -d 2>/dev/null || mktemp -d -t guardh)
trap 'rm -rf "$TMP"' EXIT

# Run the guard from a mirror with LF line endings (a Windows checkout may carry CRLF); data/guard is
# copied next to it so the guard finds its policy files at the same relative path.
mkdir -p "$TMP/mirror/tools/runner" "$TMP/mirror/data"
tr -d '\r' < "$REPO/tools/runner/invoke-safescan.sh" > "$TMP/mirror/tools/runner/invoke-safescan.sh"
cp -R "$REPO/data/guard" "$TMP/mirror/data/guard"
GUARD="$TMP/mirror/tools/runner/invoke-safescan.sh"

iso_rel() { # $1 = offset like "-1 hour" / "+1 day" / "-31 days" -> UTC ISO 8601 with Z
  date -u -d "$1" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null && return
  local n u; read -r n u <<< "$1"; u="${u%s}"
  case "$u" in hour) u=H;; day) u=d;; minute) u=M;; esac
  date -u -v"${n}${u}" +%Y-%m-%dT%H:%M:%SZ
}
sha_of() { if command -v sha256sum >/dev/null 2>&1; then printf '%s' "$1" | sha256sum | awk '{print $1}'; else printf '%s' "$1" | shasum -a 256 | awk '{print $1}'; fi; }

ENG="$TMP/engagement"; REPOD="$TMP/repo"; OTHER="$TMP/other"
mkdir -p "$ENG" "$REPOD" "$OTHER"; echo "harness" > "$REPOD/README.txt"
START=$(iso_rel "-1 hour"); END=$(iso_rel "+1 day")
TOK="axv-0123456789abcdef0123456789abcdef"; TOKSHA=$(sha_of "$TOK")
BASE=$(jq -n --arg s "$START" --arg e "$END" '{engagement: "bash guard harness (synthetic)", authorizedBy: "Harness Owner",
  window: {start: $s, end: $e}, maxRatePps: 100, inScopeCidrs: ["192.0.2.0/24"], inScopeHosts: [], inScopeDomains: [],
  outOfScope: ["192.0.2.200"], prohibitedPatterns: [], tier3Governance: {enabled: false, socNotified: false, changeWindowTicket: ""}}')
mkscope() { jq -n --argjson b "$BASE" "\$b + $2" > "$ENG/$1"; }
mkscope scope.json '{}'
mkscope scope-paths.json "{inScopePaths: [\"$REPOD\"]}"
mkscope scope-verify.json "{inScopePaths: [\"$REPOD\"], liveSecretVerification: {enabled: true, approvedBy: \"Harness Approver\"}}"
mkscope scope-oast.json '{oast: {server: "https://oast.corp-test.internal", token_env: "AXOLTEK_HARNESS_OAST_TOKEN"}}'
mkscope scope-oast-strict.json '{oast: {server: "", requireExplicit: true}}'
mkscope scope-engid.json '{engagementId: "ENG-HARNESS-A"}'
mkscope scope-t3.json '{tier3Governance: {enabled: true, socNotified: true, changeWindowTicket: "CHG-HARNESS-T3"}}'
PUB='inScopeCidrs: ["192.0.2.0/24", "100.128.0.0/24", "100.128.1.0/24", "100.128.4.0/23"], cloudAccounts: [{provider: "aws", accountId: "123456789012"}, {provider: "aws", accountId: "210987654321"}]'
mkscope scope-public.json "{$PUB, ownership: {token: \"$TOK\"}}"
mkscope scope-public-notoken.json "{$PUB}"

mkdir -p "$ENG/ownership"
rec() { jq -n --arg s "$1" --arg k "$2" --arg at "$(iso_rel "$3")" --arg t "$4" '{subject: $s, kind: $k, method: "x", verified: true, verifiedAt: $at, tokenSha256: $t}'; }
jq -n --argjson a "$(rec 100.128.0.0/24 ipblock "-1 day" "$TOKSHA")" --argjson b "$(rec 100.128.4.0/24 ipblock "-1 day" "$TOKSHA")" \
      --argjson c "$(rec 100.128.5.0/24 ipblock "-1 day" "$TOKSHA")" --argjson d "$(rec 100.128.1.0/24 ipblock "-31 days" "$TOKSHA")" \
      --argjson e "$(rec aws:123456789012 cloud "-2 days" "$TOKSHA")" \
      '{schema: "axoltek.ownership/v1", records: [$a, $b, $c, $d, $e]}' > "$ENG/ownership/ownership-verification.json"

APPAT=$(iso_rel "-10 minutes"); APPEXP=$(iso_rel "+2 hours")
appr() { jq -n --arg id "$1" --arg tool "$2" --arg tg "$3" --arg at "$APPAT" --arg ex "$APPEXP" --argjson x "$4" \
  '{taskId: $id, tool: $tool, target: $tg, tier: 2, status: "APPROVED", approvedBy: "Harness Approver", approvedAt: $at, expiresAt: $ex} + $x'; }
SHA_DAST="66c16d65c5121d000a7e218bff5dbb6805b919f087b161b16ced6e440b8f8cdb"
SHA_THV="b45f40e230f44fc4a23478e98c73f1f9b000e78c2342adbaaff4c1c6db4b1fa9"
# Tier-3 approval for the distinct-person check: t3appr TASKID APPROVEDBY CISOSIGNOFFBY
t3appr() { appr "$1" nuclei http://192.0.2.10 "$(jq -n --arg by "$2" --arg ci "$3" --arg sha "$SHA_DAST" \
  '{tier: 3, argsSha256: $sha, approvedBy: $by, cisoSignoffBy: $ci, rollbackPlan: "harness rollback"}')"; }
# Non-ASCII names as UTF-8 byte escapes (file stays ASCII): fullwidth 'Jane Doe', two distinct CJK names.
FW_JANE_DOE=$'\xef\xbc\xaa\xef\xbd\x81\xef\xbd\x8e\xef\xbd\x85 \xef\xbc\xa4\xef\xbd\x8f\xef\xbd\x85'
CJK_A=$'\xe6\x9d\x8e\xe9\x9b\xb7'; CJK_B=$'\xe7\x8e\x8b\xe8\x8a\xb3'
# Binding fields are built by jq, never as hand-escaped JSON inside "$(...)": bash 3.2 (macOS /bin/bash)
# brace-expanded "{\"argsSha256\": ..., \"engagementId\": ...}" there (the comma split it into two
# arguments), so approvals.json was never written and every Tier-2/3 case failed. Each entry is computed
# into a variable first, then assembled.
bind() { jq -n --arg s "$1" --arg e "${2-}" '{argsSha256: $s} + (if $e == "" then {} else {engagementId: $e} end)'; }
A_DAST=$(appr T2-HARNESS-DAST-01 nuclei http://192.0.2.10 '{}')
A_BOUND=$(appr T2-HARNESS-BOUND-01 nuclei http://192.0.2.10 "$(bind "$SHA_DAST")")
A_ENGID=$(appr T2-HARNESS-ENGID-01 nuclei http://192.0.2.10 "$(bind "$SHA_DAST" ENG-HARNESS-A)")
A_THV=$(appr T2-HARNESS-TH-VERIFY-01 trufflehog "$REPOD" "$(bind "$SHA_THV")")
A_THU=$(appr T2-HARNESS-TH-UNBOUND-01 trufflehog "$REPOD" '{}')
A_SOD_OK=$(t3appr T3-HARNESS-SOD-OK 'Jane Doe' 'John Roe')
A_SOD_SP=$(t3appr T3-HARNESS-SOD-SPACES 'Jane Doe' 'jane  doe')
A_SOD_DOT=$(t3appr T3-HARNESS-SOD-DOT 'Jane Doe' 'Jane.Doe')
A_SOD_JN=$(t3appr T3-HARNESS-SOD-JOINED 'Jane Doe' 'JaneDoe')
A_SOD_PU=$(t3appr T3-HARNESS-SOD-PUNCT ' jane-doe ' 'JANE_DOE.')
A_SOD_CD=$(t3appr T3-HARNESS-SOD-CISODASH 'Jane Operator' '-')
A_SOD_BD=$(t3appr T3-HARNESS-SOD-BYDOTS '...' 'Jane Operator')
A_SOD_FW=$(t3appr T3-HARNESS-SOD-FULLWIDTH 'Jane Doe' "$FW_JANE_DOE")
A_SOD_CJK=$(t3appr T3-HARNESS-SOD-CJK "$CJK_A" "$CJK_B")
jq -n --argjson a "$A_DAST" --argjson b "$A_BOUND" --argjson c "$A_ENGID" --argjson d "$A_THV" --argjson e "$A_THU" \
      --argjson f "$A_SOD_OK" --argjson g "$A_SOD_SP" --argjson h "$A_SOD_DOT" --argjson i "$A_SOD_JN" \
      --argjson j "$A_SOD_PU" --argjson k "$A_SOD_CD" --argjson l "$A_SOD_BD" --argjson m "$A_SOD_FW" --argjson n "$A_SOD_CJK" \
      '{tasks: [$a, $b, $c, $d, $e, $f, $g, $h, $i, $j, $k, $l, $m, $n]}' > "$ENG/approvals.json" ||
  { echo "HARNESS ERROR: could not build approvals.json"; exit 1; }

PASS=0; FAIL=0
# case NAME EXPECT(allow|deny) TOOL TARGET TIER TASK SCOPEFILE REASON-REGEX -- ARGS...
case_() {
  local name="$1" expect="$2" tool="$3" target="$4" tier="$5" task="$6" scope="$7" reason="$8"; shift 8
  [[ "${1:-}" == "--" ]] && shift
  local out rc
  out=$(bash "$GUARD" --tool "$tool" --target "$target" --tier "$tier" --task-id "$task" --scope "$ENG/$scope" \
        --engagement "$ENG" --check-only -- "$@" 2>&1); rc=$?
  if [[ "$expect" == "allow" ]]; then
    if (( rc == 0 )); then PASS=$((PASS + 1)); echo "  PASS  [allow] $name"; else FAIL=$((FAIL + 1)); echo "  FAIL  [allow] $name -- exit $rc: $(printf '%s' "$out" | grep -m1 DENIED)"; fi
  else
    if (( rc == 2 )) && [[ "$out" =~ $reason ]]; then PASS=$((PASS + 1)); echo "  PASS  [deny ] $name"
    else FAIL=$((FAIL + 1)); echo "  FAIL  [deny ] $name -- exit $rc, expected /$reason/: $(printf '%s' "$out" | head -n 3)"; fi
  fi
}
T=192.0.2.10; U=http://192.0.2.10
echo "bash guard harness ($(bash --version | head -n 1)) - temp: $TMP"
# anchors (existing behaviour)
case_ 'nmap -sT in scope'                    allow nmap   $T 1 '' scope.json '' -- -sT
case_ 'nmap -iL refused'                     deny  nmap   $T 1 '' scope.json 'target-injecting' -- -iL x.txt
case_ 'nuclei -tags cve (guard adds -ni)'    allow nuclei $U 1 '' scope.json '' -- -tags cve
case_ 'tool not allowlisted'                 deny  curl   $T 1 '' scope.json 'not in the guard allowlist'
# GUARD-02: attached '--flag=value' form gets the same checks; config/proxy/resolver flags refused
case_ 'nuclei -config=<yaml> refused'        deny  nuclei $U 1 '' scope.json 'GUARD-02' -- -config=/tmp/evil.yaml
case_ 'nuclei -proxy=<url> refused'          deny  nuclei $U 1 '' scope.json 'GUARD-02' -- -proxy=http://203.0.113.9:8080
case_ 'httpx -config=<yaml> refused'         deny  httpx  $U 1 '' scope.json 'GUARD-02' -- -config=x.yaml
case_ 'nmap --dns-servers=<ip> refused'      deny  nmap   $T 1 '' scope.json 'GUARD-02' -- -sn --dns-servers=8.8.8.8
case_ 'nuclei -H=<url> names an address'     deny  nuclei $U 1 '' scope.json 'names an address' -- -H=http://198.51.100.9
case_ 'nmap --exclude=<ip> allowed'          allow nmap   $T 1 '' scope.json '' -- -sT --exclude=192.0.2.200
# GUARD-04 parity: tool output files confined to <engagement>/evidence or /assets
case_ 'nmap -oN manifest refused'            deny  nmap   $T 1 '' scope.json 'protected engagement file' -- -sn -oN "$ENG/evidence/evidence-manifest.jsonl"
case_ 'nmap -oX scope.json refused'          deny  nmap   $T 1 '' scope.json 'outside the engagement' -- -sn -oX "$ENG/scope.json"
case_ 'nmap -oN traversal refused'           deny  nmap   $T 1 '' scope.json 'outside the engagement' -- -sn -oN "$ENG/evidence/../approvals.json"
case_ 'nmap -oNfile attached refused'        deny  nmap   $T 1 '' scope.json 'attached path' -- -sn -oN/tmp/x.txt
case_ 'nuclei -o=<outside> refused'          deny  nuclei $U 1 '' scope.json 'outside the engagement' -- -tags cve -o=/tmp/n.jsonl
case_ 'nmap -oG <eng>/assets allowed'        allow nmap   $T 1 '' scope.json '' -- -sn -oG "$ENG/assets/discovery_x.gnmap"
# S-2
case_ 'gitleaks dir <repo>'                  allow gitleaks "$REPOD" 1 '' scope-paths.json '' -- dir
case_ 'gitleaks detect'                      allow gitleaks "$REPOD" 1 '' scope-paths.json '' -- detect --no-banner
case_ 'gitleaks protect refused'             deny  gitleaks "$REPOD" 1 '' scope-paths.json 'allowed read-only subcommands' -- protect
case_ 'gitleaks --source refused'            deny  gitleaks "$REPOD" 1 '' scope-paths.json 'refused: the repository path' -- detect --source "$OTHER"
case_ 'gitleaks extra positional'            deny  gitleaks "$REPOD" 1 '' scope-paths.json 'positional argument' -- dir "$OTHER"
case_ 'gitleaks outside inScopePaths'        deny  gitleaks "$OTHER" 1 '' scope-paths.json 'inScopePaths' -- dir
case_ 'gitleaks URL target'                  deny  gitleaks https://github.com/x/y 1 '' scope.json 'not a URL' -- git
case_ 'gitleaks missing path'                deny  gitleaks "$TMP/nope" 1 '' scope.json 'does not exist' -- dir
case_ 'trufflehog filesystem'                allow trufflehog "$REPOD" 1 '' scope-paths.json '' -- filesystem --json
case_ 'trufflehog github refused'            deny  trufflehog "$REPOD" 1 '' scope-paths.json 'allowed read-only subcommands' -- github
case_ 'trufflehog --only-verified at T1'     deny  trufflehog "$REPOD" 1 '' scope-verify.json 'requires Tier 2' -- filesystem --only-verified
case_ 'trufflehog verification w/o opt-in'   deny  trufflehog "$REPOD" 2 T2-HARNESS-TH-VERIFY-01 scope-paths.json 'liveSecretVerification.enabled = true' -- filesystem --only-verified
case_ 'trufflehog --verifier refused'        deny  trufflehog "$REPOD" 1 '' scope-paths.json 'custom verifier' -- filesystem --verifier=https://198.51.100.9/v
case_ 'trufflehog T2 verify, unbound'        deny  trufflehog "$REPOD" 2 T2-HARNESS-TH-UNBOUND-01 scope-verify.json 'bound to the exact arguments' -- filesystem --only-verified
case_ 'trufflehog T2 verify, bound + opt-in' allow trufflehog "$REPOD" 2 T2-HARNESS-TH-VERIFY-01 scope-verify.json '' -- filesystem --only-verified
case_ 'trufflehog --no-no-verification'      deny  trufflehog "$REPOD" 1 '' scope-paths.json 're-enable live secret verification' -- filesystem --no-verification --no-no-verification
case_ 'trufflehog --no-verification=false'   deny  trufflehog "$REPOD" 1 '' scope-paths.json 're-enable live secret verification' -- filesystem --no-verification=false
case_ 'trufflehog @file expansion'           deny  trufflehog "$REPOD" 1 '' scope-paths.json "starts with '@'" -- filesystem --include-paths @args.txt
case_ 'gitleaks --log-opts --ext-diff'       deny  gitleaks "$REPOD" 1 '' scope-paths.json 'refused \(matches' -- git --log-opts '--all --ext-diff'
case_ 'trivy fs'                             allow trivy "$REPOD" 1 '' scope.json '' -- fs --severity HIGH,CRITICAL
case_ 'trivy image'                          allow trivy alpine:3.20 1 '' scope.json '' -- image
case_ 'trivy server refused'                 deny  trivy "$REPOD" 1 '' scope.json 'allowed read-only subcommands' -- server
case_ 'trivy --server refused'               deny  trivy "$REPOD" 1 '' scope.json 'remote Trivy server' -- fs --server=http://198.51.100.9:4954
case_ 'trivy -o plugin= refused'             deny  trivy "$REPOD" 1 '' scope.json 'refused \(matches' -- fs -o plugin=x
case_ 'trivy image URL refused'              deny  trivy http://registry.example/x 1 '' scope.json 'not a valid container image' -- image
case_ 'osv-scanner -r'                       allow osv-scanner "$REPOD" 1 '' scope.json '' -- -r
case_ 'osv-scanner fix refused'              deny  osv-scanner "$REPOD" 1 '' scope.json 'positional argument' -- fix
case_ 'testssl.sh in scope'                  allow testssl.sh https://192.0.2.10:443 1 '' scope.json '' -- --severity LOW
case_ 'testssl.sh --mx refused'              deny  testssl.sh $T 1 '' scope.json 'every MX host' -- --mx
case_ 'testssl.sh --ip other refused'        deny  testssl.sh $T 1 '' scope.json 'must match' -- --ip=198.51.100.9
case_ 'testssl.sh --phone-out at T1'         deny  testssl.sh $T 1 '' scope.json 'requires Tier 2' -- --phone-out
case_ 'prowler aws recorded account'         allow prowler aws:123456789012 1 '' scope-public.json '' -- aws --checks a b
case_ 'prowler -B refused'                   deny  prowler aws:123456789012 1 '' scope-public.json 'write action' -- aws -B evil
case_ 'prowler --output-buck abbreviation'   deny  prowler aws:123456789012 1 '' scope-public.json 'abbreviates the refused flag' -- aws --output-buck evil
case_ 'prowler -Bevil attached value'        deny  prowler aws:123456789012 1 '' scope-public.json 'attached value or combined options' -- aws -Bevil
case_ 'prowler provider mismatch'            deny  prowler azure:tenant-1 1 '' scope-public.json 'does not match the cloud target provider' -- aws
case_ 'prowler account not listed'           deny  prowler aws:999999999999 1 '' scope-public.json 'not listed in scope.cloudAccounts' -- aws
case_ 'prowler account without record'      deny  prowler aws:210987654321 1 '' scope-public.json 'RecordCloud' -- aws
case_ 'pingcastle is Windows-only here'      deny  pingcastle $T 2 '' scope.json 'runs only on windows' -- --healthcheck
# OAST
case_ 'nuclei -iserver oast.pro'             deny  nuclei $U 1 '' scope.json 'public \(or empty\) interactsh' -- -iserver oast.pro
case_ 'nuclei -ni then -ni=false'            deny  nuclei $U 1 '' scope.json 'would re-enable interactsh' -- -tags cve -ni -ni=false
case_ 'nuclei -iserver = scope.oast.server'  allow nuclei $U 1 '' scope-oast.json '' -- -tags cve -iserver https://oast.corp-test.internal
case_ 'nuclei -iserver other server'         deny  nuclei $U 1 '' scope-oast.json 'does not match scope.oast.server' -- -iserver https://oast.elsewhere.internal
case_ 'nuclei -iserver without scope.oast'   deny  nuclei $U 1 '' scope.json 'requires scope.oast.server' -- -iserver https://oast.corp-test.internal
case_ 'nuclei requireExplicit'               deny  nuclei $U 1 '' scope-oast-strict.json 'requireExplicit' -- -tags cve
case_ 'itoken masked in denial'              deny  nuclei $U 1 '' scope-oast.json '-itoken \*\*\*' -- -iserver https://oast.corp-test.internal -itoken HARNESS-SECRET-TOKEN-9 -T5
# S-7
case_ 'nuclei -id CVE-2021-44228'            deny  nuclei $U 1 '' scope.json 'exploit-payload denylist' -- -id CVE-2021-44228
case_ 'nuclei -t .../CVE-2022-22965.yaml'    deny  nuclei $U 1 '' scope.json 'exploit-payload denylist' -- -t http/cves/2022/CVE-2022-22965.yaml
case_ 'nuclei -tags cve,rce'                 deny  nuclei $U 1 '' scope.json 'selects exploit-payload' -- -tags cve,rce
case_ 'nuclei -id detection template'        allow nuclei $U 1 '' scope.json '' -- -id CVE-2099-0001
# AI-3
case_ 'T2 approval bound to these args'      allow nuclei $U 2 T2-HARNESS-BOUND-01 scope.json '' -- -dast
case_ 'T2 approval bound to other args'      deny  nuclei $U 2 T2-HARNESS-BOUND-01 scope.json 'different argument vector' -- -dast -severity high
case_ 'T2 approval other engagementId'       deny  nuclei $U 2 T2-HARNESS-ENGID-01 scope.json 'bound to engagementId' -- -dast
case_ 'T2 approval this engagementId'        allow nuclei $U 2 T2-HARNESS-ENGID-01 scope-engid.json '' -- -dast
case_ 'T2 unbound approval still accepted'   allow nuclei $U 2 T2-HARNESS-DAST-01 scope.json '' -- -dast
# Tier-3 separation of duties: one "same person" rule (casefold, strip whitespace + punctuation)
case_ 'T3 two different people'              allow nuclei $U 3 T3-HARNESS-SOD-OK scope-t3.json '' -- -dast
case_ 'T3 same person, spaces/case'          deny  nuclei $U 3 T3-HARNESS-SOD-SPACES scope-t3.json 'same person' -- -dast
case_ 'T3 same person, Jane.Doe'             deny  nuclei $U 3 T3-HARNESS-SOD-DOT scope-t3.json 'same person' -- -dast
case_ 'T3 same person, JaneDoe'              deny  nuclei $U 3 T3-HARNESS-SOD-JOINED scope-t3.json 'same person' -- -dast
case_ 'T3 same person, punctuation variants' deny  nuclei $U 3 T3-HARNESS-SOD-PUNCT scope-t3.json 'same person' -- -dast
# An empty same-person key is not a name; bash cannot NFKC-fold, so non-ASCII-only Tier-3 names fail closed
case_ 'T3 punctuation-only CISO (-)'         deny  nuclei $U 3 T3-HARNESS-SOD-CISODASH scope-t3.json 'lacks cisoSignoffBy' -- -dast
case_ 'T3 punctuation-only approver (...)'   deny  nuclei $U 3 T3-HARNESS-SOD-BYDOTS scope-t3.json 'no recorded approver' -- -dast
case_ 'T3 fullwidth CISO fails closed'       deny  nuclei $U 3 T3-HARNESS-SOD-FULLWIDTH scope-t3.json 'cannot be compared' -- -dast
case_ 'T3 non-ASCII-only names fail closed'  deny  nuclei $U 3 T3-HARNESS-SOD-CJK scope-t3.json 'cannot be compared' -- -dast
# OWN
case_ 'public IP with valid record'          allow nmap 100.128.0.10 1 '' scope-public.json '' -- -sT
case_ 'public /23, both /24 verified'        allow nmap 100.128.4.0/23 1 '' scope-public.json '' -- -sT
case_ 'public IP, record > 30 days'          deny  nmap 100.128.1.10 1 '' scope-public.json '_axoltek-verify\.1\.128\.100\.in-addr\.arpa' -- -sT
case_ 'public IP, no ownership.token'        deny  nmap 100.128.0.10 1 '' scope-public-notoken.json 'no ownership\.token' -- -sT
case_ 'documentation range needs no proof'   allow nmap $T 1 '' scope-public-notoken.json '' -- -sT

LOG=$(cat "$ENG/activity-log.md" 2>/dev/null)
chk() { if eval "$2"; then PASS=$((PASS + 1)); echo "  PASS  $1"; else FAIL=$((FAIL + 1)); echo "  FAIL  $1"; fi; }
chk 'interactsh token never reaches the activity log' '[[ "$LOG" != *HARNESS-SECRET-TOKEN* ]]'
chk 'guard records the -ni it adds'                   '[[ "$LOG" == *"added -ni"* ]]'
chk 'OWNERSHIP-VERIFIED decisions are logged'         '[[ "$LOG" == *"OWNERSHIP-VERIFIED ip 100.128.0.10"* ]]'
chk 'unbound Tier-2 approvals are logged'             '[[ "$LOG" == *"APPROVAL-UNBOUND task=T2-HARNESS-DAST-01"* ]]'
chk 'no evidence written under --check-only'          '[[ ! -d "$ENG/evidence" ]]'
echo
if (( FAIL == 0 )); then echo "RESULT: PASS ($PASS checks)"; exit 0; fi
echo "RESULT: FAIL ($FAIL failed, $PASS passed)"; exit 1
