# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
<#
.SYNOPSIS
  Plan (and optionally start) a SELF-HOSTED interactsh server for nuclei out-of-band (OAST) checks.

.DESCRIPTION
  Requirement row 17 / roadmap OAST: nuclei must never use ProjectDiscovery's public interactsh servers
  (oast.pro, oast.live, oast.site, oast.online, oast.fun, oast.me, interact.sh, interactsh.com), because
  every out-of-band template would send the scanned target names to a third party. The scope guard
  therefore adds -ni (interactsh disabled) to every nuclei run, unless -iserver names the engagement's
  own server from scope.json:

      "oast": { "server": "https://oast.example.org", "token_env": "AXOLTEK_INTERACTSH_TOKEN" }

  This helper prints (default) or runs (-Run) the command for an interactsh-server bound to
  infrastructure YOU operate:
    - a domain you control whose NS records are delegated to this host (-Domain);
    - the public IP of this host that those NS records point to (-PublicIp);
    - authentication enabled, with the token read from an environment variable (-TokenEnv), never
      from the command line of this script and never written to disk by it.

  Nothing is downloaded without consent: Docker mode refuses to pull a missing image unless
  -AllowDownload is given; Binary mode needs interactsh-server already on PATH and only prints how
  to install it. Floating tags such as 'latest' are refused (pin a version you have reviewed).

  The server is a passive listener (DNS/HTTP/SMTP callbacks); it does not scan anything.

.PARAMETER Domain       Domain delegated to this host for OAST callbacks (e.g. oast.example.org).
.PARAMETER PublicIp     Public IPv4 of this host (the NS/glue target).
.PARAMETER ListenIp     Address to bind (default 0.0.0.0).
.PARAMETER TokenEnv     Environment variable that holds the server auth token (default AXOLTEK_INTERACTSH_TOKEN).
.PARAMETER Mode         Docker (default) or Binary.
.PARAMETER ImageTag     Pinned projectdiscovery/interactsh-server tag (default v1.2.4; 'latest' is refused).
.PARAMETER Run          Start it. Without -Run the script only prints the plan and the scope.json snippet.
.PARAMETER AllowDownload  Allow 'docker run' to pull the pinned image if it is not present locally.

.EXAMPLE
  pwsh tools/runner/Start-Interactsh.ps1 -Domain oast.example.org -PublicIp 203.0.113.25
.EXAMPLE
  $env:AXOLTEK_INTERACTSH_TOKEN = '<long random value>'
  pwsh tools/runner/Start-Interactsh.ps1 -Domain oast.example.org -PublicIp 203.0.113.25 -Run -AllowDownload
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory)] [string]$Domain,
  [Parameter(Mandatory)] [string]$PublicIp,
  [string]$ListenIp = '0.0.0.0',
  [string]$TokenEnv = 'AXOLTEK_INTERACTSH_TOKEN',
  [ValidateSet('Docker', 'Binary')] [string]$Mode = 'Docker',
  [string]$ImageTag = 'v1.2.4',
  [switch]$Run,
  [switch]$AllowDownload
)
$ErrorActionPreference = 'Stop'

$publicOast = @('oast.pro', 'oast.live', 'oast.site', 'oast.online', 'oast.fun', 'oast.me', 'interact.sh', 'interactsh.com')
$d = $Domain.Trim().TrimEnd('.').ToLowerInvariant()
if ($d -notmatch '^(?=.*[a-z])[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$') { Write-Host "FAIL: -Domain '$Domain' is not a valid domain name" -ForegroundColor Red; exit 1 }
foreach ($p in $publicOast) { if ($d -eq $p -or $d.EndsWith(".$p")) { Write-Host "FAIL: $d is a public ProjectDiscovery interactsh domain; use a domain you control" -ForegroundColor Red; exit 1 } }
foreach ($ip in @($PublicIp, $ListenIp)) {
  if ($ip -notmatch '^(0|[1-9]\d{0,2})(\.(0|[1-9]\d{0,2})){3}$' -or @($ip.Split('.') | Where-Object { [int]$_ -gt 255 }).Count -gt 0) { Write-Host "FAIL: '$ip' is not a canonical IPv4 address" -ForegroundColor Red; exit 1 }
}
if ($TokenEnv -notmatch '^[A-Za-z_][A-Za-z0-9_]{0,63}$') { Write-Host "FAIL: -TokenEnv must be an environment variable NAME" -ForegroundColor Red; exit 1 }
if ($ImageTag -notmatch '^v?\d+\.\d+\.\d+$') { Write-Host "FAIL: -ImageTag '$ImageTag' must be a pinned version (e.g. v1.2.4); floating tags are refused" -ForegroundColor Red; exit 1 }
$token = [Environment]::GetEnvironmentVariable($TokenEnv)
$image = "projectdiscovery/interactsh-server:$ImageTag"
$serverArgs = @('-domain', $d, '-ip', $PublicIp, '-listen-ip', $ListenIp, '-auth', '-token', '<value of $env:' + $TokenEnv + '>')

Write-Host "Self-hosted interactsh plan"
Write-Host "  1. DNS (at your registrar / parent zone): NS record  $d -> ns1.$d ; glue A record  ns1.$d -> $PublicIp"
Write-Host "  2. Firewall on this host: allow inbound 53/udp+tcp, 80/tcp, 443/tcp (and 25/tcp for SMTP callbacks) from anywhere;"
Write-Host "     nothing else is needed. Run it on infrastructure you operate, never on a scanned target."
if ($Mode -eq 'Docker') {
  Write-Host "  3. Start: docker run -d --name axoltek-interactsh --restart unless-stopped -p 53:53/udp -p 53:53 -p 80:80 -p 443:443 -p 25:25 $image $($serverArgs -join ' ')"
} else {
  Write-Host "  3. Start: interactsh-server $($serverArgs -join ' ')"
  Write-Host "     (install it yourself after reviewing the release, e.g. go install -v github.com/projectdiscovery/interactsh/cmd/interactsh-server@$ImageTag)"
}
Write-Host "  4. scope.json (the guard then accepts '-iserver https://$d' and run-engagement.ps1 passes it to nuclei):"
Write-Host "       `"oast`": { `"server`": `"https://$d`", `"token_env`": `"$TokenEnv`" }"
Write-Host "     and set `$env:$TokenEnv on the scanning host before run-engagement.ps1 (the token is passed to nuclei"
Write-Host "     as -itoken and masked as *** in the activity log and evidence manifest)."

if (-not $Run) { Write-Host "Plan only (add -Run to start it)." -ForegroundColor Yellow; exit 0 }
if (-not $token) { Write-Host "FAIL: `$env:$TokenEnv is empty; set a long random token first (authentication is mandatory)" -ForegroundColor Red; exit 1 }
if ($token.Length -lt 24) { Write-Host "FAIL: the token in `$env:$TokenEnv is shorter than 24 characters" -ForegroundColor Red; exit 1 }
$realArgs = @('-domain', $d, '-ip', $PublicIp, '-listen-ip', $ListenIp, '-auth', '-token', $token)

if ($Mode -eq 'Docker') {
  if (-not (Get-Command docker -ErrorAction SilentlyContinue)) { Write-Host "FAIL: docker is not installed" -ForegroundColor Red; exit 1 }
  $prevEap = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
  & docker image inspect $image *> $null
  $present = ($LASTEXITCODE -eq 0)
  $ErrorActionPreference = $prevEap
  if (-not $present -and -not $AllowDownload) {
    Write-Host "FAIL: image $image is not present locally and -AllowDownload was not given (no download without consent)" -ForegroundColor Red
    exit 1
  }
  $dockerArgs = @('run', '-d', '--name', 'axoltek-interactsh', '--restart', 'unless-stopped', '-p', '53:53/udp', '-p', '53:53', '-p', '80:80', '-p', '443:443', '-p', '25:25', $image) + $realArgs
  & docker @dockerArgs
  if ($LASTEXITCODE -ne 0) { Write-Host "FAIL: docker run exited $LASTEXITCODE" -ForegroundColor Red; exit 1 }
} else {
  if (-not (Get-Command interactsh-server -ErrorAction SilentlyContinue)) { Write-Host "FAIL: interactsh-server is not on PATH (this script never downloads it)" -ForegroundColor Red; exit 1 }
  Start-Process -FilePath 'interactsh-server' -ArgumentList $realArgs -NoNewWindow
}
Write-Host "interactsh-server started for $d (auth enabled)." -ForegroundColor Green
exit 0
