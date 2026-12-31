<#
.SYNOPSIS
    Runs 9-point cross-platform PowerShell 7 live verification for Project 18.
#>
[CmdletBinding()]
param(
    [ValidateSet("standalone", "attach")]
    [string]$Mode = "standalone"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$projectRoot = Split-Path -Parent $PSScriptRoot
$envPath = Join-Path $projectRoot ".env"
$envMap = @{}
foreach ($line in (Get-Content -Path $envPath)) {
    if ($line -match '^\s*#' -or $line -notmatch '=') { continue }
    $parts = $line.Split('=', 2)
    $envMap[$parts[0].Trim()] = $parts[1].Trim()
}

$hub = "http://127.0.0.1:$($envMap['HUB_HOST_PORT'])"
$graf = "http://127.0.0.1:$($envMap['GRAFANA_HOST_PORT'])"
$n8n = if ($Mode -eq "attach") { "https://localhost:8443" } else { $envMap["N8N_WEBHOOK_BASE"] }
$tok = $envMap["ACCESS_API_TOKEN"]
$headers = @{ "X-Access-Token" = $tok }
$tag = "ps-$(Get-Date -Format 'yyyyMMddHHmmss')"

$pass = 0
$fail = 0
function Assert-Check {
    param([string]$Id, [string]$Desc, [bool]$Ok)
    if ($Ok) {
        Write-Output "  [PASS] ${Id}: $Desc"
        $script:pass++
    } else {
        Write-Output "  [FAIL] ${Id}: $Desc"
        $script:fail++
    }
}

Write-Output "[verify.ps1] Project 18 PowerShell 7 verification (Mode=$Mode)"

$h = Invoke-RestMethod -Uri "$hub/health" -TimeoutSec 5
Assert-Check -Id "P01" -Desc "Hub /health returns ok" -Ok ($h.status -eq "ok")

$g = Invoke-RestMethod -Uri "$graf/api/health" -TimeoutSec 5
Assert-Check -Id "P02" -Desc "Grafana /api/health returns ok" -Ok ($g.database -eq "ok")

$nz = Invoke-RestMethod -Uri "$n8n/healthz" -SkipCertificateCheck -TimeoutSec 5
Assert-Check -Id "P03" -Desc "n8n /healthz returns ok" -Ok ($nz.status -eq "ok")

$unauthCode = 0
try {
    Invoke-RestMethod -Method Post -Uri "$n8n/webhook/access-request" -ContentType "application/json" -Body '{}' -SkipCertificateCheck -TimeoutSec 5 | Out-Null
} catch {
    $unauthCode = [int]$_.Exception.Response.StatusCode
}
Assert-Check -Id "P04" -Desc "WF-01 rejects unauthorized call with 401" -Ok ($unauthCode -eq 401)

$lowBody = @{
    requester_email = "ps.low.$tag@company.local"
    requester_name  = "PS Low"
    resource_id     = "prod_aws_readonly"
    ttl             = "1h"
    justification   = "PowerShell verification $tag"
} | ConvertTo-Json
$r5 = Invoke-RestMethod -Method Post -Uri "$n8n/webhook/access-request" -Headers $headers -ContentType "application/json" -Body $lowBody -SkipCertificateCheck
$r5Rep = Invoke-RestMethod -Method Post -Uri "$n8n/webhook/access-request" -Headers $headers -ContentType "application/json" -Body $lowBody -SkipCertificateCheck
Assert-Check -Id "P05" -Desc "Low-risk auto-approve + SHA-256 replay guard" -Ok ($r5.status -eq "active_grant" -and $r5Rep.idempotent_replay -eq $true)

$medBody = @{
    requester_email = "ps.med.$tag@company.local"
    requester_name  = "PS Med"
    resource_id     = "github_repo_write"
    ttl             = "4h"
    justification   = "PowerShell med check $tag"
} | ConvertTo-Json
$r6 = Invoke-RestMethod -Method Post -Uri "$n8n/webhook/access-request" -Headers $headers -ContentType "application/json" -Body $medBody -SkipCertificateCheck
$sodCode = 0
try {
    $sodBody = @{
        request_id     = $r6.request_id
        token          = $r6.approval_token.token
        decision       = "approve"
        approver_email = "ps.med.$tag@company.local"
    } | ConvertTo-Json
    Invoke-RestMethod -Method Post -Uri "$n8n/webhook/access-decision" -Headers $headers -ContentType "application/json" -Body $sodBody -SkipCertificateCheck | Out-Null
} catch {
    $sodCode = [int]$_.Exception.Response.StatusCode
}
Assert-Check -Id "P06" -Desc "SoD self-approval blocked with HTTP 403" -Ok ($sodCode -eq 403)

$okDecBody = @{
    request_id     = $r6.request_id
    token          = $r6.approval_token.token
    decision       = "approve"
    approver_email = "eng-manager@company.local"
} | ConvertTo-Json
$r7 = Invoke-RestMethod -Method Post -Uri "$n8n/webhook/access-decision" -Headers $headers -ContentType "application/json" -Body $okDecBody -SkipCertificateCheck
$repCode = 0
try {
    Invoke-RestMethod -Method Post -Uri "$n8n/webhook/access-decision" -Headers $headers -ContentType "application/json" -Body $okDecBody -SkipCertificateCheck | Out-Null
} catch {
    $repCode = [int]$_.Exception.Response.StatusCode
}
Assert-Check -Id "P07" -Desc "Manager approval provisions JIT grant & replay returns 409" -Ok ($r7.status -eq "active_grant" -and $repCode -eq 409)

$r8 = Invoke-RestMethod -Method Post -Uri "$n8n/webhook/access-watchdog" -Headers $headers -ContentType "application/json" -Body '{}' -SkipCertificateCheck
Assert-Check -Id "P08" -Desc "WF-03 watchdog sweep succeeds with signed HMAC alert" -Ok ($r8.hub_healthy -eq $true -and $r8.alert_accepted -eq $true)

$m = Invoke-RestMethod -Uri "$hub/api/metrics" -Headers $headers -TimeoutSec 5
Assert-Check -Id "P09" -Desc "Hub metrics & verified HMAC alerts populated" -Ok ($m.kpis.total_requests -ge 2 -and $m.kpis.verified_hmac_alerts -ge 2)

Write-Output "[verify.ps1] Summary: $pass/9 PASSED, $fail FAILED"
if ($fail -gt 0) { exit 1 }
