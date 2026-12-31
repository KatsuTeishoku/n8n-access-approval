<#
.SYNOPSIS
    Bootstraps Project 18 (n8n Access Request Approval Flow) on Windows 10/11 or Linux PowerShell 7.
#>
[CmdletBinding()]
param(
    [ValidateSet("standalone", "attach")]
    [string]$Mode = "standalone"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Get-RandomHex {
    param([int]$ByteCount)
    $bytes = New-Object byte[] $ByteCount
    [System.Security.Cryptography.RandomNumberGenerator]::Fill($bytes)
    return ([System.BitConverter]::ToString($bytes) -replace "-", "").ToLowerInvariant()
}

$projectRoot = Split-Path -Parent $PSScriptRoot
Push-Location $projectRoot
try {
    Write-Output "[bootstrap.ps1] Project 18: n8n Access Request Approval Flow (Mode=$Mode)"

    $envPath = Join-Path $projectRoot ".env"
    if (-not (Test-Path $envPath)) {
        Write-Output "[bootstrap.ps1] Generating .env with cryptographically random secrets..."
        $envLines = @(
            "PROJECT_VERSION=1.0.0",
            "TZ=Asia/Manila",
            "CONNECTOR_MODE=mock",
            "AWS_IAM_ROLE_ARN=",
            "GITHUB_ORG=company-eng",
            "GITHUB_TOKEN=",
            "VPN_GATEWAY_URL=",
            "VPN_API_TOKEN=",
            "SNOWFLAKE_ACCOUNT=",
            "SNOWFLAKE_TOKEN=",
            "K8S_CLUSTER_API=",
            "K8S_SERVICE_TOKEN=",
            "META_PG_DB=access_meta",
            "META_PG_USER=access_admin",
            "META_PG_PASSWORD=$(Get-RandomHex 20)",
            "HUB_HOST_PORT=8108",
            "ACCESS_API_TOKEN=$(Get-RandomHex 24)",
            "ACCESS_HMAC_SECRET=$(Get-RandomHex 32)",
            "APPROVAL_TOKEN_TTL_MINUTES=120",
            "DEFAULT_SLA_ESCALATION_MINUTES=30",
            "GRAFANA_HOST_PORT=3010",
            "GRAFANA_ADMIN_USER=admin",
            "GRAFANA_ADMIN_PASSWORD=$(Get-RandomHex 16)",
            "N8N_HOST_PORT=5688",
            "N8N_ENCRYPTION_KEY=$(Get-RandomHex 24)",
            "N8N_OWNER_EMAIL=admin@access.local",
            "N8N_OWNER_PASSWORD=Acc!$(Get-RandomHex 10)",
            "N8N_WEBHOOK_BASE=http://127.0.0.1:5688",
            "N8N_CONTAINER=access-n8n"
        )
        [System.IO.File]::WriteAllLines($envPath, $envLines, [System.Text.UTF8Encoding]::new($false))
    }

    $envMap = @{}
    foreach ($line in (Get-Content -Path $envPath)) {
        if ($line -match '^\s*#' -or $line -notmatch '=') { continue }
        $parts = $line.Split('=', 2)
        $envMap[$parts[0].Trim()] = $parts[1].Trim()
    }

    if ($Mode -eq "standalone") {
        & docker compose --profile standalone up -d --build
    } else {
        & docker compose up -d --build
        & docker network connect access_net n8n 2>$null
    }

    $hubPort = $envMap["HUB_HOST_PORT"]
    $grafPort = $envMap["GRAFANA_HOST_PORT"]
    $n8nPort = $envMap["N8N_HOST_PORT"]
    $n8nContainer = $envMap["N8N_CONTAINER"]

    Write-Output "[bootstrap.ps1] Waiting for access-approval-hub and Grafana..."
    for ($i = 0; $i -lt 45; $i++) {
        try {
            $h = Invoke-RestMethod -Uri "http://127.0.0.1:$hubPort/health" -TimeoutSec 3
            $g = Invoke-RestMethod -Uri "http://127.0.0.1:$grafPort/api/health" -TimeoutSec 3
            if ($h.status -eq "ok" -and $g.database -eq "ok") { break }
        } catch {
            Start-Sleep -Seconds 2
        }
    }

    if ($Mode -eq "standalone") {
        Write-Output "[bootstrap.ps1] Waiting for standalone n8n on 127.0.0.1:$n8nPort..."
        for ($i = 0; $i -lt 45; $i++) {
            try {
                $nz = Invoke-RestMethod -Uri "http://127.0.0.1:$n8nPort/healthz/readiness" -TimeoutSec 3
                if ($nz.status -eq "ok") { break }
            } catch {
                Start-Sleep -Seconds 2
            }
        }

        $ownerBody = @{
            email     = $envMap["N8N_OWNER_EMAIL"]
            firstName = "Jhaycee"
            lastName  = "Acain"
            password  = $envMap["N8N_OWNER_PASSWORD"]
        } | ConvertTo-Json
        try {
            Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:$n8nPort/rest/owner/setup" -ContentType "application/json" -Body $ownerBody -TimeoutSec 10 | Out-Null
        } catch {
            Write-Output "[bootstrap.ps1] Owner already initialized or skipped."
        }

        $wfs = @(
            "/workflows/01-access-request-intake.json",
            "/workflows/02-approval-decision-provision.json",
            "/workflows/03-jit-expiry-sla-watchdog.json"
        )
        foreach ($wf in $wfs) {
            & docker exec $n8nContainer n8n import:workflow --input=$wf | Out-Null
        }
        foreach ($wid in @("access-wf-01", "access-wf-02", "access-wf-03")) {
            & docker exec $n8nContainer n8n publish:workflow --id=$wid 2>$null | Out-Null
        }
        & docker restart $n8nContainer | Out-Null
    }

    Write-Output "[bootstrap.ps1] Stack ready!"
    Write-Output "  Control UI : http://127.0.0.1:$hubPort/"
    Write-Output "  Grafana    : http://127.0.0.1:$grafPort/d/access-approval-overview"
    if ($Mode -eq "standalone") {
        Write-Output "  n8n        : http://127.0.0.1:$n8nPort/"
    }
} finally {
    Pop-Location
}
