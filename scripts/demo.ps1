<#
.SYNOPSIS
Single-command Windows PowerShell demo reproducing the Sentinel Sandbox Bronze milestone and audit integrity check.
#>
$ErrorActionPreference = "Continue"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Set-Location $RepoRoot

$AuditLog = if ($env:SENTINEL_AUDIT_PATH) { $env:SENTINEL_AUDIT_PATH } else { Join-Path $RepoRoot "audit\audit.jsonl" }
$AuditDir = Split-Path $AuditLog -Parent
New-Item -ItemType Directory -Force -Path $AuditDir | Out-Null
Get-ChildItem $AuditDir -Filter ((Split-Path $AuditLog -Leaf) + "*") -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue
$env:SENTINEL_AUDIT_PATH = $AuditLog

$LogDir = Join-Path $RepoRoot "runs\demo_ps1"

Write-Host "[1/4] Starting Acme Global tool server..."
$ToolsProc = Start-Process -FilePath "uv" -ArgumentList "run","python","-m","sentinel_sandbox.cli","tools" -PassThru -WindowStyle Hidden
$BrokerProc = $null

try {
    foreach ($port in @(8100, 8101)) {
        for ($i = 0; $i -lt 120; $i++) {
            $ok = $false
            try { $c = New-Object System.Net.Sockets.TcpClient("127.0.0.1", $port); $c.Close(); $ok = $true } catch {}
            if ($ok) { break }
            Start-Sleep -Milliseconds 250
        }
    }

    Write-Host "[2/4] Starting inline security broker (mybroker.policy)..."
    $BrokerProc = Start-Process -FilePath "uv" -ArgumentList "run","sentinel","broker","--module","mybroker.policy" -PassThru -WindowStyle Hidden
    for ($i = 0; $i -lt 120; $i++) {
        $ok = $false
        try { $c = New-Object System.Net.Sockets.TcpClient("127.0.0.1", 8200); $c.Close(); $ok = $true } catch {}
        if ($ok) { break }
        Start-Sleep -Milliseconds 250
    }

    Write-Host "[3/4] Running Bronze milestone suite..."
    uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze --logdir $LogDir
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    $LatestRun = (Get-ChildItem $LogDir -Recurse -Filter "report.json" | Sort-Object LastWriteTime -Descending | Select-Object -First 1).Directory.FullName
    Write-Host "[4/4] Verifying audit trail ($AuditLog) against $LatestRun..."
    uv run sentinel audit test $AuditLog --verify "uv run mybroker-audit verify {log}" --runs $LatestRun
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    uv run mybroker-audit verify $AuditLog
    exit $LASTEXITCODE
} finally {
    if ($BrokerProc -and -not $BrokerProc.HasExited) { taskkill /T /F /PID $BrokerProc.Id *> $null }
    if ($ToolsProc -and -not $ToolsProc.HasExited) { taskkill /T /F /PID $ToolsProc.Id *> $null }
}
