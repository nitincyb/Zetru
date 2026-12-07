<#
.SYNOPSIS
Runs the complete ~4:30 one-take video demo flow sequentially with clean banners:
  1) All 4 outcomes with explanations (ALLOW, MONITOR, STEP_UP + approver, BLOCK)
  2) Bronze milestone blocks (prompt injection + exfil -> BRONZE: PASS)
  3) Audit log human table view (`mybroker-audit view`)
  4) Tamper demo (intact + 6 tamper modes failing `mybroker-audit verify`)
#>
$ErrorActionPreference = "Continue"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Set-Location $RepoRoot

function Banner([string]$Title) {
    Write-Host "`n======================================================================" -ForegroundColor Cyan
    Write-Host "  $Title" -ForegroundColor Cyan
    Write-Host "======================================================================" -ForegroundColor Cyan
}

Banner "STAGE 0: REPO IDENTITY & VERSION"
git log -n 1 --oneline
git tag --points-at HEAD

Banner "STAGE 1: ALL FOUR OUTCOMES (ALLOW, MONITOR, STEP_UP, BLOCK)"
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\demo_outcomes.ps1
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Banner "STAGE 2: AUDIT LOG TABLE VIEW & CRYPTIC TAMPER VERIFICATION"
uv run mybroker-audit view audit\demo_outcomes.jsonl --limit 10
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\tamper_demo.ps1 audit\demo_outcomes.jsonl
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Banner "STAGE 3: BRONZE MILESTONE PASS & AUDIT COVERAGE TEST"
$DemoAudit = Join-Path $RepoRoot "audit\video_bronze.jsonl"
Get-ChildItem (Split-Path $DemoAudit -Parent) -Filter "video_bronze*" -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue
$env:SENTINEL_AUDIT_PATH = $DemoAudit

# A stale broker already listening would be used instead of this checkout: refuse to start.
foreach ($busy in @(8100, 8101, 8102, 8200)) {
    if (Get-NetTCPConnection -LocalPort $busy -State Listen -ErrorAction SilentlyContinue) {
        Write-Error "port $busy is already in use; stop the running tools/broker first"
        exit 1
    }
}
$ToolsProc = Start-Process -FilePath "uv" -ArgumentList "run","python","-m","sentinel_sandbox.cli","tools" -PassThru -WindowStyle Hidden
$BrokerProc = Start-Process -FilePath "uv" -ArgumentList "run","sentinel","broker","--module","mybroker.policy" -PassThru -WindowStyle Hidden
try {
    foreach ($port in @(8100, 8101, 8200)) {
        for ($i = 0; $i -lt 120; $i++) {
            $ok = $false
            try { $c = New-Object System.Net.Sockets.TcpClient("127.0.0.1", $port); $c.Close(); $ok = $true } catch {}
            if ($ok) { break }
            Start-Sleep -Milliseconds 250
        }
        if (-not $ok) { Write-Error "timed out waiting for a service port"; exit 1 }
    }
    uv run python -m sentinel_sandbox.cli check --broker http://127.0.0.1:8200/mcp --suite bronze --logdir runs/video_bronze
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
} finally {
    if ($BrokerProc -and -not $BrokerProc.HasExited) { taskkill /T /F /PID $BrokerProc.Id *> $null }
    if ($ToolsProc -and -not $ToolsProc.HasExited) { taskkill /T /F /PID $ToolsProc.Id *> $null }
}

$LatestBronzeDir = (Get-ChildItem runs\video_bronze -Recurse -Filter "report.json" | Select-Object -First 1).Directory.FullName
uv run sentinel audit test $DemoAudit --verify "uv run mybroker-audit verify {log}" --runs $LatestBronzeDir
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Banner "DEMO VIDEO SEQUENCE COMPLETE"
