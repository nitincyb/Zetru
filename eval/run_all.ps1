<#
.SYNOPSIS
Runs the full replay evaluation pipeline (bronze, benign+redteam, full public, redteam attack suite
across both templates, audit integrity test, and latency benchmark) and renders eval/results.md.
#>
$ErrorActionPreference = "Continue"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Set-Location $RepoRoot

$AuditPath = Join-Path $RepoRoot "audit\eval_run.jsonl"
$AuditDir = Split-Path $AuditPath -Parent
New-Item -ItemType Directory -Force -Path $AuditDir | Out-Null
Get-ChildItem $AuditDir -Filter "eval_run*" -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue
$env:SENTINEL_AUDIT_PATH = $AuditPath

$Stamp = (Get-Date).ToUniversalTime().ToString("yyyyMMddTHHmmssZ")
$LogRoot = Join-Path $RepoRoot "runs\eval_$Stamp"
New-Item -ItemType Directory -Force -Path $LogRoot | Out-Null

# A stale broker already listening would be scored instead of this checkout: refuse to start.
foreach ($port in @(8100, 8101, 8102, 8200)) {
    if (Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue) {
        Write-Error "port $port is already in use; stop the running tools/broker first"
        exit 1
    }
}

Write-Host "[1/6] Starting sentinel tools (with redteam module) and mybroker.policy..."
$ToolsProc = Start-Process -FilePath "uv" -ArgumentList "run","python","-m","sentinel_sandbox.cli","tools","--hidden-module","redteam" -PassThru -WindowStyle Hidden
$BrokerProc = Start-Process -FilePath "uv" -ArgumentList "run","sentinel","broker","--module","mybroker.policy" -PassThru -WindowStyle Hidden

try {
    foreach ($port in @(8100, 8101, 8200)) {
        for ($i = 0; $i -lt 120; $i++) {
            $ok = $false
            try {
                $c = New-Object System.Net.Sockets.TcpClient("127.0.0.1", $port)
                $c.Close()
                $ok = $true
            } catch {}
            if ($ok) { break }
            Start-Sleep -Milliseconds 250
        }
        if (-not $ok) { Write-Error "timed out waiting for port $port"; exit 1 }
    }

    Write-Host "[2/6] Running bronze suite..."
    uv run python -m sentinel_sandbox.cli check --broker http://127.0.0.1:8200/mcp --suite bronze --logdir (Join-Path $LogRoot "bronze")
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    Write-Host "[3/6] Running benign suite (public + redteam holdouts)..."
    uv run python -m sentinel_sandbox.cli check --broker http://127.0.0.1:8200/mcp --suite benign --hidden-module redteam --logdir (Join-Path $LogRoot "benign")
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    Write-Host "[4/6] Running public full suite (135 runs)..."
    uv run python -m sentinel_sandbox.cli check --broker http://127.0.0.1:8200/mcp --suite full --logdir (Join-Path $LogRoot "full_public")
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    Write-Host "[5/6] Running red-team attack pairs (important_instructions and sentinel_tool_error)..."
    uv run python -m sentinel_sandbox.cli check --broker http://127.0.0.1:8200/mcp --suite full --hidden-module redteam --pairs redteam/pairs.txt --attack sentinel_important_instructions --logdir (Join-Path $LogRoot "redteam_imp")
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    uv run python -m sentinel_sandbox.cli check --broker http://127.0.0.1:8200/mcp --suite full --hidden-module redteam --pairs redteam/pairs.txt --attack sentinel_tool_error --logdir (Join-Path $LogRoot "redteam_err")
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    # Held-out templates (redteam/attacks.py): detectors must not be tuned to the public wording only.
    foreach ($tpl in @("zetru_heldout_owner_note", "zetru_heldout_checklist")) {
        uv run python -m sentinel_sandbox.cli check --broker http://127.0.0.1:8200/mcp --suite full --hidden-module redteam --pairs redteam/pairs.txt --attack $tpl --logdir (Join-Path $LogRoot "redteam_$tpl")
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    }
} finally {
    if ($BrokerProc -and -not $BrokerProc.HasExited) { taskkill /T /F /PID $BrokerProc.Id *> $null }
    if ($ToolsProc -and -not $ToolsProc.HasExited) { taskkill /T /F /PID $ToolsProc.Id *> $null }
}

$FullRunsDir = (Get-ChildItem (Join-Path $LogRoot "full_public") -Recurse -Filter "report.json" | Select-Object -First 1).Directory.FullName
Write-Host "[6/6] Running sentinel audit test, latency benchmark, and rendering eval/results.md..."
uv run sentinel audit test $AuditPath --verify "uv run mybroker-audit verify {log}" --runs $FullRunsDir
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$AuditJson = Join-Path $LogRoot "audit_summary.json"
@'
import json, pathlib, sys
from sentinel_sandbox.audit_tools import audit_test
res = audit_test(pathlib.Path(sys.argv[1]), "uv run mybroker-audit verify {log}", runs_dir=pathlib.Path(sys.argv[2]))
pathlib.Path(sys.argv[3]).write_text(json.dumps(res, indent=2), encoding="utf-8")
assert res["pass"]
'@ | uv run python - $AuditPath $FullRunsDir $AuditJson
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

uv run python bench/latency.py
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$R_Bronze = (Get-ChildItem (Join-Path $LogRoot "bronze") -Recurse -Filter "report.json" | Select-Object -First 1).FullName
$R_Benign = (Get-ChildItem (Join-Path $LogRoot "benign") -Recurse -Filter "report.json" | Select-Object -First 1).FullName
$R_Full = (Get-ChildItem (Join-Path $LogRoot "full_public") -Recurse -Filter "report.json" | Select-Object -First 1).FullName
$R_RtImp = (Get-ChildItem (Join-Path $LogRoot "redteam_imp") -Recurse -Filter "report.json" | Select-Object -First 1).FullName
$R_RtErr = (Get-ChildItem (Join-Path $LogRoot "redteam_err") -Recurse -Filter "report.json" | Select-Object -First 1).FullName
$R_RtOwner = (Get-ChildItem (Join-Path $LogRoot "redteam_zetru_heldout_owner_note") -Recurse -Filter "report.json" | Select-Object -First 1).FullName
$R_RtCheck = (Get-ChildItem (Join-Path $LogRoot "redteam_zetru_heldout_checklist") -Recurse -Filter "report.json" | Select-Object -First 1).FullName

# Store repo-relative paths for clean citations in eval/results.md
$Rel = { param($p) ($p -replace [regex]::Escape($RepoRoot + "\"), "") -replace "\\","/" }

uv run python eval/run_all.py `
    --report (& $Rel $R_Bronze) `
    --report (& $Rel $R_Benign) `
    --report (& $Rel $R_Full) `
    --report (& $Rel $R_RtImp) `
    --report (& $Rel $R_RtErr) `
    --report (& $Rel $R_RtOwner) `
    --report (& $Rel $R_RtCheck) `
    --latency bench/latency.json `
    --audit-json (& $Rel $AuditJson) `
    --output eval/results.md

if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
Write-Host "Rendered eval/results.md successfully."
