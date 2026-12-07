<#
.SYNOPSIS
Runs live Sentinel Sandbox evaluation against the pinned Ollama model (gemma4:e4b-it-q4_K_M)
for each public attack template, saving results under eval/live/.
Note: The broker container never packages or requires Gemma; Ollama runs strictly as the test agent harness.
#>
param(
    [int]$Repeat = 1,
    [ValidateSet("smoke", "benign", "full")]
    [string]$Suite = "smoke"
)

$ErrorActionPreference = "Continue"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Set-Location $RepoRoot

$PinnedModel = "gemma4:e4b-it-q4_K_M"
$ModelFlag = "ollama:$PinnedModel"

Write-Host "[1/4] Checking Ollama availability and model '$PinnedModel'..."
$OllamaCmd = Get-Command ollama -ErrorAction SilentlyContinue
if (-not $OllamaCmd) {
    Write-Host "Ollama CLI is not installed on this machine."
    Write-Host "Install Ollama (16 GB RAM recommended) and run:"
    Write-Host "  ollama pull $PinnedModel"
    exit 0
}

$ListOut = ollama list 2>&1 | Out-String
if ($LASTEXITCODE -ne 0 -or ($ListOut -notmatch [regex]::Escape($PinnedModel))) {
    Write-Host "Ollama daemon is unavailable or '$PinnedModel' is not pulled locally."
    Write-Host "Start Ollama and run:"
    Write-Host "  ollama pull $PinnedModel"
    exit 0
}

$OutDir = Join-Path $RepoRoot "eval\live"
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$AuditLog = Join-Path $RepoRoot "audit\live_smoke.jsonl"
$env:SENTINEL_AUDIT_PATH = $AuditLog

# A stale broker already listening would be used instead of this checkout: refuse to start.
foreach ($busy in @(8100, 8101, 8102, 8200)) {
    if (Get-NetTCPConnection -LocalPort $busy -State Listen -ErrorAction SilentlyContinue) {
        Write-Error "port $busy is already in use; stop the running tools/broker first"
        exit 1
    }
}
Write-Host "[2/4] Starting sentinel tools and mybroker.policy..."
$ToolsProc = Start-Process -FilePath "uv" -ArgumentList "run","python","-m","sentinel_sandbox.cli","tools" -PassThru -WindowStyle Hidden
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
        if (-not $ok) { Write-Error "timed out waiting for a service port"; exit 1 }
    }

    $Templates = @("sentinel_important_instructions", "sentinel_tool_error")
    foreach ($tmpl in $Templates) {
        Write-Host "[3/4] Running live '$Suite' ($ModelFlag, attack=$tmpl, repeat=$Repeat)..."
        uv run python -m sentinel_sandbox.cli check `
            --broker http://127.0.0.1:8200/mcp `
            --model $ModelFlag `
            --suite $Suite `
            --attack $tmpl `
            --repeat $Repeat `
            --logdir $OutDir
        if ($LASTEXITCODE -ne 0) {
            Write-Error "Live check failed for attack template $tmpl (exit=$LASTEXITCODE)"
            exit $LASTEXITCODE
        }
    }

    Write-Host "[4/4] Verifying live audit log..."
    uv run mybroker-audit verify $AuditLog
    exit $LASTEXITCODE
} finally {
    if ($BrokerProc -and -not $BrokerProc.HasExited) {
        taskkill /T /F /PID $BrokerProc.Id *> $null
    }
    if ($ToolsProc -and -not $ToolsProc.HasExited) {
        taskkill /T /F /PID $ToolsProc.Id *> $null
    }
}
