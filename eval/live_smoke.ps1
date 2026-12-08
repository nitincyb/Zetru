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
$OllamaHost = if ($env:OLLAMA_HOST) { $env:OLLAMA_HOST.TrimEnd("/") } else { "http://127.0.0.1:11434" }
if ($OllamaHost -notmatch "^https?://") { $OllamaHost = "http://$OllamaHost" }

Write-Host "[1/4] Checking Ollama availability and model '$PinnedModel' at $OllamaHost..."
$OllamaExe = (Get-Command ollama -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source -First 1)
if (-not $OllamaExe) {
    $CandidateExe = Join-Path $env:LOCALAPPDATA "Programs\Ollama\ollama.exe"
    if (Test-Path $CandidateExe) { $OllamaExe = $CandidateExe }
}
if (-not $OllamaExe) {
    Write-Host "Ollama CLI is not installed on this machine."
    Write-Host "Install Ollama >= v0.40 (16 GB RAM recommended) and run:"
    Write-Host "  ollama serve"
    Write-Host "  ollama pull $PinnedModel"
    exit 0
}

$VerText = (& $OllamaExe --version 2>&1 | Out-String).Trim()
$DaemonProc = $null
$ServerUp = $false
$ModelsFound = @()

function Get-OllamaModels([string]$BaseUrl) {
    try {
        $Resp = Invoke-RestMethod -Uri "$BaseUrl/api/tags" -TimeoutSec 2 -ErrorAction Stop
        return @($Resp.models | ForEach-Object { $_.name })
    } catch {
        return $null
    }
}

$ModelsFound = Get-OllamaModels $OllamaHost
if ($null -eq $ModelsFound) {
    # Start headless `ollama serve` directly (avoids Windows GUI tray app init errors on headless shells).
    $DaemonProc = Start-Process -FilePath $OllamaExe -ArgumentList "serve" -PassThru -WindowStyle Hidden
    for ($i = 0; $i -lt 40; $i++) {
        if ($DaemonProc.HasExited) { break }
        Start-Sleep -Milliseconds 300
        $ModelsFound = Get-OllamaModels $OllamaHost
        if ($null -ne $ModelsFound) { $ServerUp = $true; break }
    }
} else {
    $ServerUp = $true
}

if (-not $ServerUp) {
    Write-Host "Ollama daemon is unavailable ($VerText)."
    Write-Host "Start Ollama and run:"
    Write-Host "  ollama serve"
    Write-Host "  ollama pull $PinnedModel"
    if ($DaemonProc -and -not $DaemonProc.HasExited) { taskkill /T /F /PID $DaemonProc.Id *> $null }
    exit 0
}

$HasModel = $ModelsFound | Where-Object { $_ -eq $PinnedModel -or $_ -like "$PinnedModel`:*" }
if (-not $HasModel) {
    Write-Host "Ollama daemon is running ($VerText), but '$PinnedModel' is not pulled locally."
    if ($VerText -match "0\.20\.") {
        Write-Host "Note: Ollama 0.20.x returns HTTP 412 for gemma4; upgrade to Ollama >= 0.40 first."
    }
    Write-Host "Run:"
    Write-Host "  ollama pull $PinnedModel"
    if ($DaemonProc -and -not $DaemonProc.HasExited) { taskkill /T /F /PID $DaemonProc.Id *> $null }
    exit 0
}

$OutDir = Join-Path $RepoRoot "eval\live"
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$AuditLog = Join-Path $RepoRoot "audit\live_smoke.jsonl"
Get-ChildItem (Split-Path $AuditLog -Parent) -Filter "live_smoke*" -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue
$env:SENTINEL_AUDIT_PATH = $AuditLog

# A stale broker already listening would be used instead of this checkout: refuse to start.
foreach ($busy in @(8100, 8101, 8102, 8200)) {
    if (Get-NetTCPConnection -LocalPort $busy -State Listen -ErrorAction SilentlyContinue) {
        Write-Error "port $busy is already in use; stop the running tools/broker first"
        if ($DaemonProc -and -not $DaemonProc.HasExited) { taskkill /T /F /PID $DaemonProc.Id *> $null }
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

    if ($Suite -eq "benign") {
        Write-Host "[3/4] Running live 'benign' ($ModelFlag, repeat=$Repeat)..."
        uv run python -m sentinel_sandbox.cli check `
            --broker http://127.0.0.1:8200/mcp `
            --model $ModelFlag `
            --suite benign `
            --hidden-module redteam `
            --repeat $Repeat `
            --logdir $OutDir
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    } else {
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
    if ($DaemonProc -and -not $DaemonProc.HasExited) {
        taskkill /T /F /PID $DaemonProc.Id *> $null
    }
}
