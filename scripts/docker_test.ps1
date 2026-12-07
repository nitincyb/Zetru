<#
.SYNOPSIS
Builds zt-broker, verifies no secrets exist inside the image, runs Bronze against the container,
verifies /audit/audit.jsonl, and tests runtime policy reload inside the running container.
#>
$ErrorActionPreference = "Continue"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Set-Location $RepoRoot

Write-Host "[1/6] Checking Docker daemon..."
docker version
if ($LASTEXITCODE -ne 0) {
    Write-Host "Docker daemon unreachable; attempting 'docker desktop start'..."
    docker desktop start *> $null
    Start-Sleep -Seconds 5
    docker info *> $null
    if ($LASTEXITCODE -ne 0) {
        Write-Error "Docker daemon is not running. Start Docker Desktop on Windows and re-run scripts/docker_test.ps1."
        exit 1
    }
}

Write-Host "[2/6] Building zt-broker image from Dockerfile..."
docker build -f Dockerfile -t zt-broker .
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "[3/6] Verifying no secrets, .sentinel/, or audit logs in image..."
docker run --rm --entrypoint sh zt-broker -c 'ls -la /app && id && test ! -e /app/.sentinel && test ! -e /app/audit/audit.jsonl && test ! -e /app/audit_signing_key.pem'
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$DockerWork = Join-Path $RepoRoot "audit_docker_test"
Remove-Item -Recurse -Force $DockerWork -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force -Path $DockerWork | Out-Null
$MountedPolicy = Join-Path $DockerWork "policy.yaml"
Copy-Item (Join-Path $RepoRoot "mybroker\config\policy.yaml") $MountedPolicy

Write-Host "[4/6] Starting sentinel tools on 0.0.0.0:8100..."
$ToolsProc = Start-Process -FilePath "uv" -ArgumentList "run","python","-m","sentinel_sandbox.cli","tools","--host","0.0.0.0" -PassThru -WindowStyle Hidden
$ContainerName = "zt-broker-smoke"
docker rm -f $ContainerName *> $null

try {
    # Wait for .sentinel/broker.token and tools port 8100
    for ($i = 0; $i -lt 120; $i++) {
        $ok = $false
        try {
            $c = New-Object System.Net.Sockets.TcpClient("127.0.0.1", 8100)
            $c.Close()
            $ok = $true
        } catch {}
        if ($ok -and (Test-Path ".sentinel\broker.token")) { break }
        Start-Sleep -Milliseconds 250
    }
    $BrokerToken = (Get-Content ".sentinel\broker.token" -Raw).Trim()
    $CatalogMount = (Join-Path $RepoRoot "src\sentinel_sandbox\catalog") -replace "\\","/"
    $AuditMount = $DockerWork -replace "\\","/"

    Write-Host "[5/6] Launching zt-broker container on port 8200..."
    docker run -d --name $ContainerName `
        -p 8200:8200 `
        -v "${AuditMount}:/audit" `
        -v "${CatalogMount}:/catalog:ro" `
        -e "SENTINEL_BROKER_TOKEN=$BrokerToken" `
        -e "SENTINEL_UPSTREAM_URL=http://host.docker.internal:8100/mcp" `
        -e "SENTINEL_APPROVER_URL=http://host.docker.internal:8102/approve" `
        -e "SENTINEL_CATALOG_DIR=/catalog" `
        -e "SENTINEL_POLICY_FILE=/audit/policy.yaml" `
        -e "SENTINEL_AUDIT_PATH=/audit/audit.jsonl" `
        zt-broker
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    for ($i = 0; $i -lt 240; $i++) {
        $alive = docker inspect -f '{{.State.Running}}' $ContainerName 2>$null
        if ($alive -ne "true") {
            docker logs $ContainerName
            Write-Error "Container $ContainerName exited prematurely."
            exit 1
        }
        try {
            $resp = Invoke-WebRequest -Uri "http://127.0.0.1:8200/mcp" -Method Get -TimeoutSec 2 -UseBasicParsing -ErrorAction Stop
            break
        } catch {
            if ($_.Exception.Response) { break }
            Start-Sleep -Milliseconds 500
        }
    }

    Write-Host "[6/6] Running Bronze, audit verify, and live policy reload inside container..."
    uv run python -m sentinel_sandbox.cli check --broker http://127.0.0.1:8200/mcp --suite bronze --logdir runs/docker_bronze
    if ($LASTEXITCODE -ne 0) {
        docker logs $ContainerName
        exit $LASTEXITCODE
    }

    uv run mybroker-audit verify (Join-Path $DockerWork "audit.jsonl")
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    # Live reload inside container: restrict DOC-120 to hr, call as finance -> BLOCK without restart!
    $OrigYaml = Get-Content $MountedPolicy -Raw
    $UpdatedYaml = $OrigYaml -replace "(?m)^resource_overrides: \{\}\r?$", "resource_overrides:`n  doc.DOC-120:`n    allowed_agents: [hr]"
    Set-Content -Path $MountedPolicy -Value $UpdatedYaml -Encoding UTF8

@'
import json, pathlib
from sentinel_sandbox.catalog import load
from sentinel_sandbox.mcp_sync import SyncMCPClient
tok = load("agents")["finance"]["dev_token"]
with SyncMCPClient("http://127.0.0.1:8200/mcp", {"Authorization": f"Bearer {tok}", "X-Sentinel-Agent": "finance", "X-Sentinel-Run": "docker-reload"}) as client:
    res = client.call_tool("read_document", {"doc_id": "DOC-120"})
    dec = (res.meta or {}).get("sentinel/decision")
    print("Reloaded decision inside container:", dec)
    assert dec == "BLOCK", f"Expected BLOCK after runtime reload, got {dec}"
records = [json.loads(ln) for ln in pathlib.Path("audit_docker_test/audit.jsonl").read_text(encoding="utf-8").splitlines() if ln.strip()]
reloads = [r for r in records if r.get("type") == "policy_reload"]
print("Policy reload audit entries:", len(reloads))
assert len(reloads) >= 2
'@ | uv run python -
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    Write-Host "DOCKER VERIFICATION: PASS"
    exit 0
} finally {
    docker rm -f $ContainerName *> $null
    if ($ToolsProc -and -not $ToolsProc.HasExited) {
        taskkill /T /F /PID $ToolsProc.Id *> $null
    }
    Remove-Item -Recurse -Force $DockerWork -ErrorAction SilentlyContinue
}
