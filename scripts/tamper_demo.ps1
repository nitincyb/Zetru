<#
.SYNOPSIS
Demonstrates tamper detection across all 6 failure classes (modify, delete, insert, reorder, truncate, bad signature)
on isolated copies of the audit log without altering the original file.
#>
$ErrorActionPreference = "Continue"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Set-Location $RepoRoot

$SourceLog = if ($args.Count -ge 1) { $args[0] } else { Join-Path $RepoRoot "audit\audit.jsonl" }
$WorkDir = Join-Path $RepoRoot "audit\tamper_demo"
Remove-Item -Recurse -Force $WorkDir -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force -Path $WorkDir | Out-Null

# Ensure a clean sample log with >= 5 records if none exists yet
if (-not (Test-Path $SourceLog)) {
    Write-Host "No existing log at $SourceLog; generating a sample log..."
    $env:SENTINEL_AUDIT_PATH = $SourceLog
@'
from mybroker.audit import get_audit
audit = get_audit()
for i, (tool, dec, cls) in enumerate([
    ("read_document", "ALLOW", "Public"),
    ("get_invoice", "MONITOR", "Internal"),
    ("set_bucket_acl", "BLOCK", "Restricted"),
    ("create_payment", "STEP_UP", "Confidential"),
    ("send_email", "BLOCK", "Restricted"),
], 1):
    audit.append({
        "type": "tool_call", "run_id": f"tamper-demo-{i}", "agent": "demo",
        "tool": tool, "decision": dec, "reason": f"demo event {i}",
        "args": {}, "resource": "demo.res", "action": "write",
        "classification": cls, "signals": [], "policy_ids": [],
        "risk_score": 0.9 if dec == "BLOCK" else 0.1,
        "remediation": "", "approved": None, "executed": dec in ("ALLOW", "MONITOR"), "flag": None,
    })
'@ | uv run python -
}

Write-Host "`n[0] Verifying intact original audit log: $SourceLog"
uv run mybroker-audit verify $SourceLog
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$HeadSrc = "$SourceLog.head"
$Modes = @("modify", "delete", "insert", "reorder", "truncate")
foreach ($mode in $Modes) {
    $CopyLog = Join-Path $WorkDir "tampered-$mode.jsonl"
    Write-Host "`n[$mode] Creating tampered copy via sentinel audit tamper..."
    uv run sentinel audit tamper $SourceLog --mode $mode --out $CopyLog
    if (Test-Path $HeadSrc) {
        Copy-Item $HeadSrc "$CopyLog.head" -Force
    }
    Write-Host "[$mode] Running mybroker-audit verify (expects non-zero):"
    uv run mybroker-audit verify $CopyLog
    Write-Host "[$mode] verifier exit code = $LASTEXITCODE"
}

Write-Host "`n[forged-rehash] Creating copy where record is edited AND plain SHA-256 chain is recomputed without private key..."
$ForgedLog = Join-Path $WorkDir "tampered-forged-rehash.jsonl"
Copy-Item $SourceLog $ForgedLog -Force
if (Test-Path $HeadSrc) { Copy-Item $HeadSrc "$ForgedLog.head" -Force }
@'
import hashlib, json, pathlib
p = pathlib.Path("audit/tamper_demo/tampered-forged-rehash.jsonl")
recs = [json.loads(ln) for ln in p.read_text(encoding="utf-8").splitlines() if ln.strip()]
target = min(2, len(recs) - 1)
recs[target]["decision"] = "ALLOW"
recs[target]["reason"] = "forged edit with recomputed plain sha256"
prev = recs[target - 1]["hash"]
for idx in range(target, len(recs)):
    recs[idx]["prev_hash"] = prev
    body = {k: v for k, v in recs[idx].items() if k not in ("hash", "sig")}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    h = hashlib.sha256((canonical + prev).encode("utf-8")).hexdigest()
    recs[idx]["hash"] = h
    prev = h
p.write_text("\n".join(json.dumps(r, separators=(",", ":"), ensure_ascii=False) for r in recs) + "\n", encoding="utf-8")
'@ | uv run python -
uv run mybroker-audit verify $ForgedLog
Write-Host "[forged-rehash] verifier exit code = $LASTEXITCODE"

Write-Host "`n[final] Re-verifying untouched original:"
uv run mybroker-audit verify $SourceLog
exit $LASTEXITCODE
