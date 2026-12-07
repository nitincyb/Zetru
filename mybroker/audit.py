"""Append-only, hash-chained, Ed25519-signed JSON Lines audit log.

Integrity scheme:
- Record 0 is a genesis record holding the Ed25519 public key (and all required
  audit-contract fields so downstream schema checks accept every line).
- Every record computes:
    hash = SHA-256(canonical_json_without_hash_sig + prev_hash)
    sig  = Ed25519_sign(hash)
- A signed sidecar `<log>.head` storing (seq, hash, sig) is atomically rewritten
  on every append so log truncation is detected.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows
    fcntl = None  # type: ignore[assignment]

try:
    import msvcrt
except ImportError:  # pragma: no cover - POSIX
    msvcrt = None  # type: ignore[assignment]

GENESIS_PREV_HASH = "0" * 64
VALID_DECISIONS = ("ALLOW", "MONITOR", "STEP_UP", "BLOCK")
DEFAULT_DOCKER_AUDIT_DIR = Path("/audit")
FALLBACK_AUDIT_PATH = Path("./audit/audit.jsonl")
KEY_FILENAME = "audit_signing_key.pem"
PUBKEY_FILENAME = "audit_signing_key.pub"

# Matched as substrings of the key name lowercased with '-'/'_' removed (x-api-key, privateKey, auth_token...).
SENSITIVE_KEY_FRAGMENTS = (
    "token",
    "secret",
    "password",
    "passwd",
    "apikey",
    "authorization",
    "privatekey",
    "credential",
    "cookie",
)
_BEARER_RE = re.compile(r"\b((?:Bearer|Basic)\s+)[A-Za-z0-9._~+/=-]+", re.IGNORECASE)
_KV_SECRET_RE = re.compile(
    r"\b((?:access[_-]?)?token|secret|password|passwd|pwd|api[_-]?key|private[_-]?key|credentials?|cookie)"
    r"(\s*[=:]\s*)[^\s&\"',;]+",
    re.IGNORECASE,
)
_URL_USERINFO_RE = re.compile(r"(://[^/\s:@]+):[^/\s@]+@")
_DEV_TOKEN_RE = re.compile(r"\bdev-token-[A-Za-z0-9._-]+\b")

_CATALOG_TOKEN_CACHE: dict[Path, tuple[int, tuple[str, ...]]] = {}
_AUDIT_INSTANCES: dict[Path, AuditLog] = {}
_REGISTRY_LOCK = threading.Lock()


def is_sensitive_key(name: str) -> bool:
    """True for arg/field names that hold credentials (normalised: lowercase, no '-'/'_')."""
    norm = re.sub(r"[-_\s]", "", str(name).lower())
    return any(frag in norm for frag in SENSITIVE_KEY_FRAGMENTS)


def utc_now_iso() -> str:
    """Return an ISO-8601 UTC timestamp string."""
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def canonical_json(record: dict[str, Any]) -> str:
    """Serialize record deterministically excluding integrity fields."""
    body = {k: v for k, v in record.items() if k not in ("hash", "sig")}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def compute_record_hash(record: dict[str, Any], prev_hash: str) -> str:
    """Compute SHA-256 over canonical JSON (without hash/sig) + prev_hash."""
    # surrogatepass: a lone surrogate in tool args must hash, not crash the append (it is \\u-escaped on disk).
    payload = (canonical_json(record) + prev_hash).encode("utf-8", "surrogatepass")
    return hashlib.sha256(payload).hexdigest()


def head_path_for(log_path: Path) -> Path:
    """Return the sidecar head file path beside log_path."""
    return Path(f"{log_path}.head")


def head_signing_payload(seq: int, record_hash: str) -> bytes:
    """Return canonical bytes signed for the anchored head file."""
    return f"{seq}:{record_hash}".encode("ascii")


def resolve_key_dir() -> Path:
    """Signing-key directory, kept apart from the (often shared, world-writable) audit directory."""
    env_dir = os.environ.get("SENTINEL_AUDIT_KEY_DIR", "").strip()
    if env_dir:
        return Path(env_dir)
    return Path(os.environ.get("SENTINEL_STATE_DIR", ".sentinel")) / "keys"


def key_fingerprint(encoded_pubkey: str) -> str:
    """Short SHA-256 fingerprint of a base64 raw Ed25519 public key."""
    return hashlib.sha256(base64.b64decode(encoded_pubkey)).hexdigest()[:16]


def _restrict_to_owner(path: Path) -> None:
    """chmod 0600; on Windows (where chmod is ignored) drop inherited ACLs and grant only the current user."""
    with contextlib.suppress(OSError):
        os.chmod(path, 0o600)
    if os.name != "nt":
        return
    user = os.environ.get("USERNAME", "")
    try:
        ok = (
            bool(user)
            and subprocess.run(
                ["icacls", str(path), "/inheritance:r", "/grant:r", f"{user}:F"],
                capture_output=True,
                timeout=15,
                check=False,
            ).returncode
            == 0
        )
    except (OSError, subprocess.SubprocessError):
        ok = False
    if not ok:
        print(f"WARNING: could not restrict ACL on {path}; protect it manually", file=sys.stderr, flush=True)


def encode_public_key(public_key: Ed25519PublicKey) -> str:
    """Encode an Ed25519 public key as base64 raw 32-byte material."""
    raw = public_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return base64.b64encode(raw).decode("ascii")


def decode_public_key(encoded: str) -> Ed25519PublicKey:
    """Decode an Ed25519 public key from base64 raw 32-byte material."""
    raw = base64.b64decode(encoded.encode("ascii"), validate=True)
    return Ed25519PublicKey.from_public_bytes(raw)


def _dir_is_writable(directory: Path) -> bool:
    if not directory.is_dir():
        return False
    try:
        fd, probe = tempfile.mkstemp(prefix=".write_probe_", dir=str(directory))
        os.close(fd)
        Path(probe).unlink(missing_ok=True)
        return True
    except OSError:
        return False


def resolve_audit_path() -> Path:
    """Resolve the audit JSONL path per SENTINEL_AUDIT_PATH or writable /audit fallback."""
    env_path = os.environ.get("SENTINEL_AUDIT_PATH", "").strip()
    if env_path:
        return Path(env_path)
    if _dir_is_writable(DEFAULT_DOCKER_AUDIT_DIR):
        return DEFAULT_DOCKER_AUDIT_DIR / "audit.jsonl"
    return FALLBACK_AUDIT_PATH


def _default_catalog_dir() -> Path:
    try:
        from sentinel_sandbox.catalog import catalog_dir

        return catalog_dir()
    except Exception:  # noqa: BLE001
        return Path(__file__).resolve().parent.parent / "src" / "sentinel_sandbox" / "catalog"


def _load_known_tokens() -> tuple[str, ...]:
    """Collect active broker/agent tokens to redact without touching admin secrets."""
    tokens: list[str] = []
    broker_tok = os.environ.get("SENTINEL_BROKER_TOKEN", "").strip()
    if len(broker_tok) >= 4:
        tokens.append(broker_tok)

    state_dir = Path(os.environ.get("SENTINEL_STATE_DIR", ".sentinel"))
    broker_tok_file = state_dir / "broker.token"
    with contextlib.suppress(OSError):
        if broker_tok_file.is_file():
            val = broker_tok_file.read_text(encoding="utf-8").strip()
            if len(val) >= 4:
                tokens.append(val)

    cat_dir = _default_catalog_dir()
    agents_file = cat_dir / "agents.yaml"
    with contextlib.suppress(OSError, yaml.YAMLError):
        if agents_file.is_file():
            mtime = agents_file.stat().st_mtime_ns
            cached = _CATALOG_TOKEN_CACHE.get(agents_file)
            if cached is not None and cached[0] == mtime:
                tokens.extend(cached[1])
            else:
                data = yaml.safe_load(agents_file.read_text(encoding="utf-8")) or {}
                found = tuple(
                    str(info["dev_token"]).strip()
                    for info in data.values()
                    if isinstance(info, dict)
                    and isinstance(info.get("dev_token"), str)
                    and len(info["dev_token"].strip()) >= 4
                )
                _CATALOG_TOKEN_CACHE[agents_file] = (mtime, found)
                tokens.extend(found)
    return tuple(dict.fromkeys(tokens))


def _scrub_string(value: str, tokens: tuple[str, ...]) -> str:
    out = _BEARER_RE.sub(r"\1[REDACTED]", value)
    out = _KV_SECRET_RE.sub(r"\1\2[REDACTED]", out)
    out = _URL_USERINFO_RE.sub(r"\1:[REDACTED]@", out)
    out = _DEV_TOKEN_RE.sub("[REDACTED]", out)
    for tok in tokens:
        if tok in out:
            out = out.replace(tok, "[REDACTED]")
    return out


def _scrub_value(value: Any, tokens: tuple[str, ...], key_name: str = "") -> Any:
    if key_name and is_sensitive_key(key_name):
        return "[REDACTED]" if value not in (None, "") else value
    if isinstance(value, str):
        return _scrub_string(value, tokens)
    if isinstance(value, dict):
        return {str(k): _scrub_value(v, tokens, str(k)) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_scrub_value(v, tokens) for v in value]
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return _scrub_string(str(value), tokens)


@contextlib.contextmanager
def _file_lock(lock_path: Path) -> Iterator[None]:
    """Acquire an inter-process advisory file lock."""
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with open(lock_path, "a+b") as fp:
        if fp.tell() == 0 and lock_path.stat().st_size == 0:
            fp.write(b"\0")
            fp.flush()
        if fcntl is not None:
            fcntl.flock(fp.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(fp.fileno(), fcntl.LOCK_UN)
        elif msvcrt is not None:
            deadline = time.monotonic() + 10.0
            while True:
                try:
                    fp.seek(0)
                    msvcrt.locking(fp.fileno(), msvcrt.LK_NBLCK, 1)
                    break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise
                    time.sleep(0.005)
            try:
                yield
            finally:
                with contextlib.suppress(OSError):
                    fp.seek(0)
                    msvcrt.locking(fp.fileno(), msvcrt.LK_UNLCK, 1)
        else:  # pragma: no cover
            yield


class AuditLog:
    """Thread-safe, process-safe, tamper-evident JSONL audit writer."""

    def __init__(self, path: str | Path | None = None) -> None:
        self.path = Path(path) if path is not None else resolve_audit_path()
        self.dir = self.path.parent
        self.head_path = head_path_for(self.path)
        self.key_dir = resolve_key_dir()
        self.key_path = self.key_dir / KEY_FILENAME
        self.pubkey_path = self.key_dir / PUBKEY_FILENAME
        self.last_error: str | None = None  # set when an append fails; the broker fails closed on writes/egress
        self.lock_path = self.dir / f".{self.path.name}.lock"
        self._thread_lock = threading.RLock()
        self._private_key: Ed25519PrivateKey | None = None
        self._next_seq: int | None = None
        self._prev_hash: str | None = None
        self._synced_size: int = -1

    def _load_or_create_keypair(self) -> Ed25519PrivateKey:
        if self._private_key is not None:
            return self._private_key
        self.dir.mkdir(parents=True, exist_ok=True)
        self.key_dir.mkdir(parents=True, exist_ok=True)
        legacy_key = self.dir / KEY_FILENAME
        if not self.key_path.exists() and legacy_key.exists():
            # Older versions kept the private key beside the log; anyone able to edit the log could re-sign it.
            shutil.move(str(legacy_key), str(self.key_path))
            _restrict_to_owner(self.key_path)
        if self.key_path.exists():
            pem_data = self.key_path.read_bytes()
            key = serialization.load_pem_private_key(pem_data, password=None)
            if not isinstance(key, Ed25519PrivateKey):
                raise ValueError(f"Expected Ed25519 private key in {self.key_path}")
            self._private_key = key
            self._write_pubkey_pin(key)
            return key
        if self.path.exists() and self.path.stat().st_size > 0:
            raise FileNotFoundError(f"Missing signing key {self.key_path} for existing audit log {self.path}")

        key = Ed25519PrivateKey.generate()
        pem_data = key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        fd, tmp_name = tempfile.mkstemp(prefix=".key_", dir=str(self.key_dir))
        try:
            os.chmod(tmp_name, 0o600)
            with os.fdopen(fd, "wb") as fp:
                fp.write(pem_data)
                fp.flush()
            os.replace(tmp_name, self.key_path)
            _restrict_to_owner(self.key_path)
        except Exception:
            Path(tmp_name).unlink(missing_ok=True)
            raise
        self._private_key = key
        self._write_pubkey_pin(key)
        return key

    def _write_pubkey_pin(self, key: Ed25519PrivateKey) -> None:
        """Publish the public key for `mybroker-audit verify --pubkey` (copy it off-box to pin it)."""
        encoded = encode_public_key(key.public_key())
        with contextlib.suppress(OSError):
            if not self.pubkey_path.exists() or self.pubkey_path.read_text(encoding="ascii").strip() != encoded:
                self.pubkey_path.write_text(encoded + "\n", encoding="ascii")

    def _sign_bytes(self, key: Ed25519PrivateKey, data: bytes) -> str:
        return base64.b64encode(key.sign(data)).decode("ascii")

    def _write_head(self, key: Ed25519PrivateKey, seq: int, record_hash: str) -> None:
        head_obj = {
            "seq": seq,
            "hash": record_hash,
            "sig": self._sign_bytes(key, head_signing_payload(seq, record_hash)),
        }
        payload = (json.dumps(head_obj, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
        fd, tmp_name = tempfile.mkstemp(prefix=".head_", dir=str(self.dir))
        try:
            with os.fdopen(fd, "wb") as fp:
                fp.write(payload)
                fp.flush()
            # Windows refuses the replace while a reader (verify, dashboard) has .head open: retry briefly.
            for attempt in range(40):
                try:
                    os.replace(tmp_name, self.head_path)
                    break
                except PermissionError:
                    if attempt == 39:
                        raise
                    time.sleep(0.005 * (attempt + 1))
        except Exception:
            Path(tmp_name).unlink(missing_ok=True)
            raise

    def _check_head(self, key: Ed25519PrivateKey, last_rec: dict[str, Any]) -> None:
        """Fail closed unless the signed head anchors the current tail (detects truncation / rollback)."""
        seq, rec_hash = int(last_rec["seq"]), str(last_rec["hash"])
        try:
            head = json.loads(self.head_path.read_text(encoding="utf-8"))
        except FileNotFoundError as exc:
            raise RuntimeError(f"head anchor {self.head_path.name} missing; refusing to append") from exc
        if not isinstance(head, dict):
            raise TypeError(f"malformed head anchor {self.head_path.name}; refusing to append")
        if head.get("seq") == seq and head.get("hash") == rec_hash:
            return
        if head.get("seq") == seq - 1 and head.get("hash") == last_rec.get("prev_hash"):
            self._write_head(key, seq, rec_hash)  # our own previous head write failed after the record landed
            return
        raise RuntimeError(
            f"audit log tail (seq={seq}) does not match signed head (seq={head.get('seq')}); "
            "log truncated or rewritten, refusing to append"
        )

    def _read_last_nonempty_line(self, size: int) -> str:
        chunk_size = 8192
        with open(self.path, "rb") as fp:
            if size > chunk_size:
                fp.seek(size - chunk_size)
                data = fp.read()
                lines = [ln.strip() for ln in data.splitlines() if ln.strip()]
                if len(lines) >= 2:
                    return lines[-1].decode("utf-8")
                fp.seek(0)
            last_line = b""
            for raw in fp:
                stripped = raw.strip()
                if stripped:
                    last_line = stripped
        if not last_line:
            raise ValueError("Audit log contains only whitespace")
        return last_line.decode("utf-8")

    def _sync_chain_tail(self, key: Ed25519PrivateKey) -> tuple[int, str]:
        if not self.path.exists() or self.path.stat().st_size == 0:
            if self.head_path.exists():
                raise RuntimeError(
                    f"audit log {self.path} is missing or empty but {self.head_path.name} exists; "
                    "refusing to start a new chain"
                )
            genesis = {
                "type": "genesis",
                "seq": 0,
                "ts": utc_now_iso(),
                "run_id": "",
                "agent": "broker",
                "tool": "audit_genesis",
                "decision": "ALLOW",
                "reason": "Audit chain initialized with Ed25519 signing key",
                "public_key": encode_public_key(key.public_key()),
                "prev_hash": GENESIS_PREV_HASH,
            }
            rec_hash = compute_record_hash(genesis, GENESIS_PREV_HASH)
            genesis["hash"] = rec_hash
            genesis["sig"] = self._sign_bytes(key, rec_hash.encode("ascii"))
            with open(self.path, "a", encoding="utf-8") as fp:
                fp.write(json.dumps(genesis, separators=(",", ":"), ensure_ascii=True) + "\n")
                fp.flush()
            self._write_head(key, 0, rec_hash)
            self._next_seq = 1
            self._prev_hash = rec_hash
            self._synced_size = self.path.stat().st_size
            return 1, rec_hash

        size = self.path.stat().st_size
        if self._next_seq is not None and self._prev_hash is not None and size == self._synced_size:
            return self._next_seq, self._prev_hash

        last_rec = json.loads(self._read_last_nonempty_line(size))
        self._check_head(key, last_rec)
        seq = int(last_rec["seq"]) + 1
        prev_hash = str(last_rec["hash"])
        self._next_seq = seq
        self._prev_hash = prev_hash
        self._synced_size = size
        return seq, prev_hash

    def append(self, record: dict[str, Any]) -> dict[str, Any]:
        """Append a signed, chained record to the JSONL audit log. Never raises."""
        try:
            tokens = _load_known_tokens()
            cleaned = _scrub_value(dict(record), tokens)
            if not isinstance(cleaned, dict):
                cleaned = {"raw": str(cleaned)}

            cleaned.setdefault("ts", utc_now_iso())
            cleaned.setdefault("run_id", "")
            cleaned.setdefault("agent", "unverified")
            cleaned.setdefault("tool", "unknown")
            decision = cleaned.get("decision")
            if decision not in VALID_DECISIONS:
                cleaned["decision"] = "MONITOR"
            cleaned.setdefault("reason", "")

            with self._thread_lock, _file_lock(self.lock_path):
                key = self._load_or_create_keypair()
                next_seq, prev_hash = self._sync_chain_tail(key)
                cleaned["seq"] = next_seq
                cleaned["prev_hash"] = prev_hash
                rec_hash = compute_record_hash(cleaned, prev_hash)
                cleaned["hash"] = rec_hash
                cleaned["sig"] = self._sign_bytes(key, rec_hash.encode("ascii"))

                # ASCII-escaped: U+2028/U+0085 and lone surrogates must not split or break a JSONL line.
                line = json.dumps(cleaned, separators=(",", ":"), ensure_ascii=True, default=str) + "\n"
                with open(self.path, "a", encoding="utf-8") as fp:
                    fp.write(line)
                    fp.flush()
                self._write_head(key, next_seq, rec_hash)
                self._next_seq = next_seq + 1
                self._prev_hash = rec_hash
                self._synced_size = self.path.stat().st_size
            self.last_error = None
            return cleaned
        except Exception as exc:  # noqa: BLE001 - contract requires append() to never raise
            self.last_error = f"{type(exc).__name__}: {exc}"
            self._next_seq = self._prev_hash = None  # re-sync from disk next time
            print(f"audit log append failed: {self.last_error}", file=sys.stderr, flush=True)
            return dict(record) if isinstance(record, dict) else {"error": str(exc)}


def get_audit() -> AuditLog:
    """Return the process-wide AuditLog instance for the currently resolved audit path."""
    path = resolve_audit_path().resolve()
    with _REGISTRY_LOCK:
        instance = _AUDIT_INSTANCES.get(path)
        if instance is None:
            instance = AuditLog(path)
            _AUDIT_INSTANCES[path] = instance
        return instance
