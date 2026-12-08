"""24/7 Standalone Antigravity Usage Relay + M3E Mobile PWA for Dockge & cloudflared."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import secrets
import shutil
import subprocess
import threading
import time
from collections import deque
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerifyMismatchError
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from starlette.applications import Starlette
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import FileResponse, HTMLResponse, JSONResponse, Response
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles

# Mandatory Argon2id baseline: v=19, 64MB memory, 3 iterations, 4 threads
_HASHER = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=4,
    hash_len=32,
    salt_len=16,
    type=Type.ID,
)

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"
DATA_DIR = Path(os.environ.get("DATA_DIR", "/data"))
SECRETS_FILE = DATA_DIR / "secrets.json"
POLL_SECONDS = max(30, int(os.environ.get("POLL_SECONDS", "60")))
RATE_WINDOW_SEC = 60.0
RATE_MAX_FAILS = 5
VERIFY_CACHE_TTL_SEC = 120.0


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next) -> Response:
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "geolocation=(), camera=(), microphone=()"
        if request.url.path.startswith("/api/") or request.url.path.startswith("/internal/"):
            response.headers["Cache-Control"] = "no-store"
        return response


def _ensure_secrets() -> dict[str, str]:
    """Load Argon2id hashes & PQ key from env or /data/secrets.json; auto-generate once on first boot."""
    env_api = os.environ.get("API_TOKEN_HASH", "").strip()
    env_push = os.environ.get("PUSH_TOKEN_HASH", "").strip()
    env_pq = os.environ.get("PQ_SHARED_KEY_HEX", "").strip()
    if env_api:
        return {
            "api_token_hash": env_api,
            "push_token_hash": env_push or env_api,
            "pq_shared_key_hex": env_pq,
        }

    DATA_DIR.mkdir(parents=True, exist_ok=True)
    if SECRETS_FILE.is_file():
        with SECRETS_FILE.open("r", encoding="utf-8") as fh:
            data = json.load(fh)
        if isinstance(data, dict) and data.get("api_token_hash"):
            return {
                "api_token_hash": str(data["api_token_hash"]),
                "push_token_hash": str(data.get("push_token_hash") or data["api_token_hash"]),
                "pq_shared_key_hex": str(data.get("pq_shared_key_hex") or ""),
            }

    # First boot: generate tokens, store ONLY Argon2id hashes, and print token ONCE to container logs
    api_token = f"agyr_{secrets.token_urlsafe(32)}"
    push_token = f"agyp_{secrets.token_urlsafe(32)}"
    pq_key_hex = secrets.token_hex(32)
    stored = {
        "api_token_hash": _HASHER.hash(api_token),
        "push_token_hash": _HASHER.hash(push_token),
        "pq_shared_key_hex": pq_key_hex,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    with SECRETS_FILE.open("w", encoding="utf-8") as fh:
        json.dump(stored, fh, indent=2)
    try:
        os.chmod(SECRETS_FILE, 0o600)
    except OSError:
        pass

    print("", flush=True)
    print("====================================================================", flush=True)
    print("  AGY USAGE RELAY — FIRST-BOOT ONE-TIME TOKEN (SAVE THIS NOW)", flush=True)
    print("====================================================================", flush=True)
    print(f"  Magic Rear / Mobile PWA Token:  {api_token}", flush=True)
    print("  (Stored as Argon2id hash in /data/secrets.json; never shown again)", flush=True)
    print("  To sign in agy inside this container for 24/7 polling, run once:", flush=True)
    print("    docker exec -it agy-usage-relay agy", flush=True)
    print("====================================================================", flush=True)
    print("", flush=True)
    return stored


def _resolve_agy_bin() -> str | None:
    env_bin = os.environ.get("AGY_BIN", "").strip()
    if env_bin and Path(env_bin).is_file():
        return env_bin
    found = shutil.which("agy")
    if found:
        return found
    for candidate in (Path("/usr/local/bin/agy"), Path.home() / ".local" / "bin" / "agy"):
        if candidate.is_file():
            return str(candidate)
    return None


def _convert_agy_json(parsed: dict[str, Any]) -> dict[str, Any]:
    groups = ((parsed.get("command") or {}).get("data") or {}).get("groups") or []
    by_id: dict[str, dict[str, Any]] = {}
    for g in groups:
        for b in g.get("buckets") or []:
            if b.get("id"):
                by_id[str(b["id"])] = b

    def pct_used(b: dict[str, Any]) -> float:
        rem = float(b.get("remaining_fraction", 1.0))
        return round(max(0.0, min(100.0, (1.0 - rem) * 100.0)), 1)

    def reset_iso(b: dict[str, Any]) -> str | None:
        r = str(b.get("reset_time") or "")
        return None if (not r or r.startswith("1970-01-01")) else r

    limits: list[dict[str, Any]] = []
    if "gemini-5h" in by_id:
        limits.append({"kind": "session", "percent": pct_used(by_id["gemini-5h"]), "resets_at": reset_iso(by_id["gemini-5h"]), "is_active": True})
    if "gemini-weekly" in by_id:
        limits.append({"kind": "weekly_all", "percent": pct_used(by_id["gemini-weekly"]), "resets_at": reset_iso(by_id["gemini-weekly"]), "is_active": True})
    if "3p-weekly" in by_id:
        u = pct_used(by_id["3p-weekly"])
        limits.append({"kind": "weekly_scoped", "percent": u, "resets_at": reset_iso(by_id["3p-weekly"]), "is_active": u > 0.0, "scope": {"model": {"display_name": "3P"}}})

    return {
        "provider": "antigravity",
        "plan": "AGY",
        "fetched_at": datetime.now(timezone.utc).isoformat(),
        "limits": limits,
    }


def _sanitize_magic_rear_payload(raw: dict[str, Any]) -> dict[str, Any]:
    clean_limits = []
    for item in (raw.get("limits") or [])[:6]:
        if not isinstance(item, dict):
            continue
        kind = str(item.get("kind") or "")
        if kind not in {"session", "weekly_all", "weekly_scoped"}:
            continue
        pct = float(item.get("percent", 0.0))
        entry: dict[str, Any] = {
            "kind": kind,
            "percent": round(max(0.0, min(100.0, pct)), 1),
            "resets_at": item.get("resets_at") if isinstance(item.get("resets_at"), str) else None,
            "is_active": bool(item.get("is_active", True)),
        }
        scope = item.get("scope")
        if isinstance(scope, dict) and isinstance(scope.get("model"), dict):
            dname = str(scope["model"].get("display_name") or "")[:32]
            if dname:
                entry["scope"] = {"model": {"display_name": dname}}
        clean_limits.append(entry)
    return {
        "provider": "antigravity",
        "plan": str(raw.get("plan") or "AGY")[:24],
        "fetched_at": str(raw.get("fetched_at") or datetime.now(timezone.utc).isoformat()),
        "limits": clean_limits,
    }


class RelayState:
    def __init__(self) -> None:
        self._lock = threading.RLock()
        self.secrets: dict[str, str] = {}
        self.latest_payload: dict[str, Any] | None = None
        self.updated_at: str = ""
        self.last_error: str = ""
        self.source_mode: str = "init"
        self._fails: dict[str, deque[float]] = {}
        self._verified_cache: dict[tuple[str, str], float] = {}
        self._stop_event = threading.Event()
        self._poll_thread: threading.Thread | None = None

    def init_and_start(self) -> None:
        self.secrets = _ensure_secrets()
        if os.environ.get("DISABLE_INTERNAL_POLLER", "0") != "1":
            self._stop_event.clear()
            self._poll_thread = threading.Thread(target=self._poll_loop, name="agy-relay-poller", daemon=True)
            self._poll_thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._poll_thread and self._poll_thread.is_alive():
            self._poll_thread.join(timeout=3.0)

    def poll_local_agy_once(self) -> bool:
        agy_bin = _resolve_agy_bin()
        if not agy_bin:
            with self._lock:
                self.last_error = "agy binary not found in container (waiting for /internal/push)"
            return False
        try:
            proc = subprocess.run(
                [agy_bin, "usage", "--json"],
                capture_output=True,
                text=True,
                timeout=25,
                check=False,
            )
            raw = (proc.stdout or "").strip()
            start = raw.find("{")
            if start == -1:
                raise RuntimeError((proc.stderr or "").strip() or "Sign in with: docker exec -it agy-usage-relay agy")
            parsed = json.loads(raw[start:])
            converted = _convert_agy_json(parsed)
            if not converted["limits"]:
                raise RuntimeError("No usage buckets returned (sign in with: docker exec -it agy-usage-relay agy)")
            self.update_usage(converted, source="local-agy")
            return True
        except Exception as exc:
            with self._lock:
                self.last_error = str(exc)[:240]
            return False

    def _poll_loop(self) -> None:
        self.poll_local_agy_once()
        while not self._stop_event.wait(POLL_SECONDS):
            self.poll_local_agy_once()

    def _client_ip(self, request: Request) -> str:
        cf_ip = request.headers.get("cf-connecting-ip", "").strip()
        return cf_ip or (request.client.host if request.client else "unknown")

    def check_rate_limit(self, request: Request) -> bool:
        ip = self._client_ip(request)
        now = time.monotonic()
        with self._lock:
            q = self._fails.get(ip)
            if not q:
                return True
            while q and (now - q[0]) > RATE_WINDOW_SEC:
                q.popleft()
            if not q:
                self._fails.pop(ip, None)
                return True
            return len(q) < RATE_MAX_FAILS

    def record_failure(self, request: Request) -> None:
        ip = self._client_ip(request)
        now = time.monotonic()
        with self._lock:
            if len(self._fails) > 512:
                self._fails.clear()
            self._fails.setdefault(ip, deque()).append(now)

    def verify_bearer(self, request: Request, secret_field: str) -> tuple[bool, int, str]:
        if not self.check_rate_limit(request):
            return False, 429, "Too many failed attempts. Try again in 60 seconds."
        expected_hash = self.secrets.get(secret_field, "").strip()
        if not expected_hash:
            return False, 503, f"{secret_field} not initialized."
        auth = request.headers.get("authorization", "")
        if not auth.lower().startswith("bearer "):
            self.record_failure(request)
            return False, 401, "Missing Bearer token."
        token = auth[7:].strip()
        if len(token) < 16:
            self.record_failure(request)
            return False, 401, "Invalid Bearer token."

        fp = hashlib.sha3_512(token.encode("utf-8")).hexdigest()
        cache_key = (secret_field, fp)
        now = time.monotonic()
        with self._lock:
            exp = self._verified_cache.get(cache_key)
            if exp and exp > now:
                return True, 200, ""

        try:
            _HASHER.verify(expected_hash, token)
        except (VerifyMismatchError, InvalidHashError):
            self.record_failure(request)
            return False, 401, "Unauthorized."

        with self._lock:
            if len(self._verified_cache) > 16:
                self._verified_cache.clear()
            self._verified_cache[cache_key] = now + VERIFY_CACHE_TTL_SEC
        return True, 200, ""

    def update_usage(self, payload: dict[str, Any], source: str = "push") -> None:
        now_iso = datetime.now(timezone.utc).isoformat()
        with self._lock:
            self.latest_payload = payload
            self.updated_at = now_iso
            self.last_error = ""
            self.source_mode = source

    def get_usage(self) -> tuple[dict[str, Any] | None, str, str]:
        with self._lock:
            return (
                dict(self.latest_payload) if self.latest_payload else None,
                self.updated_at,
                self.last_error,
            )


state = RelayState()


def encrypt_pq_envelope(payload: dict[str, Any]) -> dict[str, Any]:
    key_hex = state.secrets.get("pq_shared_key_hex", "").strip()
    if len(key_hex) != 64:
        raise ValueError("PQ_SHARED_KEY_HEX is not configured.")
    master_key = bytes.fromhex(key_hex)
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(12)
    derived_key = HKDF(
        algorithm=hashes.SHA3_512(),
        length=32,
        salt=salt,
        info=b"agy-usage-relay-pq-v1",
    ).derive(master_key)
    plaintext = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    aad = b"agy-usage-relay-v1"
    ciphertext = AESGCM(derived_key).encrypt(nonce, plaintext, aad)
    return {
        "alg": "HKDF-SHA3-512+AES-256-GCM",
        "pq_level": "NIST-L5-symmetric",
        "salt_b64": base64.urlsafe_b64encode(salt).decode("ascii"),
        "nonce_b64": base64.urlsafe_b64encode(nonce).decode("ascii"),
        "aad": aad.decode("ascii"),
        "ciphertext_b64": base64.urlsafe_b64encode(ciphertext).decode("ascii"),
    }


@asynccontextmanager
async def lifespan(_app: Starlette):
    state.init_and_start()
    try:
        yield
    finally:
        state.stop()


async def health(_request: Request) -> JSONResponse:
    _, updated_at, last_err = state.get_usage()
    return JSONResponse({
        "status": "ok",
        "has_data": bool(updated_at),
        "updated_at": updated_at,
        "source": state.source_mode,
        "needs_agy_login": bool(last_err and not updated_at),
    })


async def internal_push(request: Request) -> JSONResponse:
    ok, code, msg = state.verify_bearer(request, "push_token_hash")
    if not ok:
        return JSONResponse({"detail": msg}, status_code=code)
    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"detail": "Invalid JSON body."}, status_code=400)
    if not isinstance(body, dict) or not isinstance(body.get("limits"), list):
        return JSONResponse({"detail": "Expected Magic Rear limits[] payload."}, status_code=400)
    sanitized = _sanitize_magic_rear_payload(body)
    state.update_usage(sanitized, source="push")
    return JSONResponse({"stored": True, "limits_count": len(sanitized["limits"])})


async def magic_rear_usage(request: Request) -> JSONResponse:
    ok, code, msg = state.verify_bearer(request, "api_token_hash")
    if not ok:
        return JSONResponse({"detail": msg}, status_code=code)
    if request.query_params.get("refresh") == "1":
        await asyncio.to_thread(state.poll_local_agy_once)
    payload, _, last_err = state.get_usage()
    if not payload:
        return JSONResponse(
            {"detail": last_err or "Waiting for first agy usage poll."},
            status_code=503,
        )
    if request.query_params.get("e2e") == "1" or request.headers.get("x-pq-envelope") == "1":
        try:
            return JSONResponse(encrypt_pq_envelope(payload))
        except ValueError as exc:
            return JSONResponse({"detail": str(exc)}, status_code=503)
    return JSONResponse(payload)


async def index(_request: Request) -> Response:
    idx = STATIC_DIR / "index.html"
    if not idx.is_file():
        return HTMLResponse("<h1>Agy Usage Relay</h1>", status_code=200)
    return FileResponse(str(idx), media_type="text/html")


async def manifest(_request: Request) -> FileResponse:
    return FileResponse(str(STATIC_DIR / "manifest.json"), media_type="application/manifest+json")


async def icon_svg(_request: Request) -> FileResponse:
    return FileResponse(str(STATIC_DIR / "icon.svg"), media_type="image/svg+xml")


routes = [
    Route("/", index, methods=["GET"]),
    Route("/manifest.json", manifest, methods=["GET"]),
    Route("/icon.svg", icon_svg, methods=["GET"]),
    Route("/health", health, methods=["GET"]),
    Route("/internal/push", internal_push, methods=["POST"]),
    Route("/api/magic-rear/usage", magic_rear_usage, methods=["GET"]),
    Route("/api/oauth/usage", magic_rear_usage, methods=["GET"]),
]

if STATIC_DIR.is_dir():
    routes.append(Mount("/static", app=StaticFiles(directory=str(STATIC_DIR)), name="static"))

app = Starlette(routes=routes, lifespan=lifespan)
app.add_middleware(SecurityHeadersMiddleware)
