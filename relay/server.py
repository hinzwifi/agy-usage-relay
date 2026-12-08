"""Hardened, zero-credential Antigravity usage relay for Docker + Post-Quantum cloudflared."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import threading
import time
from collections import deque
from datetime import datetime, timezone
from typing import Any

from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerifyMismatchError
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from starlette.applications import Starlette
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

# Mandatory Argon2id baseline: v=19, 64MB memory, 3 iterations, 4 threads
_HASHER = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=4,
    hash_len=32,
    salt_len=16,
    type=Type.ID,
)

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
        response.headers["Cache-Control"] = "no-store"
        return response


class RelayState:
    def __init__(self) -> None:
        self._lock = threading.RLock()
        self.latest_payload: dict[str, Any] | None = None
        self.updated_at: str = ""
        self._fails: dict[str, deque[float]] = {}
        # Bounded short-lived cache of Argon2id-verified bearer token SHA3-512 fingerprints
        self._verified_cache: dict[tuple[str, str], float] = {}

    def _client_ip(self, request: Request) -> str:
        cf_ip = request.headers.get("cf-connecting-ip", "").strip()
        if cf_ip:
            return cf_ip
        return request.client.host if request.client else "unknown"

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

    def verify_bearer(self, request: Request, env_hash_key: str) -> tuple[bool, int, str]:
        if not self.check_rate_limit(request):
            return False, 429, "Too many failed attempts. Try again later."
        expected_hash = os.environ.get(env_hash_key, "").strip()
        if not expected_hash:
            return False, 503, f"{env_hash_key} is not configured."
        auth = request.headers.get("authorization", "")
        if not auth.lower().startswith("bearer "):
            self.record_failure(request)
            return False, 401, "Missing Bearer token."
        token = auth[7:].strip()
        if len(token) < 16:
            self.record_failure(request)
            return False, 401, "Invalid Bearer token."

        # Check bounded short-lived cache (fingerprint via SHA3-512 of already-verified token)
        fp = hashlib.sha3_512(token.encode("utf-8")).hexdigest()
        cache_key = (env_hash_key, fp)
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

    def update_usage(self, payload: dict[str, Any]) -> None:
        now_iso = datetime.now(timezone.utc).isoformat()
        with self._lock:
            self.latest_payload = payload
            self.updated_at = now_iso

    def get_usage(self) -> tuple[dict[str, Any] | None, str]:
        with self._lock:
            return (dict(self.latest_payload) if self.latest_payload else None), self.updated_at


state = RelayState()


def encrypt_pq_envelope(payload: dict[str, Any]) -> dict[str, Any]:
    """Encrypt JSON payload with 256-bit Post-Quantum symmetric AEAD (HKDF-SHA3-512 + AES-256-GCM)."""
    key_hex = os.environ.get("PQ_SHARED_KEY_HEX", "").strip()
    if len(key_hex) != 64:
        raise ValueError("PQ_SHARED_KEY_HEX must be a 64-character hex string (256-bit key).")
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


def _sanitize_magic_rear_payload(raw: dict[str, Any]) -> dict[str, Any]:
    """Accept only sanitized Magic Rear limits[] fields — drop anything extraneous."""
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


async def health(_request: Request) -> JSONResponse:
    _, updated_at = state.get_usage()
    return JSONResponse({"status": "ok", "has_data": bool(updated_at), "updated_at": updated_at})


async def internal_push(request: Request) -> JSONResponse:
    ok, code, msg = state.verify_bearer(request, "PUSH_TOKEN_HASH")
    if not ok:
        return JSONResponse({"detail": msg}, status_code=code)
    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"detail": "Invalid JSON body."}, status_code=400)
    if not isinstance(body, dict) or not isinstance(body.get("limits"), list):
        return JSONResponse({"detail": "Expected Magic Rear limits[] payload."}, status_code=400)
    sanitized = _sanitize_magic_rear_payload(body)
    state.update_usage(sanitized)
    return JSONResponse({"stored": True, "limits_count": len(sanitized["limits"])})


async def magic_rear_usage(request: Request) -> JSONResponse:
    ok, code, msg = state.verify_bearer(request, "API_TOKEN_HASH")
    if not ok:
        return JSONResponse({"detail": msg}, status_code=code)
    payload, _ = state.get_usage()
    if not payload:
        return JSONResponse({"detail": "Waiting for first host poll."}, status_code=503)

    want_e2e = (
        request.query_params.get("e2e") == "1"
        or request.headers.get("x-pq-envelope") == "1"
    )
    if want_e2e:
        try:
            return JSONResponse(encrypt_pq_envelope(payload))
        except ValueError as exc:
            return JSONResponse({"detail": str(exc)}, status_code=503)
    return JSONResponse(payload)


app = Starlette(
    routes=[
        Route("/health", health, methods=["GET"]),
        Route("/internal/push", internal_push, methods=["POST"]),
        Route("/api/magic-rear/usage", magic_rear_usage, methods=["GET"]),
        Route("/api/oauth/usage", magic_rear_usage, methods=["GET"]),
    ]
)
app.add_middleware(SecurityHeadersMiddleware)
