#!/usr/bin/env python3
"""Host-side poller: runs `agy usage --json` locally and pushes ONLY sanitized quota JSON to Docker relay."""

from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

BASE_DIR = Path(__file__).resolve().parent.parent
STOP = False


def _handle_signal(_signum: int, _frame: Any) -> None:
    global STOP
    STOP = True


def _load_env(env_path: Path) -> None:
    if not env_path.is_file():
        return
    with env_path.open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            k = k.strip()
            v = v.strip().strip('"').strip("'")
            if k and k not in os.environ:
                os.environ[k] = v


def _resolve_agy_bin() -> str:
    found = shutil.which("agy")
    if found:
        return found
    local = Path.home() / ".local" / "bin" / "agy"
    return str(local) if local.is_file() else "agy"


def fetch_and_convert(agy_bin: str) -> dict[str, Any]:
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
        raise RuntimeError(proc.stderr.strip() or "No JSON returned from agy usage")
    parsed = json.loads(raw[start:])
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

    limits = []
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


def push_once(relay_url: str, push_token: str, payload: dict[str, Any]) -> None:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        f"{relay_url.rstrip('/')}/internal/push",
        data=data,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {push_token}",
        },
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        if resp.status != 200:
            raise RuntimeError(f"Relay returned HTTP {resp.status}")


def main() -> int:
    signal.signal(signal.SIGINT, _handle_signal)
    signal.signal(signal.SIGTERM, _handle_signal)
    _load_env(BASE_DIR / ".env")

    port = os.environ.get("RELAY_PORT", "8780").strip() or "8780"
    relay_url = os.environ.get("RELAY_URL", f"http://127.0.0.1:{port}").strip()
    push_token = os.environ.get("HOST_PUSH_TOKEN", "").strip()
    interval = max(30, int(os.environ.get("POLL_SECONDS", "60")))
    agy_bin = _resolve_agy_bin()

    if not push_token:
        print("ERROR: HOST_PUSH_TOKEN missing in .env (run scripts/init_secrets.py first).", file=sys.stderr)
        return 1

    once = "--once" in sys.argv
    while not STOP:
        try:
            payload = fetch_and_convert(agy_bin)
            push_once(relay_url, push_token, payload)
            print(f"[{payload['fetched_at']}] Pushed {len(payload['limits'])} limits to {relay_url}", flush=True)
        except Exception as exc:
            print(f"Poll/push warning: {exc}", file=sys.stderr, flush=True)
        if once:
            break
        for _ in range(interval):
            if STOP:
                break
            time.sleep(1)
    return 0


if __name__ == "__main__":
    sys.exit(main())
