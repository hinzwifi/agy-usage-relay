#!/usr/bin/env python3
"""Generate Argon2id-hashed API & push tokens + 256-bit PQ key into .env (chmod 600)."""

from __future__ import annotations

import os
import secrets
from pathlib import Path

from argon2 import PasswordHasher, Type

BASE_DIR = Path(__file__).resolve().parent.parent
ENV_PATH = BASE_DIR / ".env"

HASHER = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=4,
    hash_len=32,
    salt_len=16,
    type=Type.ID,
)


def main() -> None:
    if ENV_PATH.is_file():
        print(f"{ENV_PATH} already exists. Delete it first if you want to rotate all secrets.")
        return

    api_token = f"agyr_{secrets.token_urlsafe(32)}"
    push_token = f"agyp_{secrets.token_urlsafe(32)}"
    pq_key_hex = secrets.token_hex(32)

    api_hash = HASHER.hash(api_token)
    push_hash = HASHER.hash(push_token)

    content = (
        f"RELAY_BIND_HOST=0.0.0.0\n"
        f"RELAY_PORT=8780\n"
        f"API_TOKEN_HASH='{api_hash}'\n"
        f"PUSH_TOKEN_HASH='{push_hash}'\n"
        f"HOST_PUSH_TOKEN='{push_token}'\n"
        f"PQ_SHARED_KEY_HEX='{pq_key_hex}'\n"
    )
    with ENV_PATH.open("w", encoding="utf-8") as fh:
        fh.write(content)
    try:
        os.chmod(ENV_PATH, 0o600)
    except OSError:
        pass

    print("Created .env (chmod 600) with Argon2id hashes and 256-bit PQ key.")
    print("")
    print("SAVE THIS MAGIC REAR COMPANION TOKEN (shown once):")
    print(f"  {api_token}")
    print("")
    print("Next steps:")
    print("  1. Start Docker relay: sudo docker compose up -d --build")
    print("  2. Start host poller:  python3 host-poller/poller.py")
    print("  3. Point your existing cloudflared tunnel to: http://192.168.68.124:8780")


if __name__ == "__main__":
    main()
