# Agy Usage Relay (Dockge / Docker + Your Existing `cloudflared`)

A standalone, zero-credential Docker container dedicated solely to relaying live Antigravity quota (`agy usage --json`) through your existing **Cloudflare Tunnel (`cloudflared`)** to **Xiaomi Magic Rear** or any phone.

## Deploy with Dockge (Recommended)

1. On your Linux machine where `agy` is installed, generate Argon2id hashes and a 256-bit PQ key:
   ```bash
   python3 scripts/init_secrets.py
   ```
   Save the printed `agyr_...` token (for Magic Rear) and copy the `API_TOKEN_HASH`, `PUSH_TOKEN_HASH`, and `PQ_SHARED_KEY_HEX` values from `.env` into Dockge's `.env` editor.

2. In **Dockge**, create a new stack (`agy-usage-relay`) and paste [dockge-compose.yml](dockge-compose.yml) (uses `ghcr.io/hinzwifi/agy-usage-relay:latest`, built automatically by GitHub Actions for `amd64` + `arm64`).

3. Start the host poller on your Linux machine where `agy` runs:
   ```bash
   python3 host-poller/poller.py
   ```
   *(If Dockge runs on a different LAN machine, set `RELAY_URL=http://<dockge-ip>:8780` in `.env` before starting `poller.py`.)*

4. Point your existing **`cloudflared`** tunnel public hostname to:
   ```text
   http://192.168.68.124:8780
   ```
   *(Enable `--post-quantum --protocol quic` on `cloudflared` for X25519MLKEM768 transport PQC; append `?e2e=1` for HKDF-SHA3-512 + AES-256-GCM payload encryption.)*

5. In **Xiaomi Magic Rear (dev)** → Usage → **#3 ANTIGRAVITY** → **Connect Agy Deck**, enter your `https://<your-tunnel-domain>` URL and `agyr_...` token.
