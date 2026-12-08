# Agy Usage Relay (24/7 Standalone Dockge + `umbrel-cloudflared`)

A single, zero-`.env` Docker container that polls `agy usage --json` **24/7 even when your laptop is off**, serves a **Material 3 Expressive Mobile Web UI (PWA)** with the animated **Atom Mascot**, and powers **Xiaomi Magic Rear** through your existing `umbrel-cloudflared` tunnel.

## Setup in Dockge (Zero `.env` Needed)

1. In **Dockge**, create a new stack (`agy-usage-relay`) and paste [dockge-compose.yml](dockge-compose.yml).
2. Click **Deploy**, then open the container **Logs** — on first boot it prints your **one-time `agyr_...` token** (stored on disk only as an **Argon2id** hash in `/data/secrets.json`; never logged again).
3. Sign in `agy` once inside the container (credentials persist in `./data`):
   ```bash
   docker exec -it agy-usage-relay agy
   ```
4. In Cloudflare Zero Trust (with your existing `umbrel-cloudflared` — **no extra arguments needed**), route:
   ```text
   https://agy.<your-domain>  →  http://<your-server-ip>:8780
   ```
5. Use `https://agy.<your-domain>` + your `agyr_...` token in:
   - **Mobile Browser (PWA)**: open `https://agy.<your-domain>` and tap **Add to Home Screen**!
   - **Xiaomi Magic Rear (dev)**: Usage → **#3 ANTIGRAVITY** → **Connect Agy Deck**.
   - *(Optional E2E PQ payload encryption: append `?e2e=1` to `/api/magic-rear/usage` for HKDF-SHA3-512 + AES-256-GCM using the 256-bit key in `/data/secrets.json`.)*
