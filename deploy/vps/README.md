# ZaraX Single-Node Deployment (`nusa-mainnet-1` label) — VPS Ubuntu 24.04 Guide

> **Pre-testnet status:** This guide configures one node of a future BFT network, not a live decentralized mainnet. Production startup now refuses fewer than four distinct canonical genesis validator addresses. Independent operators, matching genesis configuration, reachable peers and an external security audit remain launch prerequisites. Use `NUSA_NETWORK=dev` only for isolated local testing; never expose that mode publicly or reuse its state for a public network.

Panduan ini menyiapkan node/RPC (`rpc.zahran.live` -> `127.0.0.1:8545`) agar dapat diakses secara aman oleh `wallet.zahran.live` via HTTPS otomatis dari Caddy.

---

## 1. Konfigurasi DNS (Name.com / Registrar)

Pastikan record DNS berikut sudah mengarah ke IP publik VPS Ubuntu 24.04 Anda:

| Type | Host | Value |
|---|---|---|
| `A` | `rpc` (`rpc.zahran.live`) | `<IP_PUBLIK_VPS>` |
| `A` | `explorer` (opsional, `explorer.zahran.live`) | `<IP_PUBLIK_VPS>` |

---

## 2. Firewall (UFW) & Docker Engine

Jalankan di VPS sebagai root / sudo:

```bash
sudo ufw allow OpenSSH
sudo ufw allow 80/tcp
sudo ufw allow 443/tcp
sudo ufw allow 30303/tcp   # P2P BFT validator mesh
sudo ufw --force enable
sudo ufw status
```

> Port PostgreSQL (`5432`), Node RPC (`8545`), Explorer (`8090`), L3 AI (`8000`), dan Grafana (`3001`) **tidak** dibuka ke publik karena sudah di-bind ke `127.0.0.1` atau internal bridge Docker.

Install Docker Engine + Compose plugin (Ubuntu 24.04):

```bash
sudo apt-get update
sudo apt-get install -y ca-certificates curl gnupg openssl
sudo install -m 0755 -d /etc/apt/keyrings
curl -fsSL https://download.docker.com/linux/ubuntu/gpg | sudo gpg --dearmor -o /etc/apt/keyrings/docker.gpg
sudo chmod a+r /etc/apt/keyrings/docker.gpg
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/ubuntu $(. /etc/os-release && echo "$VERSION_CODENAME") stable" | sudo tee /etc/apt/sources.list.d/docker.list > /dev/null
sudo apt-get update
sudo apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
```

---

## 3. Clone Repo & Siapkan `.env` Produksi

```bash
sudo mkdir -p /opt/nusachain
sudo chown "$USER":"$USER" /opt/nusachain
git clone https://github.com/alejandrozahran-cyber/Nusachain1.0.git /opt/nusachain
cd /opt/nusachain
cp deploy/vps/.env.mainnet.example .env
chmod 600 .env
```

Generate 11 secret acak yang kuat dan isi ke `.env` (`POSTGRES_PASSWORD`, `GRAFANA_ADMIN_PASSWORD`, `RPC_API_KEY`, `EXPLORER_RPC_API_KEY`, `L3_RPC_API_KEY`, `TRADING_RPC_API_KEY`, `GO_SIDECAR_RPC_API_KEY`, `RPC_PUBLIC_API_KEY`, `L3_API_KEY`, `GO_EVENT_TOKEN`, `NUSA_SNAPSHOT_MAC_KEY`) — semua key RPC harus berbeda per service (batch 85) — `GO_EVENT_TOKEN` wajib sejak batch 50, compose gagal start tanpanya (batch 62):

```bash
for k in POSTGRES_PASSWORD GRAFANA_ADMIN_PASSWORD RPC_API_KEY EXPLORER_RPC_API_KEY L3_RPC_API_KEY TRADING_RPC_API_KEY GO_SIDECAR_RPC_API_KEY RPC_PUBLIC_API_KEY L3_API_KEY GO_EVENT_TOKEN NUSA_SNAPSHOT_MAC_KEY; do
  echo "$k=$(openssl rand -hex 32)"
done
```

Salin output di atas ke `.env` (via `nano .env`), lalu pastikan nilai berikut tetap terpasang:
- `NUSA_NETWORK=mainnet`
- `NUSA_CHAIN_ID=1313376900`
- `FAUCET_ENABLED=false`
- `RPC_CORS_ORIGINS=https://wallet.zahran.live,https://explorer.zahran.live`
- Wajib isi `VALIDATORS=...` dengan minimal empat alamat genesis validator kanonik dan unik dalam urutan yang sama pada setiap peer. Sediakan operator independen; empat alamat bukan bukti desentralisasi.
- Isi `NUSA_UPGRADE_ADMIN_PUBKEY=...` (kunci publik admin Ed25519 64-hex dari Founder): node menolak start di mainnet tanpanya (batch 62).

Jalankan stack container:

```bash
docker compose up -d --build
docker compose ps
curl -sS http://127.0.0.1:8545/health
```

---

## 4. Install & Konfigurasi Caddy (`rpc.zahran.live`)

Install Caddy resmi di Ubuntu 24.04:

```bash
sudo apt-get install -y debian-keyring debian-archive-keyring apt-transport-https
curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' | sudo gpg --dearmor -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg
curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.tar.gz' | sudo tee /etc/apt/sources.list.d/caddy-stable.list
sudo apt-get update
sudo apt-get install -y caddy
```

Pasang `Caddyfile` (allowlist publik, default deny) dan injeksikan `RPC_PUBLIC_API_KEY` — bukan key internal/operator — secara aman melalui file env khusus Caddy (jangan taruh secret mentah di `/etc/caddy/Caddyfile`):

```bash
sudo cp /opt/nusachain/deploy/vps/Caddyfile /etc/caddy/Caddyfile
grep '^RPC_PUBLIC_API_KEY=' /opt/nusachain/.env | sudo tee /etc/caddy/rpc.env > /dev/null
sudo chown root:caddy /etc/caddy/rpc.env
sudo chmod 640 /etc/caddy/rpc.env

sudo mkdir -p /etc/systemd/system/caddy.service.d
cat <<'EOF' | sudo tee /etc/systemd/system/caddy.service.d/env.conf
[Service]
EnvironmentFile=/etc/caddy/rpc.env
EOF

sudo caddy validate --config /etc/caddy/Caddyfile
sudo systemctl daemon-reload
sudo systemctl enable --now caddy
sudo systemctl reload caddy
```

---

## 5. Verifikasi End-to-End (`rpc.zahran.live` + `wallet.zahran.live`)

```bash
# 1. Health & Supply via HTTPS
curl -sS https://rpc.zahran.live/health
curl -sS https://rpc.zahran.live/supply
# Allowlist default-deny: operator/unknown routes must be 403 at Caddy.
curl -sS -o /dev/null -w '%{http_code}\n' https://rpc.zahran.live/state/snapshot/export
curl -sS -o /dev/null -w '%{http_code}\n' -X POST https://rpc.zahran.live/v1/control/produce_block

# 2. JSON-RPC tip block & CORS preflight dari wallet.zahran.live
curl -sS -X POST https://rpc.zahran.live/ \
  -H "Content-Type: application/json" \
  -H "Origin: https://wallet.zahran.live" \
  -d '{"jsonrpc":"2.0","id":1,"method":"nusa_getLatestBlock","params":[]}'

# 3. Pastikan endpoint admin terblokir dari internet publik (harus 403)
curl -i -sS -X POST https://rpc.zahran.live/dex/pool/bootstrap
```
