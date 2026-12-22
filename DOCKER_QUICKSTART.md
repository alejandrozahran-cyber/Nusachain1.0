> **SUPERSEDED (20 Dec 2026):** The claims below do not reflect the current code and must not be quoted as current state (this includes any production-ready/mainnet, high-TPS, TurboBFT, EVM/Move/Multi-VM, IPFS/IBC, mining-pool, or quantum-resistant end-to-end claims). Current honest state: see `README.md` and the project roadmap (`ROADMAP-IMPLEMENTASI-20DES.md`). Kept for history only.

# Docker Compose Quick Start

Compose runs the Rust node, PostgreSQL, the Go explorer, the L3
watchdog (`nusa-l3-ai`), the Go sidecar (`nusa-go-sidecar`),
Prometheus, and Grafana. The trading bot is profile-gated
(`docker compose --profile trading up nusa-trading-bot`) and
dry-run by default; it is not part of the default stack.

Set strong, non-empty secrets in `.env` before starting
(`POSTGRES_PASSWORD`, `GRAFANA_ADMIN_PASSWORD`, `RPC_API_KEY`,
`L3_API_KEY`, `GO_EVENT_TOKEN`); Compose fails closed when any is
missing. On mainnet (the compose default) the node also refuses
to start without `NUSA_UPGRADE_ADMIN_PUBKEY` (64-hex Ed25519 admin
public key); for a purely local dev stack set `NUSA_NETWORK=dev`
instead. Copy `.env.example`, fill the empty secrets
(`openssl rand -hex 32` each), then run:

```bash
docker compose up -d --build
```

| Service | Port | Description |
|---------|------|-------------|
| Rust node RPC | 127.0.0.1:8545 | JSON-RPC and chain HTTP endpoints (loopback only) |
| Rust node P2P | 30303 | BFT gossip (the only public port) |
| PostgreSQL | internal 5432 | Node state database (no host port) |
| Go explorer | 127.0.0.1:8090 | Static explorer page and indexer API |
| Go sidecar | 127.0.0.1:8081 | Module registry fed by node events |
| L3 watchdog | internal 8000 | Rollup watchdog auditor (no host port) |
| Prometheus | 127.0.0.1:9090 | Scrapes node `/metrics` (localhost only) |
| Grafana | 127.0.0.1:3001 | Monitoring dashboard (localhost only) |

Check the node and explorer:

```bash
curl http://localhost:8545/health
curl http://localhost:8090/health
```

Open the explorer at <http://localhost:8090>. The explorer sends the
required node API key internally; do not expose the node or database ports
to untrusted networks.

---

## 📊 View Logs

### All services
```bash
docker compose logs -f
```

### Specific service
```bash
docker compose logs -f explorer-backend
docker compose logs -f nusa-node
docker compose logs -f postgres
```

---

## 🔄 Common Commands

### Start services
```bash
docker compose up -d
```

### Stop services
```bash
docker compose down
```

### Stop and remove volumes (⚠️ WARNING: deletes all data!)
```bash
docker compose down -v
```

### Restart single service
```bash
docker compose restart explorer-backend
docker compose restart nusa-node
```

### Rebuild after code changes
```bash
docker compose build
docker compose up -d
```

### View running containers
```bash
docker compose ps
```

### Check resource usage
```bash
docker stats
```

---

## 🛠️ Troubleshooting

### Service won't start
```bash
# Check logs
docker compose logs explorer-backend

# Check if ports are available
lsof -i :8090
lsof -i :8545

# Restart service
docker compose restart explorer-backend
```

### Database connection failed
```bash
# Check postgres status
docker compose ps postgres

# View postgres logs
docker compose logs postgres

# Restart postgres
docker compose restart postgres
```

### Out of disk space
```bash
# Clean up old images
docker system prune -a

# Remove unused volumes
docker volume prune
```

### Port already in use
```bash
# Find process using port 8090
lsof -ti:8090 | xargs kill -9

# Or change port in docker-compose.yml
# e.g. change "127.0.0.1:8090:8090" to "127.0.0.1:18090:8090"
```

---

## 🔒 Production Deployment

### 1. Set secrets in `.env` (never in docker-compose.yml)
```bash
cp .env.example .env && chmod 600 .env
# fill POSTGRES_PASSWORD / GRAFANA_ADMIN_PASSWORD / RPC_API_KEY /
# L3_API_KEY / GO_EVENT_TOKEN with `openssl rand -hex 32` output;
# compose refuses to start while any required secret is unset.
```

### 2. Start with the env file
```bash
docker compose --env-file .env up -d
```
### 3. Enable SSL/TLS
Add nginx reverse proxy for HTTPS

### 4. Set resource limits
```yaml
services:
  nusa-node:
    deploy:
      resources:
        limits:
          cpus: '2'
          memory: 4G
```

---

## 📈 Monitoring

### Grafana Dashboard
1. Open http://localhost:3001
2. Login with `GRAFANA_ADMIN_USER` / `GRAFANA_ADMIN_PASSWORD` from `.env`
3. Open the provisioned **Zarax Node** dashboard

Prometheus (http://localhost:9090, localhost only) scrapes the node's
real `GET /metrics` every 15s. Config lives in `monitoring/`
(see `monitoring/README.md`).

**Metrics available (the only series the node exports):**
- `nusa_block_height` — current block height
- `nusa_tx_total` — cumulative transactions; the dashboard's tx/s panel
  is the observed `rate(nusa_tx_total[5m])`, not a throughput benchmark
- `up{job="nusa-node"}` — whether scrapes are succeeding

### Health Checks
```bash
# All services health
curl -s http://localhost:8545/health | jq
```

---

## 🚀 Next Steps

1. **Test Registration:**
   - Use Postman/Insomnia to test `/ubi/register` endpoint
   - WorldID is NOT integrated yet; UBI verification is pending (see ROADMAP-IMPLEMENTASI-20DES.md)

2. **Deploy Smart Contract:** tidak ada jalur deploy kontrak EVM/Solidity
   di repo ini (legacy `web3-client/` dikarantina ke `archive/`, lihat
   `archive/README.md`).

3. **Build Frontend:**
   ```bash
   # Create Next.js app
   npx create-next-app@latest nusa-frontend
   # Connect to http://localhost:8090
   ```

4. **Run Tests:**
   ```bash
   # Go tests
   cd explorer-backend && go test ./...
   
   # Rust tests
   cargo test
   ```

---

## 💡 Tips

### Speed up builds
```bash
# Use BuildKit (faster!)
docker compose build  # BuildKit is the default in Compose v2
```

### Development mode (hot reload)
```bash
# No dev compose file ships in this repo; rebuild the service instead
docker compose up -d --build nusa-node
```

### Access container shell
```bash
# Explorer container
docker exec -it nusa-explorer sh

# Blockchain container
docker exec -it nusa-node sh

# Postgres container
docker exec -it nusa-postgres psql -U nusa -d nusa_chain
```

---

## ❓ FAQ

**Q: How long does first start take?**  
A: 2-5 minutes (downloading images + building from source)

**Q: How much disk space needed?**  
A: ~5GB for images + 1-2GB for data

**Q: Can I run on Raspberry Pi?**  
A: Yes, but use ARM images and expect slower performance

**Q: Production VPS recommendations?**  
A: 
- **Testing:** Hetzner CX21 (2 CPU, 4GB RAM) - €5.83/month
- **Small scale (1K users):** DigitalOcean $24/month (4GB RAM)
- **Medium scale (10K users):** Hetzner CX31 (2 CPU, 8GB RAM) - €11.66/month

**Q: How to backup data?**  
A:
```bash
# Backup postgres volume
docker run --rm -v <project>_postgres_data:/data  # see `docker volume ls` -v $(pwd):/backup \
  alpine tar czf /backup/postgres-backup.tar.gz /data

# Backup blockchain data
docker run --rm -v <project>_grafana_data:/data  # node state/KV lives in the ./data bind mount -v $(pwd):/backup \
  alpine tar czf /backup/chain-backup.tar.gz /data
```

---

## 📞 Need Help?

- **GitHub Issues:** https://github.com/alejandrozahran-cyber/Nusachain1.0/issues
- **Deployment:** [deploy/vps/README.md](deploy/vps/README.md)
- **UBI Guide:** [UBI_SUSTAINABLE_IMPLEMENTATION.md](UBI_SUSTAINABLE_IMPLEMENTATION.md)

---

**Made with ❤️ for easy blockchain deployment!**
