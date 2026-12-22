> **SUPERSEDED (20 Dec 2026):** The claims below do not reflect the current code and must not be quoted as current state (this includes any production-ready/mainnet, high-TPS, TurboBFT, EVM/Move/Multi-VM, IPFS/IBC, mining-pool, or quantum-resistant end-to-end claims). Current honest state: see `README.md` and the project roadmap (`ROADMAP-IMPLEMENTASI-20DES.md`). Kept for history only. **Batch 71 (22 Dec 2026): PoW mining is DISABLED fail-closed by Founder decision — BFT validators are the only emission path (5 NUSA, halving every 1,600,000 blocks, 12s); `MINING_MODE=true` refuses node startup. Nothing below can be run.** See `TOKENOMICS.md`.

# ⛏️ NUSA CHAIN - MINING GUIDE

## 🚀 Open Source, Decentralized, Mineable!

NUSA Chain sekarang **bisa ditambang kayak Bitcoin**! Zero modal needed - siapa aja bisa jalanin node dan mine NUSA!

---

## 💎 MINING ECONOMICS

### Block Reward
- **Initial Reward:** 50 NUSA per block
- **Block Time:** ~2 minutes (target)
- **Halving:** Every 190,000 blocks (~264 hari @120s design / ~26,4 hari @12s code default (batch 26 correction))
- **Halving Schedule:**
  - Block 1-190,000: 50 NUSA
  - Block 190,001-380,000: 25 NUSA
  - Block 380,001-570,000: 12.5 NUSA
  - ... (continues until max supply)

### Difficulty Adjustment
- **Adjustment Interval:** Every 2,016 blocks (~1 minggu)
- **Target:** 2 minutes per block
- **Algorithm:** Dynamic adjustment based on network hashrate

### Total Supply (with Mining)
- **Max Supply:** 19,000,000 NUSA
- **Mining Period:** emission ends at height 836,000 — ~3.2 years @120s design / ~116 days @12s code default (batch 26 correction; NOT ~30 years)
- **After Mining:** Transaction fees only

---

## ⚡ QUICK START MINING

### 1. Solo Mining (Paling Simple)

```bash
# Clone repo
git clone https://github.com/nusachain/nusa-chain.git
cd nusa-chain

# Build
cargo build --release

# Start mining!
MINING_MODE=true \
MINER_ADDRESS=your_nusa_address_here \
./target/release/nusa-node
```

**Environment Variables:**
- `MINING_MODE=true` - Enable mining
- `MINER_ADDRESS` - Your NUSA address (get reward here)
- `MINING_THREADS=4` - Number of CPU threads (default: all cores)

### 2. Docker Mining

```bash
# Edit docker-compose.yml
services:
  nusa-miner:
    image: nusa-chain:latest
    environment:
      MINING_MODE: "true"
      MINER_ADDRESS: "nusa1your_address_here"
      MINING_THREADS: "8"
    command: ["./nusa-node"]
```

```bash
docker-compose up -d nusa-miner
```

### 3. Mining Pool (Recommended)

**Join public pool:**
```bash
POOL_URL=http://pool.nusa.network:3333 \
MINER_ADDRESS=your_nusa_address \
POOL_WORKER=worker1 \
./target/release/nusa-node
```

**Or run your own pool:**
```bash
# Start pool server
cargo run --bin nusa-pool-server

# Connect miners to your pool
# pool url: http://your-ip:3333
```

---

## 🖥️ HARDWARE REQUIREMENTS

### Minimum (Solo Mining)
- **CPU:** 2 cores
- **RAM:** 2GB
- **Disk:** 20GB SSD
- **Network:** 1 Mbps
- **Expected:** 0.5-1 block/day (~25-50 NUSA/day awal)

### Recommended (Competitive)
- **CPU:** 8+ cores (AMD Ryzen 7 / Intel i7)
- **RAM:** 8GB
- **Disk:** 100GB NVMe SSD
- **Network:** 10 Mbps
- **Expected:** 10-20 blocks/day (~500-1000 NUSA/day awal)

### Pro Mining Rig
- **CPU:** 32+ cores (AMD Threadripper / Xeon)
- **RAM:** 32GB
- **Disk:** 500GB NVMe RAID
- **Network:** 100 Mbps
- **Expected:** 100+ blocks/day (~5000+ NUSA/day awal)

**Note:** NUSA mining is CPU-based (SHA-256), no GPU needed!

---

## 📊 PROFITABILITY CALCULATOR

### Current Network Stats (Example)
- Network hashrate: 1 TH/s
- Your hashrate: 1 MH/s
- Your share: 0.0001%
- Blocks per day: 720 (1 block/2min)
- Your blocks/day: ~0.072
- Revenue: ~3.6 NUSA/day

### At Different Prices
| NUSA Price | Daily Revenue | Monthly Revenue | Hardware ROI |
|------------|---------------|-----------------|--------------|
| $0.10 | $0.36 | $10.80 | 46 months |
| $1.00 | $3.60 | $108 | 4.6 months |
| $10.00 | $36 | $1,080 | 0.5 months |
| $100.00 | $360 | $10,800 | 1.5 days |

**Assumptions:** 1 MH/s hashrate, $500 hardware cost

---

## 🛠️ OPTIMIZATION TIPS

### 1. CPU Optimization
```bash
# Set CPU governor to performance mode
sudo cpupower frequency-set -g performance

# Disable CPU throttling
echo 0 | sudo tee /sys/devices/system/cpu/intel_pstate/no_turbo

# Set CPU affinity (pin threads)
taskset -c 0-7 ./nusa-node
```

### 2. Memory Optimization
```bash
# Increase swap (for low RAM systems)
sudo fallocate -l 8G /swapfile
sudo chmod 600 /swapfile
sudo mkswap /swapfile
sudo swapon /swapfile

# Adjust swappiness
sudo sysctl vm.swappiness=10
```

### 3. Network Optimization
```bash
# Increase network buffers
sudo sysctl -w net.core.rmem_max=16777216
sudo sysctl -w net.core.wmem_max=16777216

# Enable TCP BBR (faster sync)
sudo sysctl -w net.ipv4.tcp_congestion_control=bbr
```

### 4. Disk Optimization
```bash
# Use RAM disk for faster I/O
sudo mkdir -p /mnt/ramdisk
sudo mount -t tmpfs -o size=4G tmpfs /mnt/ramdisk

# Run node with RAM disk
DATA_DIR=/mnt/ramdisk/nusa ./nusa-node
```

---

## 🏊 MINING POOLS

### Why Join a Pool?
- **Steady Income:** Regular small payouts vs rare large ones
- **Lower Variance:** Reduce luck factor
- **Pool Fee:** Usually 1-3%

### Official Pools
1. **pool.nusa.network** (0% fee, beta)
   - URL: `http://pool.nusa.network:3333`
   - Payout: Every 10 blocks
   - Min withdrawal: 1 NUSA

2. **Community Pool** (2% fee)
   - URL: `http://community.nusa.io:3333`
   - Payout: Daily
   - Min withdrawal: 5 NUSA

### Run Your Own Pool
```bash
# Install pool software
cargo install nusa-pool

# Configure pool
cat > pool.toml <<EOF
listen = "0.0.0.0:3333"
pool_address = "your_pool_address"
fee_percent = 2
payout_interval = 100  # blocks
min_payout = 1  # NUSA
EOF

# Start pool
nusa-pool --config pool.toml
```

**Pool Revenue:**
- 2% fee on 100 blocks/day = 100 NUSA/day
- At $1/NUSA = $100/day = $3,000/month
- At $10/NUSA = $1,000/day = $30,000/month

---

## 📈 MONITORING YOUR MINER

### Built-in Stats
```bash
# Check mining status
curl http://localhost:8545/mining/stats

# Response:
{
  "mining": true,
  "hashrate": 1250000,  # 1.25 MH/s
  "blocks_mined": 42,
  "difficulty": 5,
  "estimated_time_to_block": 3600  # seconds
}
```

### Grafana Dashboard
```bash
# Access Grafana
http://localhost:3001

# Metrics available:
- Current hashrate
- Blocks mined (24h)
- Mining revenue (NUSA)
- Network difficulty
- Pool shares submitted
```

### Mobile Monitoring
```bash
# Telegram bot notifications
export TELEGRAM_BOT_TOKEN=your_token
export TELEGRAM_CHAT_ID=your_chat_id

# Get alerts on:
- New block mined
- Hashrate drops
- Node goes offline
```

---

## 🔒 SECURITY BEST PRACTICES

### 1. Secure Your Wallet
```bash
# Generate secure mining address
./nusa-node --generate-address

# Backup private key (CRITICAL!)
echo "YOUR_PRIVATE_KEY" > ~/nusa_mining_key.txt
chmod 600 ~/nusa_mining_key.txt

# Store backup offline (USB, paper wallet)
```

### 2. Firewall Configuration
```bash
# Allow only necessary ports
sudo ufw allow 8545/tcp  # RPC
sudo ufw allow 30303/tcp # P2P
sudo ufw allow 30303/udp # P2P discovery
sudo ufw enable
```

### 3. DDoS Protection
```bash
# Use Cloudflare Tunnel for RPC
cloudflared tunnel create nusa-miner
cloudflared tunnel route dns nusa-miner miner.yourdomain.com

# Rate limiting
sudo iptables -A INPUT -p tcp --dport 8545 -m limit --limit 100/s -j ACCEPT
```

---

## 💰 WITHDRAWAL & SELLING

### 1. Move NUSA from Miner to Exchange
```bash
# Check balance
curl http://localhost:8545/balance/your_address

# Send to exchange
./nusa-node send \
  --from your_mining_address \
  --to exchange_deposit_address \
  --amount 100

# Recommended exchanges (soon):
- Binance
- Coinbase
- KuCoin
- Uniswap (DEX)
```

### 2. Tax Considerations
**Mining rewards are taxable income!**
- **US:** Ordinary income at fair market value when received
- **EU:** Subject to VAT and income tax
- **Indonesia:** 0.1% final tax on crypto transactions

**Keep records:**
- Date & time of each block mined
- NUSA price at time of mining
- Total mined value in local currency
- Sale transactions for capital gains

---

## 🌐 JOIN THE COMMUNITY

### Official Channels
- **Discord:** https://discord.gg/nusachain
- **Telegram:** https://t.me/nusaminers
- **Reddit:** https://reddit.com/r/nusachain
- **Twitter:** https://twitter.com/nusachain

### Mining Leaderboard
Check your rank: https://explorer.nusa.network/miners

Top miners get:
- 🥇 #1: 10% bonus on rewards
- 🥈 #2-10: 5% bonus
- 🏆 #11-100: Special NFT badge

---

## 🎯 ROADMAP

### Phase 1: Launch (Q1 2026) ✅
- Solo mining working
- Basic pool support
- 4 leading zeros difficulty

### Phase 2: Optimization (Q2 2026)
- GPU mining support (optional)
- Advanced pool features
- Mining apps (Android/iOS)

### Phase 3: Decentralization (Q3 2026)
- 10,000+ miners target
- Geographic distribution
- ASIC resistance evaluation

### Phase 4: Ecosystem (Q4 2026+)
- Merged mining with other chains
- Cloud mining contracts
- Mining derivatives (futures)

---

## ❓ FAQ

**Q: Do I need expensive hardware?**
A: No! Even a laptop can mine. More hashpower = more blocks, but everyone can participate.

**Q: Can I mine on VPS/Cloud?**
A: Yes! AWS, DigitalOcean, etc. But watch costs - may not be profitable.

**Q: Is it better to solo mine or join pool?**
A: Pool if you want steady income. Solo if you like gambling (higher variance).

**Q: How much electricity does mining use?**
A: ~100W for typical CPU. At $0.12/kWh = $0.012/hour = $8.64/month

**Q: When will mining end?**
A: At height 836,000 when the 19M cap is reached (~3.2 years @120s design / ~116 days @12s code default; batch 26 correction). Then validators earn transaction fees only.

**Q: Can I mine multiple coins simultaneously?**
A: Yes! NUSA uses different algorithm, no conflict with Bitcoin/Ethereum mining.

---

## 🚀 START MINING NOW!

```bash
# One-command mining
curl -sSL https://get.nusa.network/mine.sh | bash

# Follow prompts:
# 1. Enter your address (or generate new)
# 2. Choose solo or pool
# 3. Start mining!
```

**First 1,000 miners get bonus:**
- 🎁 2x rewards for first month
- 🎖️ "Genesis Miner" NFT badge
- 💎 Priority access to validator slots

**Happy Mining! ⛏️💎**

---

**Made with ❤️ by NUSA Chain Community**

Support: mining@nusa.network  
Docs: https://docs.nusa.network/mining
