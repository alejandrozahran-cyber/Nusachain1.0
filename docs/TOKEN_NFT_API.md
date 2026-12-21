# NUSA Chain - Token & NFT API Documentation

## Overview
NUSA Chain supports **ERC-20-like tokens** and **ERC-721-like NFTs** via REST module routes. Mutating routes require signed `v2` `x-nusa-*` requests (actor-bound, replay-protected nonces) and are replicated through the module log; the unsigned `curl`/`fetch` examples below are illustrative payloads only. Pre-mainnet: no live network, public testnet OFF, no external audit yet (see `../README.md`).

## Base URL
```
http://localhost:8545
```

---

## ERC-20 Token Endpoints

### 1. Create ERC-20 Token
Create a new fungible token (like cryptocurrencies, utility tokens, stablecoins).

**Endpoint:** `POST /token/create`

**Request Body:**
```json
{
  "name": "My Token",
  "symbol": "MTK",
  "total_supply": 1000000,
  "token_type": "ERC20"
}
```

**Response:**
```json
{
  "success": true,
  "token_type": "ERC20",
  "token_address": "0xTOKEN_MTK",
  "name": "My Token",
  "symbol": "MTK",
  "total_supply": "1000000",
  "message": "ERC20 token created successfully"
}
```

---

### 2. Get Token Balance
Check balance of any address for a specific token.

**Endpoint:** `GET /token/balance/:token_address/:owner`

**Example:**
```bash
curl http://localhost:8545/token/balance/0xTOKEN_MTK/nusa1alice
```

**Response:**
```json
{
  "token_address": "0xTOKEN_MTK",
  "owner": "nusa1alice",
  "balance": "5000",
  "symbol": "MTK",
  "name": "My Token"
}
```

---

### 3. Transfer Tokens
Send tokens from one address to another.

**Endpoint:** `POST /token/transfer`

**Request Body:**
```json
{
  "token_address": "0xTOKEN_MTK",
  "from": "nusa1alice",
  "to": "nusa1bob",
  "amount": 100
}
```

**Response:**
```json
{
  "success": true,
  "token_address": "0xTOKEN_MTK",
  "from": "nusa1alice",
  "to": "nusa1bob",
  "amount": "100",
  "message": "ERC20 transfer successful"
}
```

---

### 4. List All Tokens
Get list of all ERC-20 tokens on the chain.

**Endpoint:** `GET /token/list`

**Response:**
```json
{
  "tokens": [
    {
      "address": "0xTOKEN_MTK",
      "name": "My Token",
      "symbol": "MTK",
      "total_supply": "1000000"
    },
  ],
  "count": 1
}
```

### 5. Approve / Allowance / TransferFrom (ERC-20-like, batch 14)

`POST /token/approve` — signer must be `owner`; sets/replaces the allowance (approve `0` revokes; amount may exceed balance, `transferFrom` still checks balance). Reserved protocol symbols (`NUSA`/`NUSD`/`WNUSA`/`USDC`/`USDT`/`WETH`) and `system:*`/zero delegators are rejected on the allowance path.

```json
{ "token_address": "0xTOKEN_MTK", "owner": "nusa1alice", "spender": "nusa1bob", "amount": 100 }
```

`GET /token/allowance/{token}/{owner}/{spender}` — read-only allowance query.

`POST /token/transfer-from` — signer must be `spender`; requires allowance >= amount and balance >= amount, decrements the allowance by exactly `amount` (no infinite-allowance or self exemption). Failure changes nothing.

```json
{ "token_address": "0xTOKEN_MTK", "spender": "nusa1bob", "from": "nusa1alice", "to": "nusa1carol", "amount": 40 }
```

Fungible mint/burn after creation is **not** implemented: creator authority is not persisted for ERC-20-like tokens, so mint/burn policy is pending decision (fixed supply until then).

---

## ERC-721 NFT Endpoints

### 1. Create NFT Collection
Create a new NFT collection (like Bored Apes, CryptoPunks).

**Endpoint:** `POST /token/create`

**Request Body:**
```json
{
  "name": "Cool NFTs",
  "symbol": "COOL",
  "total_supply": 0,
  "token_type": "ERC721"
}
```

**Response:**
```json
{
  "success": true,
  "token_type": "ERC721",
  "token_address": "0xNFT_COOL",
  "name": "Cool NFTs",
  "symbol": "COOL",
  "message": "ERC721 (NFT) token created successfully"
}
```

---

### 2. Mint NFT
Create (mint) a new NFT and assign to owner.

**Endpoint:** `POST /nft/mint`

**Request Body:**
```json
{
  "token_address": "0xNFT_COOL",
  "token_id": 1,
  "owner": "nusa1alice"
}
```

**Response:**
```json
{
  "success": true,
  "token_address": "0xNFT_COOL",
  "token_id": 1,
  "owner": "nusa1alice",
  "message": "NFT minted successfully"
}
```

---

### 3. Get NFT Owner
Check who owns a specific NFT.

**Endpoint:** `GET /nft/owner/:token_address/:token_id`

**Example:**
```bash
curl http://localhost:8545/nft/owner/0xNFT_COOL/1
```

**Response:**
```json
{
  "token_address": "0xNFT_COOL",
  "token_id": 1,
  "owner": "nusa1alice"
}
```

---

### 4. Transfer NFT
Send NFT from one address to another.

**Endpoint:** `POST /nft/transfer`

**Request Body:**
```json
{
  "token_address": "0xNFT_COOL",
  "from": "nusa1alice",
  "to": "nusa1bob",
  "token_id": 1
}
```

**Response:**
```json
{
  "success": true,
  "token_address": "0xNFT_COOL",
  "token_id": 1,
  "new_owner": "nusa1bob",
  "message": "NFT transferred successfully"
}
```

---

### 5. Approve / SetApprovalForAll / TransferFrom (ERC-721-like, batch 15)

`POST /nft/approve` — signer is `caller`, who must be the current owner or an operator approved-for-all by the owner. `spender: null` revokes the per-token approval. Approving the current owner is rejected.

```json
{ "token_address": "0xNFT_COOL", "caller": "nusa1alice", "token_id": 1, "spender": "nusa1bob" }
```

`GET /nft/approved/{token}/{token_id}` — read-only per-token approved spender.

`POST /nft/set-approval-for-all` — signer must be `owner`; grants/revokes an operator over all of the owner's tokens in the collection. Self-approval is rejected.

```json
{ "token_address": "0xNFT_COOL", "owner": "nusa1alice", "operator": "nusa1bob", "approved": true }
```

`GET /nft/is-approved-for-all/{token}/{owner}/{operator}` — read-only operator query.

`POST /nft/transfer-from` — signer is `spender`, who must be the owner, the per-token approved spender, or an operator of `from`. Per-token approval is cleared on any successful transfer. Reserved collections and `system:*`/zero delegators are rejected on the approval path.

```json
{ "token_address": "0xNFT_COOL", "spender": "nusa1bob", "from": "nusa1alice", "to": "nusa1carol", "token_id": 1 }
```

### 6. List NFT Collections
Get all NFT collections on the chain.

**Endpoint:** `GET /nft/collections`

**Response:**
```json
{
  "collections": [
    {
      "address": "0xNFT_COOL"
    },
    {
      "address": "0xNFT_NUSANFT"
    }
  ],
  "count": 2
}
```

---

## Use Cases

### 🪙 **ERC-20 Tokens** (Fungible)
- **Cryptocurrencies:** NUSA, Bitcoin-like tokens
- **Stablecoins:** NUSD (pegged to USD)
- **Utility Tokens:** For DeFi, DAOs, Gaming
- **Governance Tokens:** Voting in blockchain governance
- **Reward Tokens:** Mining rewards, staking rewards

### 🎨 **ERC-721 NFTs** (Non-Fungible)
- **Digital Art:** Unique artwork, generative art
- **Gaming Items:** Weapons, skins, characters
- **Real Estate:** Tokenized property ownership
- **Certificates:** Diplomas, licenses, tickets
- **Identity:** Digital IDs, passports
- **Collectibles:** Trading cards, memorabilia

---

## Testing

Run the comprehensive test suite:
```bash
./test-token-nft.sh
```

This will:
1. Create multiple ERC-20 tokens
2. Check balances
3. Create NFT collections
4. Mint NFTs
5. Transfer NFTs
6. Verify ownership changes
7. List all tokens and collections

---

## Web3 Integration

These endpoints work with standard Web3 libraries:

### JavaScript (web3.js)
```javascript
// Create token
await fetch('http://localhost:8545/token/create', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({
    name: 'My Token',
    symbol: 'MTK',
    total_supply: 1000000,
    token_type: 'ERC20'
  })
});

// Mint NFT
await fetch('http://localhost:8545/nft/mint', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({
    token_address: '0xNFT_COOL',
    token_id: 1,
    owner: 'nusa1alice'
  })
});
```

### Python
```python
import requests

# Create token
response = requests.post('http://localhost:8545/token/create', json={
    'name': 'My Token',
    'symbol': 'MTK',
    'total_supply': 1000000,
    'token_type': 'ERC20'
})
print(response.json())

# Get balance
response = requests.get('http://localhost:8545/token/balance/0xTOKEN_MTK/nusa1alice')
print(response.json())
```

---

## Next Steps

✅ **Implemented (pre-mainnet, unit-tested):**
- ERC-20-like creation, transfer, approve/allowance/transferFrom
- ERC-721-like minting, transfer, approve/setApprovalForAll/transferFrom
- NFT marketplace, DEX, lending, GameFi modules (see their API docs)

⏳ **Pending decision / not implemented:**
- Fungible mint/burn authority (creator not persisted for ERC-20-like tokens)
- Public testnet (OFF), external audit, live network

---

## Architecture

```
┌─────────────────────────────────────────────────┐
│           NUSA Chain Token System               │
├─────────────────────────────────────────────────┤
│                                                 │
│  ┌──────────────┐         ┌──────────────┐    │
│  │   ERC-20     │         │   ERC-721    │    │
│  │  (Fungible)  │         │     (NFT)    │    │
│  └──────────────┘         └──────────────┘    │
│         │                        │             │
│         └────────┬───────────────┘             │
│                  │                             │
│         ┌────────▼────────┐                    │
│         │ Token Registry  │                    │
│         │ (replicated     │                    │
│         │  module state + │                    │
│         │  snapshots)     │                    │
│         └────────┬────────┘                    │
│                  │                             │
│         ┌────────▼────────┐                    │
│         │   RPC Server    │                    │
│         │   (Port 8545)   │                    │
│         └────────┬────────┘                    │
│                  │                             │
│         ┌────────▼────────┐                    │
│         │  REST API       │                    │
│         │  Endpoints      │                    │
│         └─────────────────┘                    │
│                                                 │
└─────────────────────────────────────────────────┘
```

**Status:** ⚠️ Pre-mainnet — implemented and unit-tested, but no live network (public testnet OFF) and no external audit yet (see `../README.md`).
