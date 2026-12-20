# NUSA Chain - Token & NFT API Documentation

## Overview
NUSA Chain now supports **ERC-20 tokens** and **ERC-721 NFTs** with full REST API integration!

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
    {
      "address": "0xTOKEN_NUSA",
      "name": "NUSA Token",
      "symbol": "NUSA",
      "total_supply": "1000000000"
    }
  ],
  "count": 2
}
```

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

### 5. List NFT Collections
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

✅ **Completed:**
- ERC-20 Token Creation & Transfer
- ERC-721 NFT Minting & Transfer
- Full REST API Integration

🚀 **Coming Next:**
- NFT Marketplace (buy/sell/auction)
- DEX for token swaps
- Lending/Borrowing protocol
- GameFi integration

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
│         │  (In-Memory)    │                    │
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

**Status:** ⚠️ Pre-mainnet — implemented and unit-tested, but no live network or external audit yet (see `../README.md`).
