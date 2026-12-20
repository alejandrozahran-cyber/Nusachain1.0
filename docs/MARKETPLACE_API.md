# NUSA Chain - NFT Marketplace API Documentation

## Overview
Full-featured NFT marketplace with buying, selling, auctions, royalties, and fee distribution.

## Base URL
```
http://localhost:8545
```

---

## Features

✅ **Mint NFTs** - Create unique digital assets  
✅ **List for Sale** - Fixed-price listings  
✅ **Buy NFTs** - Instant purchase with automatic fee distribution  
✅ **Auctions** - Time-based bidding system  
✅ **Royalties** - Automatic creator royalties (5-10%)  
✅ **Marketplace Fee** - 2.5% platform fee  
✅ **Collections** - Organize NFTs by collection  

---

## Marketplace Endpoints

### 1. Mint NFT
Create a new NFT in the marketplace.

**Endpoint:** `POST /marketplace/mint`

**Request Body:**
```json
{
  "collection": "CoolArts",
  "name": "Genesis #1",
  "description": "First NFT in collection",
  "image_uri": "ipfs://QmXyz123",
  "creator": "nusa1alice",
  "royalty_percentage": 0.1
}
```

**Response:**
```json
{
  "success": true,
  "token_id": "nft_CoolArts_1767612633",
  "collection": "CoolArts",
  "name": "Genesis #1",
  "message": "NFT minted successfully in marketplace"
}
```

**Notes:**
- `royalty_percentage` is decimal (0.1 = 10%)
- `token_id` is auto-generated with timestamp

---

### 2. List NFT for Sale
List an NFT for fixed-price sale.

**Endpoint:** `POST /marketplace/list`

**Request Body:**
```json
{
  "nft_id": "nft_CoolArts_1767612633",
  "seller": "nusa1alice",
  "price": 1000,
  "currency": "NUSA"
}
```

**Response:**
```json
{
  "success": true,
  "nft_id": "nft_CoolArts_1767612633",
  "price": "1000",
  "currency": "NUSA",
  "message": "NFT listed successfully"
}
```

**Validation:**
- Seller must own the NFT
- Price must be positive

---

### 3. Buy NFT
Purchase an NFT from a listing.

**Endpoint:** `POST /marketplace/buy`

**Request Body:**
```json
{
  "nft_id": "nft_CoolArts_1767612633",
  "buyer": "nusa1bob",
  "payment": 1000
}
```

**Response:**
```json
{
  "success": true,
  "nft_id": "nft_CoolArts_1767612633",
  "buyer": "nusa1bob",
  "seller": "nusa1alice",
  "price": "1000",
  "breakdown": {
    "seller_receives": "875",
    "royalty_to_creator": "100",
    "marketplace_fee": "25"
  },
  "message": "NFT purchased successfully"
}
```

**Fee Distribution:**
- **Seller:** 87.5% (875 NUSA)
- **Creator Royalty:** 10% (100 NUSA)
- **Marketplace Fee:** 2.5% (25 NUSA)

---

### 4. Get All Listings
Retrieve all active NFT listings.

**Endpoint:** `GET /marketplace/listings`

**Response:**
```json
{
  "listings": [
    {
      "nft_id": "nft_CoolArts_1767612633",
      "seller": "nusa1alice",
      "price": "1000",
      "currency": "NUSA"
    }
  ],
  "count": 1
}
```

---

### 5. Create Auction
Start a time-based auction for an NFT.

**Endpoint:** `POST /marketplace/auction/create`

**Request Body:**
```json
{
  "nft_id": "nft_RareArt_1767612809",
  "seller": "nusa1charlie",
  "starting_bid": 5000,
  "duration": 86400
}
```

**Response:**
```json
{
  "success": true,
  "nft_id": "nft_RareArt_1767612809",
  "starting_bid": "5000",
  "duration": 86400,
  "message": "Auction created successfully"
}
```

**Notes:**
- `duration` is in seconds (86400 = 24 hours)
- Seller must own the NFT

---

### 6. Place Bid
Bid on an active auction.

**Endpoint:** `POST /marketplace/auction/bid`

**Request Body:**
```json
{
  "nft_id": "nft_RareArt_1767612809",
  "bidder": "nusa1bob",
  "bid_amount": 6000
}
```

**Response:**
```json
{
  "success": true,
  "nft_id": "nft_RareArt_1767612809",
  "bidder": "nusa1bob",
  "bid_amount": "6000",
  "previous_bid": "5000",
  "previous_bidder": "",
  "message": "Bid placed successfully"
}
```

**Validation:**
- Bid must be higher than current bid
- Auction must be active
- Previous bidder is automatically refunded

---

### 7. End Auction
End an auction and transfer NFT to winner.

**Endpoint:** `POST /marketplace/auction/end/:nft_id`

**Example:**
```bash
curl -X POST http://localhost:8545/marketplace/auction/end/nft_RareArt_1767612809
```

**Response:**
```json
{
  "success": true,
  "nft_id": "nft_RareArt_1767612809",
  "winner": "nusa1bob",
  "winning_bid": "6000",
  "message": "Auction ended successfully"
}
```

**Notes:**
- NFT is automatically transferred to winner
- Auction must have at least one bid

---

### 8. Get All Auctions
Retrieve all active auctions.

**Endpoint:** `GET /marketplace/auctions`

**Response:**
```json
{
  "auctions": [
    {
      "nft_id": "nft_RareArt_1767612809",
      "seller": "nusa1charlie",
      "current_bid": "6000",
      "highest_bidder": "nusa1bob",
      "end_time": 86400
    }
  ],
  "count": 1
}
```

---

### 9. Get NFT Details
Get detailed information about a specific NFT.

**Endpoint:** `GET /marketplace/nft/:nft_id`

**Example:**
```bash
curl http://localhost:8545/marketplace/nft/nft_CoolArts_1767612633
```

**Response:**
```json
{
  "token_id": "nft_CoolArts_1767612633",
  "collection": "CoolArts",
  "name": "Genesis #1",
  "description": "First NFT in collection",
  "image_uri": "ipfs://QmXyz123",
  "owner": "nusa1bob",
  "creator": "nusa1alice",
  "royalty_percentage": 0.1,
  "attributes": {}
}
```

---

## Fee Structure

### Fixed-Price Sales
```
Sale Price: 1000 NUSA

Breakdown:
├─ Seller Receives:    875 NUSA (87.5%)
├─ Creator Royalty:    100 NUSA (10%)
└─ Marketplace Fee:     25 NUSA (2.5%)
```

### Auctions
Same fee structure as fixed-price sales, applied to winning bid.

---

## Use Cases

### 🎨 **Digital Art Marketplace**
```bash
# Artist mints artwork
POST /marketplace/mint
{
  "collection": "ModernArt",
  "name": "Abstract #42",
  "creator": "nusa1artist",
  "royalty_percentage": 0.15  # 15% royalty
}

# List for sale
POST /marketplace/list
{
  "price": 5000,
  "currency": "NUSA"
}

# Collector buys
POST /marketplace/buy
{
  "buyer": "nusa1collector",
  "payment": 5000
}
```

### 🎮 **Gaming Items**
```bash
# Game mints rare sword
POST /marketplace/mint
{
  "collection": "GameItems",
  "name": "Legendary Sword",
  "royalty_percentage": 0.05  # 5% royalty
}

# Create auction
POST /marketplace/auction/create
{
  "starting_bid": 10000,
  "duration": 86400  # 24 hours
}

# Players bid
POST /marketplace/auction/bid
{
  "bidder": "nusa1player1",
  "bid_amount": 12000
}
```

### 🏠 **Real Estate NFTs**
```bash
# Mint property NFT
POST /marketplace/mint
{
  "collection": "RealEstate",
  "name": "Villa #123",
  "description": "Luxury villa in Bali",
  "royalty_percentage": 0.03  # 3% royalty
}
```

---

## Testing

Run the comprehensive test suite:
```bash
./test-marketplace.sh
```

This tests:
1. NFT minting
2. Listing for sale
3. Buying with fee distribution
4. Ownership transfer
5. Auction creation
6. Bidding system
7. Auction ending
8. Multiple collections

---

## Integration Examples

### JavaScript
```javascript
// Mint NFT
const mintResponse = await fetch('http://localhost:8545/marketplace/mint', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({
    collection: 'MyCollection',
    name: 'My NFT #1',
    description: 'My first NFT',
    image_uri: 'ipfs://Qm...',
    creator: 'nusa1alice',
    royalty_percentage: 0.1
  })
});

const { token_id } = await mintResponse.json();

// List for sale
await fetch('http://localhost:8545/marketplace/list', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({
    nft_id: token_id,
    seller: 'nusa1alice',
    price: 1000,
    currency: 'NUSA'
  })
});

// Get all listings
const listings = await fetch('http://localhost:8545/marketplace/listings');
console.log(await listings.json());
```

### Python
```python
import requests

# Mint NFT
response = requests.post('http://localhost:8545/marketplace/mint', json={
    'collection': 'PythonNFTs',
    'name': 'Python NFT #1',
    'description': 'Created with Python',
    'image_uri': 'ipfs://Qm...',
    'creator': 'nusa1python',
    'royalty_percentage': 0.1
})

token_id = response.json()['token_id']

# Create auction
requests.post('http://localhost:8545/marketplace/auction/create', json={
    'nft_id': token_id,
    'seller': 'nusa1python',
    'starting_bid': 5000,
    'duration': 86400
})

# Get auctions
auctions = requests.get('http://localhost:8545/marketplace/auctions')
print(auctions.json())
```

---

## Architecture

```
┌──────────────────────────────────────────────┐
│         NFT Marketplace System               │
├──────────────────────────────────────────────┤
│                                              │
│  ┌─────────────┐     ┌─────────────┐        │
│  │   NFTs      │     │  Listings   │        │
│  │  HashMap    │     │  HashMap    │        │
│  └─────────────┘     └─────────────┘        │
│         │                    │               │
│         └─────────┬──────────┘               │
│                   │                          │
│         ┌─────────▼──────────┐               │
│         │    Auctions        │               │
│         │    HashMap         │               │
│         └─────────┬──────────┘               │
│                   │                          │
│         ┌─────────▼──────────┐               │
│         │  Fee Distribution  │               │
│         │  - Seller: 87.5%   │               │
│         │  - Royalty: 10%    │               │
│         │  - Platform: 2.5%  │               │
│         └────────────────────┘               │
│                                              │
└──────────────────────────────────────────────┘
```

---

## Advanced Features

### Royalty System
- Creators earn % on every resale
- Configurable per NFT (5-15% typical)
- Automatic distribution

### Fee Distribution
- Marketplace fee: 2.5%
- Creator royalty: Configurable
- Seller: Remainder
- All automatic!

### Auction System
- Time-based bidding
- Automatic refunds for outbid
- Winner determination
- Ownership transfer

---

## Status

⚠️ **Pre-mainnet** — implemented and unit-tested, but no live network or external audit yet (see `../README.md`).

Implemented features:
- ✅ Minting
- ✅ Listing
- ✅ Buying
- ✅ Auctions
- ✅ Bidding
- ✅ Fee distribution
- ✅ Ownership transfer

**Next Steps:**
- [ ] Collection verification
- [ ] Trending NFTs algorithm
- [ ] Floor price tracking
- [ ] Volume statistics
- [ ] User profiles

---

**Built for the NUSA Chain ecosystem** 🚀
