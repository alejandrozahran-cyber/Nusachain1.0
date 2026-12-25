use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::sync::RwLock;

use crate::core::state::WorldState;

/// Native ZRAX account collecting the 2.5% marketplace fee.
pub const MARKETPLACE_FEE_ACCOUNT: &str = "system:marketplace:fees";
/// Native ZRAX account holding escrowed auction bids. At any time its
/// balance should cover the sum of `current_bid` over active auctions
/// that have a highest bidder.
pub const MARKETPLACE_ESCROW_ACCOUNT: &str = "system:marketplace:escrow";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NFTItem {
    pub token_id: String,
    pub collection: String,
    pub name: String,
    pub description: String,
    pub image_uri: String,
    pub owner: String,
    pub creator: String,
    pub royalty_percentage: f64,
    pub attributes: HashMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MarketplaceListing {
    pub nft_id: String,
    pub seller: String,
    pub price: u128,
    pub currency: String,
    pub active: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuctionItem {
    pub nft_id: String,
    pub seller: String,
    pub starting_bid: u128,
    pub current_bid: u128,
    pub highest_bidder: String,
    pub end_time: u128,
    pub active: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MintNFTRequest {
    pub collection: String,
    pub name: String,
    pub description: String,
    pub image_uri: String,
    pub creator: String,
    pub royalty_percentage: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListNFTRequest {
    pub nft_id: String,
    pub seller: String,
    pub price: u128,
    pub currency: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BuyNFTRequest {
    pub nft_id: String,
    pub buyer: String,
    pub payment: u128,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateAuctionRequest {
    pub nft_id: String,
    pub seller: String,
    pub starting_bid: u128,
    pub duration: u128,
}

/// Auction duration bounds (batch 55): at least a minute so a
/// bid can land, at most 30 days so an NFT + escrowed bid can
/// never be locked effectively forever by a huge duration.
pub const MIN_AUCTION_DURATION_SECS: u128 = 60;
pub const MAX_AUCTION_DURATION_SECS: u128 = 30 * 24 * 60 * 60;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CancelMarketplaceRequest {
    pub nft_id: String,
    pub seller: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlaceBidRequest {
    pub nft_id: String,
    pub bidder: String,
    pub bid_amount: u128,
}

/// NFT marketplace with real native-ZRAX balance effects (phase 2).
///
/// All amounts are ZRAX base units (1 ZRAX = 1_000_000_000_000).
/// Money movement goes through `WorldState::transfer_balance`, which is
/// atomic per transfer (Postgres transaction / in-memory lock) and
/// checks funds. Multi-leg operations (buy = seller leg + fee leg,
/// bid = escrow leg + refund leg, end auction = seller leg + fee leg)
/// are NOT one atomic unit at the WorldState layer: each operation
/// holds the relevant marketplace locks across its legs, validates
/// everything it can before moving money, and rolls back earlier legs
/// if a later leg fails. Residual risk: if a rollback transfer itself
/// fails (e.g. database outage mid-operation) or the process crashes
/// between a balance transfer and the coordinator persisting the next
/// module snapshot, balances and marketplace state can diverge and
/// need manual reconciliation against the fee/escrow accounts. The
/// locks make divergence impossible from concurrent marketplace calls
/// alone.
///
/// Lock ordering (never acquire in a different order):
/// `listings` -> `auctions` -> `nfts` -> `collections`.
pub struct NFTMarketplace {
    state: Arc<WorldState>,
    nfts: Arc<RwLock<HashMap<String, NFTItem>>>,
    listings: Arc<RwLock<HashMap<String, MarketplaceListing>>>,
    auctions: Arc<RwLock<HashMap<String, AuctionItem>>>,
    collections: Arc<RwLock<HashMap<String, String>>>,
    /// Fee rate as f64 bits in an atomic so restore() can replace it through &self.
    marketplace_fee_bits: Arc<AtomicU64>,
    /// Monotonic counter making minted token_ids unique even within
    /// the same second (previously `nft_{collection}_{timestamp}`
    /// collided and silently overwrote the earlier NFT).
    mint_counter: Arc<AtomicU64>,
}

impl Clone for NFTMarketplace {
    fn clone(&self) -> Self {
        Self {
            state: self.state.clone(),
            nfts: self.nfts.clone(),
            listings: self.listings.clone(),
            auctions: self.auctions.clone(),
            collections: self.collections.clone(),
            marketplace_fee_bits: self.marketplace_fee_bits.clone(),
            mint_counter: self.mint_counter.clone(),
        }
    }
}

// ---------------------------------------------------------------------------
// Snapshot format v1 (all u128 values are decimal strings so values above
// u64::MAX survive serde_json, whose Number type cannot hold them):
//
// {
//   "v": 1,
//   "marketplace_fee": 0.025,
//   "mint_counter": 123,
//   "nfts":        { "<token_id>": {collection, name, description,
//                      image_uri, owner, creator, royalty_percentage,
//                      attributes}, ... },
//   "listings":    { "<nft_id>": {seller, price: "<u128>", currency,
//                      active}, ... },
//   "auctions":    { "<nft_id>": {seller, starting_bid: "<u128>",
//                      current_bid: "<u128>", highest_bidder,
//                      end_time: "<u128>", active}, ... },
//   "collections": { "<name>": "<value>", ... }
// }
//
// NOTE: a snapshot does NOT include native balances. Batch 65:
// restore() checks escrow-vs-ledger coverage and rejects a snapshot
// whose active auctions' highest bids exceed the escrow account's
// actual balance (phantom bids), leaving live state untouched.
// Coordinator restores module state against the same accounts
// (balances final or already rolled back), so this is consistent in
// normal operation.
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize, Deserialize)]
struct MarketplaceSnapshotV1 {
    v: u32,
    marketplace_fee: f64,
    #[serde(default)]
    mint_counter: u64,
    #[serde(default)]
    nfts: HashMap<String, NftSnapshotV1>,
    #[serde(default)]
    listings: HashMap<String, ListingSnapshotV1>,
    #[serde(default)]
    auctions: HashMap<String, AuctionSnapshotV1>,
    #[serde(default)]
    collections: HashMap<String, String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct NftSnapshotV1 {
    collection: String,
    name: String,
    description: String,
    image_uri: String,
    owner: String,
    creator: String,
    royalty_percentage: f64,
    #[serde(default)]
    attributes: HashMap<String, String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct ListingSnapshotV1 {
    seller: String,
    price: String,
    currency: String,
    active: bool,
}

#[derive(Debug, Serialize, Deserialize)]
struct AuctionSnapshotV1 {
    seller: String,
    starting_bid: String,
    current_bid: String,
    highest_bidder: String,
    end_time: String,
    active: bool,
}

fn parse_u128(s: &str, what: &str) -> Result<u128, String> {
    s.parse::<u128>()
        .map_err(|_| format!("Invalid {} in snapshot: {:?}", what, s))
}

/// Max creator royalty: 50% (5000 bps). Above that a listing
/// is almost certainly a mistake or a trap for buyers.
pub const MAX_ROYALTY_BPS: u32 = 5_000;

pub fn royalty_bps(royalty_percentage: f64) -> Result<u32, String> {
    if !royalty_percentage.is_finite() || royalty_percentage < 0.0 {
        return Err(format!(
            "Invalid royalty_percentage {}: expected decimal 0.0..=0.5 (0.1 = 10%)",
            royalty_percentage
        ));
    }
    let bps = (royalty_percentage * 10_000.0).round();
    if bps > MAX_ROYALTY_BPS as f64 {
        return Err(format!(
            "Invalid royalty_percentage {}: exceeds max 0.5 (50%)",
            royalty_percentage
        ));
    }
    Ok(bps as u32)
}

impl NFTMarketplace {
    pub fn new(state: Arc<WorldState>) -> Self {
        Self {
            state,
            nfts: Arc::new(RwLock::new(HashMap::new())),
            listings: Arc::new(RwLock::new(HashMap::new())),
            auctions: Arc::new(RwLock::new(HashMap::new())),
            collections: Arc::new(RwLock::new(HashMap::new())),
            marketplace_fee_bits: Arc::new(AtomicU64::new(0.025f64.to_bits())), // 2.5%
            mint_counter: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Marketplace fee for `amount`, floored. Integer math for the
    /// standard 2.5% (exact at any magnitude, unlike f64); falls back
    /// to the configured f64 rate if a restored snapshot changed it.
    fn marketplace_fee(&self) -> f64 {
        f64::from_bits(self.marketplace_fee_bits.load(Ordering::SeqCst))
    }

    fn fee_amount(&self, amount: u128) -> u128 {
        // Batch 42: integer bps for every rate, not only the
        // standard 2.5% (250 bps, identical result). The old
        // f64 fallback for a restored nonstandard fee lost
        // precision above 2^53 base units; bps conversion
        // (rounded, like royalty) is exact at any magnitude.
        // Restore already validates 0 <= fee < 1 finite; a
        // somehow-invalid rate fails closed to the full amount
        // being treated as fee, which the royalty+fee>price
        // guard then rejects instead of undercharging.
        let rate = self.marketplace_fee();
        if !rate.is_finite() || rate < 0.0 || rate >= 1.0 {
            return amount;
        }
        let bps = (rate * 10_000.0).round() as u128;
        (amount / 10_000) * bps + (amount % 10_000) * bps / 10_000
    }

    /// Batch 31: creator royalty in base units. Docs promise
    /// `royalty_percentage` decimal (0.1 = 10%) and a
    /// `royalty_to_creator` breakdown, but it was never paid.
    /// Converted to bps once (rounded) then integer math, so
    /// every validator computes the identical amount. Invalid
    /// percentages (non-finite, negative, >50%) are rejected
    /// at mint; a restored snapshot carrying one fails the
    /// sale closed instead of paying a nonsense royalty.
    fn royalty_amount(price: u128, royalty_percentage: f64) -> Result<u128, String> {
        let bps = royalty_bps(royalty_percentage)?;
        Ok((price / 10_000) * bps as u128 + (price % 10_000) * bps as u128 / 10_000)
    }

    /// transfer_balance, skipping zero legs (avoids nonce bumps and
    /// creating empty system accounts for free listings/bids).
    async fn transfer(&self, from: &str, to: &str, amount: u128) -> Result<(), String> {
        if amount == 0 {
            return Ok(());
        }
        self.state
            .transfer_balance(from, to, amount)
            .await
            .map(|_| ())
    }

    /// Serialize ALL marketplace state as a versioned JSON value. The
    /// coordinator persists this (module_state table) and feeds it back
    /// to `restore()` on startup.
    pub async fn snapshot(&self) -> serde_json::Value {
        let listings = self.listings.read().await;
        let auctions = self.auctions.read().await;
        let nfts = self.nfts.read().await;
        let collections = self.collections.read().await;

        let snap = MarketplaceSnapshotV1 {
            v: 1,
            marketplace_fee: self.marketplace_fee(),
            // Read after taking the nfts lock: mint increments the
            // counter before inserting, so any NFT visible here has
            // its counter value already included.
            mint_counter: self.mint_counter.load(Ordering::SeqCst),
            nfts: nfts
                .iter()
                .map(|(id, nft)| {
                    (
                        id.clone(),
                        NftSnapshotV1 {
                            collection: nft.collection.clone(),
                            name: nft.name.clone(),
                            description: nft.description.clone(),
                            image_uri: nft.image_uri.clone(),
                            owner: nft.owner.clone(),
                            creator: nft.creator.clone(),
                            royalty_percentage: nft.royalty_percentage,
                            attributes: nft.attributes.clone(),
                        },
                    )
                })
                .collect(),
            listings: listings
                .iter()
                .map(|(id, listing)| {
                    (
                        id.clone(),
                        ListingSnapshotV1 {
                            seller: listing.seller.clone(),
                            price: listing.price.to_string(),
                            currency: listing.currency.clone(),
                            active: listing.active,
                        },
                    )
                })
                .collect(),
            auctions: auctions
                .iter()
                .map(|(id, auction)| {
                    (
                        id.clone(),
                        AuctionSnapshotV1 {
                            seller: auction.seller.clone(),
                            starting_bid: auction.starting_bid.to_string(),
                            current_bid: auction.current_bid.to_string(),
                            highest_bidder: auction.highest_bidder.clone(),
                            end_time: auction.end_time.to_string(),
                            active: auction.active,
                        },
                    )
                })
                .collect(),
            collections: collections.clone(),
        };

        serde_json::to_value(snap).unwrap_or_else(|_| {
            json!({"v": 1, "marketplace_fee": self.marketplace_fee(),
                   "mint_counter": 0, "nfts": {}, "listings": {},
                   "auctions": {}, "collections": {}})
        })
    }

    /// Replace ALL marketplace state with a snapshot previously
    /// produced by `snapshot()`. Intended to be called once at startup
    /// before serving traffic. A malformed snapshot leaves current
    /// state untouched.
    pub async fn restore(&self, v: serde_json::Value) -> Result<(), String> {
        let snap: MarketplaceSnapshotV1 = serde_json::from_value(v)
            .map_err(|e| format!("Invalid marketplace snapshot: {}", e))?;
        if snap.v != 1 {
            return Err(format!(
                "Unsupported marketplace snapshot version: {}",
                snap.v
            ));
        }
        if !snap.marketplace_fee.is_finite()
            || snap.marketplace_fee < 0.0
            || snap.marketplace_fee >= 1.0
        {
            return Err(format!(
                "Invalid marketplace_fee in snapshot: {}",
                snap.marketplace_fee
            ));
        }

        // Parse/validate everything before touching live state.
        let mut new_nfts: HashMap<String, NFTItem> = HashMap::new();
        for (id, nft) in snap.nfts {
            new_nfts.insert(
                id.clone(),
                NFTItem {
                    token_id: id,
                    collection: nft.collection,
                    name: nft.name,
                    description: nft.description,
                    image_uri: nft.image_uri,
                    owner: nft.owner,
                    creator: nft.creator,
                    royalty_percentage: nft.royalty_percentage,
                    attributes: nft.attributes,
                },
            );
        }
        let mut new_listings: HashMap<String, MarketplaceListing> = HashMap::new();
        for (id, listing) in snap.listings {
            new_listings.insert(
                id.clone(),
                MarketplaceListing {
                    nft_id: id,
                    seller: listing.seller,
                    price: parse_u128(&listing.price, "listing price")?,
                    currency: listing.currency,
                    active: listing.active,
                },
            );
        }
        let mut new_auctions: HashMap<String, AuctionItem> = HashMap::new();
        for (id, auction) in snap.auctions {
            new_auctions.insert(
                id.clone(),
                AuctionItem {
                    nft_id: id,
                    seller: auction.seller,
                    starting_bid: parse_u128(&auction.starting_bid, "auction starting_bid")?,
                    current_bid: parse_u128(&auction.current_bid, "auction current_bid")?,
                    highest_bidder: auction.highest_bidder,
                    end_time: parse_u128(&auction.end_time, "auction end_time")?,
                    active: auction.active,
                },
            );
        }

        // Batch 59 restore invariants, validated before any
        // live state changes: active listing/auction must
        // reference an existing NFT owned by the seller
        // (otherwise buy/end settle against a phantom or
        // someone else's NFT), never both at once, royalty
        // in bounds, auction bid state coherent.
        for nft in new_nfts.values() {
            royalty_bps(nft.royalty_percentage)
                .map_err(|e| format!("marketplace snapshot nft {}: {}", nft.token_id, e))?;
        }
        for listing in new_listings.values() {
            if listing.active {
                let nft = new_nfts.get(&listing.nft_id).ok_or_else(|| {
                    format!(
                        "marketplace snapshot active listing for unknown nft {}",
                        listing.nft_id
                    )
                })?;
                if nft.owner != listing.seller {
                    return Err(format!(
                        "marketplace snapshot listing seller {} does not own {}",
                        listing.seller, listing.nft_id
                    ));
                }
                if listing.price == 0 || !listing.currency.eq_ignore_ascii_case("ZRAX") {
                    return Err(format!(
                        "marketplace snapshot active listing {} has invalid price/currency",
                        listing.nft_id
                    ));
                }
                if new_auctions
                    .get(&listing.nft_id)
                    .map(|a| a.active)
                    .unwrap_or(false)
                {
                    return Err(format!(
                        "marketplace snapshot nft {} has both active listing and auction",
                        listing.nft_id
                    ));
                }
            }
        }
        for auction in new_auctions.values() {
            if auction.active {
                let nft = new_nfts.get(&auction.nft_id).ok_or_else(|| {
                    format!(
                        "marketplace snapshot active auction for unknown nft {}",
                        auction.nft_id
                    )
                })?;
                if nft.owner != auction.seller {
                    return Err(format!(
                        "marketplace snapshot auction seller {} does not own {}",
                        auction.seller, auction.nft_id
                    ));
                }
                // Batch 65: create_auction requires starting_bid
                // > 0; a zero-start active auction with a bidder
                // would settle the NFT for 0 at end_auction.
                if auction.starting_bid == 0
                    || auction.current_bid < auction.starting_bid
                    || auction.highest_bidder == auction.seller
                    || (auction.highest_bidder.is_empty()
                        && auction.current_bid != auction.starting_bid)
                {
                    return Err(format!(
                        "marketplace snapshot auction {} has incoherent bid state",
                        auction.nft_id
                    ));
                }
            }
        }
        // Batch 65 escrow-vs-ledger coverage, checked here in
        // the public restore() before live state is touched.
        // Every production restore path (boot load_module_states,
        // speculative rollback, state-sync import via the same
        // hook) has native account balances final or already
        // rolled back, as batch 64 established; there is no
        // internal marketplace restore path with a different
        // order, so no restore_inner split is needed. The only
        // escrow obligation is the sum of current_bid over
        // ACTIVE auctions with a highest bidder: place_bid
        // escrows the full bid and refunds the outbid bidder, so
        // escrow holds exactly that sum (stray transfers in only
        // raise it — no rounding anywhere, amounts are exact).
        // Listings escrow nothing (buyer pays at buy time) and
        // royalty/fee are carved out of the winning bid at
        // settlement, not owed on top of it. Inactive auctions
        // are settled/cancelled history with no obligation.
        let mut escrow_obligation: u128 = 0;
        for auction in new_auctions.values() {
            if auction.active && !auction.highest_bidder.is_empty() {
                escrow_obligation = escrow_obligation
                    .checked_add(auction.current_bid)
                    .ok_or("marketplace snapshot escrow obligation overflow")?;
            }
        }
        if escrow_obligation > 0 {
            let escrow_balance = self
                .state
                .try_get_balance(MARKETPLACE_ESCROW_ACCOUNT)
                .await
                .map_err(|e| format!("marketplace snapshot escrow unavailable: {}", e))?
                .unwrap_or(0);
            if escrow_balance < escrow_obligation {
                return Err(format!(
                    "marketplace snapshot active auction bids {} exceed escrow {} balance {} (phantom bids rejected)",
                    escrow_obligation, MARKETPLACE_ESCROW_ACCOUNT, escrow_balance
                ));
            }
        }
        // Mint counter must stay ahead of every restored
        // token id suffix, or the next mint collides.
        let max_seq = new_nfts
            .keys()
            .filter_map(|id| id.rsplit('_').next().and_then(|n| n.parse::<u64>().ok()))
            .max()
            .map(|n| n + 1)
            .unwrap_or(0);
        let mint_counter = snap.mint_counter.max(max_seq);

        let mut listings = self.listings.write().await;
        let mut auctions = self.auctions.write().await;
        let mut nfts = self.nfts.write().await;
        let mut collections = self.collections.write().await;
        *nfts = new_nfts;
        *listings = new_listings;
        *auctions = new_auctions;
        *collections = snap.collections;
        self.marketplace_fee_bits
            .store(snap.marketplace_fee.to_bits(), Ordering::SeqCst);
        self.mint_counter.store(mint_counter, Ordering::SeqCst);
        Ok(())
    }

    /// Mint NFT in marketplace
    pub async fn mint_marketplace_nft(
        &self,
        req: MintNFTRequest,
    ) -> Result<serde_json::Value, String> {
        royalty_bps(req.royalty_percentage)?;
        let seq = self.mint_counter.fetch_add(1, Ordering::SeqCst);
        // Phase 4: deterministic id from the persisted mint counter
        // only (was collection+wall-clock+seq, which differed per
        // node and broke replication of later list/buy ops).
        let token_id = format!("nft_{}_{}", req.collection, seq);

        let nft = NFTItem {
            token_id: token_id.clone(),
            collection: req.collection.clone(),
            name: req.name.clone(),
            description: req.description,
            image_uri: req.image_uri,
            owner: req.creator.clone(),
            creator: req.creator,
            royalty_percentage: req.royalty_percentage,
            attributes: HashMap::new(),
        };

        let mut nfts = self.nfts.write().await;
        if nfts.contains_key(&token_id) {
            return Err(format!("NFT already exists: {}", token_id));
        }
        nfts.insert(token_id.clone(), nft);

        Ok(json!({
            "success": true,
            "token_id": token_id,
            "collection": req.collection,
            "name": req.name,
            "message": "NFT minted successfully in marketplace"
        }))
    }

    /// List NFT for sale. Seller must actually own the NFT, and the NFT
    /// must not be in an active auction (double-sale prevention).
    pub async fn list_nft(&self, req: ListNFTRequest) -> Result<serde_json::Value, String> {
        let mut listings = self.listings.write().await;
        let auctions = self.auctions.read().await;
        let nfts = self.nfts.read().await;

        let nft = nfts
            .get(&req.nft_id)
            .ok_or_else(|| format!("NFT not found: {}", req.nft_id))?;
        if nft.owner != req.seller {
            return Err("Not the owner of this NFT".to_string());
        }
        if auctions.get(&req.nft_id).map(|a| a.active).unwrap_or(false) {
            return Err("NFT is in an active auction".to_string());
        }
        // Batch 31: settlement is native ZRAX only. A listing
        // priced in another currency used to be accepted and
        // then settled in ZRAX anyway (currency ignored) —
        // reject it at list time instead of mispricing.
        if !req.currency.eq_ignore_ascii_case("ZRAX") {
            return Err(format!(
                "Unsupported listing currency {}: marketplace settles in native ZRAX only",
                req.currency
            ));
        }
        if req.price == 0 {
            return Err("Listing price must be positive".to_string());
        }

        listings.insert(
            req.nft_id.clone(),
            MarketplaceListing {
                nft_id: req.nft_id.clone(),
                seller: req.seller,
                price: req.price,
                currency: req.currency.clone(),
                active: true,
            },
        );

        Ok(json!({
            "success": true,
            "nft_id": req.nft_id,
            "price": req.price.to_string(),
            "currency": req.currency,
            "message": "NFT listed successfully"
        }))
    }

    /// Buy NFT from listing, paying in native ZRAX base units.
    ///
    /// The buyer actually pays: `price - fee` to the seller and the
    /// 2.5% fee to `system:marketplace:fees`. `req.payment` is the
    /// buyer's declared payment and must be >= price (excess is NOT
    /// charged — exactly `price` leaves the buyer's account). If the
    /// buyer cannot cover `price`, nothing changes: no balances move,
    /// the listing stays active, ownership stays with the seller.
    /// Batch 31: creator royalty (`royalty_percentage`, max
    /// 50%) is deducted from seller proceeds and paid to the
    /// creator; currency must be ZRAX; self-buy (wash) is
    /// rejected.
    pub async fn buy_nft(&self, req: BuyNFTRequest) -> Result<serde_json::Value, String> {
        let mut listings = self.listings.write().await;
        let auctions = self.auctions.read().await;
        let mut nfts = self.nfts.write().await;

        let listing = listings
            .get(&req.nft_id)
            .ok_or_else(|| format!("Listing not found: {}", req.nft_id))?;
        if !listing.active {
            return Err("Listing is not active".to_string());
        }
        if req.payment < listing.price {
            return Err(format!("Insufficient payment. Required: {}", listing.price));
        }
        if auctions.get(&req.nft_id).map(|a| a.active).unwrap_or(false) {
            // Escrowed bids exist for this NFT; selling it here would
            // strand them. End/cancel the auction first.
            return Err("NFT is in an active auction".to_string());
        }
        if !listing.currency.eq_ignore_ascii_case("ZRAX") {
            return Err(format!(
                "Unsupported listing currency {}: marketplace settles in native ZRAX only",
                listing.currency
            ));
        }
        let seller = listing.seller.clone();
        let price = listing.price;
        // Batch 31: wash-trading guard — buying your own
        // listing only manufactures fake sale history.
        if req.buyer == seller {
            return Err("Buyer cannot buy their own listing (wash trade)".to_string());
        }

        let nft = nfts
            .get(&req.nft_id)
            .ok_or_else(|| "NFT not found".to_string())?;
        if nft.owner != seller {
            return Err("Seller no longer owns this NFT".to_string());
        }

        // Fast-path funds check so the common insufficient-balance case
        // fails before any leg moves. transfer_balance re-checks
        // atomically, so a race here cannot overdraw.
        let buyer_balance = self.state.try_get_balance(&req.buyer).await?.unwrap_or(0);
        if buyer_balance < price {
            return Err(format!(
                "Insufficient balance: has {}, needs {}",
                buyer_balance, price
            ));
        }

        let fee = self.fee_amount(price);
        // Batch 31: creator royalty actually paid, carved out
        // of the seller proceeds (buyer still pays exactly
        // `price` total). Creator == seller on a primary sale
        // simply receives it as part of their proceeds.
        let creator = nft.creator.clone();
        let royalty = Self::royalty_amount(price, nft.royalty_percentage)?;
        if royalty + fee > price {
            return Err("Royalty + marketplace fee exceed price".to_string());
        }
        let seller_amount = price - fee - royalty;

        // Leg 1: buyer -> seller. Leg 2: buyer -> creator
        // royalty. Leg 3: buyer -> fees. Any later-leg failure
        // rolls earlier legs back so the buyer is made whole
        // and the listing/NFT remain untouched. (Per-op
        // savepoint in replicated execution also rolls the
        // whole op back; these rollbacks cover local calls.)
        self.transfer(&req.buyer, &seller, seller_amount).await?;
        if let Err(e) = self.transfer(&req.buyer, &creator, royalty).await {
            let _ = self.transfer(&seller, &req.buyer, seller_amount).await;
            return Err(format!(
                "Royalty transfer failed, purchase rolled back: {}",
                e
            ));
        }
        if let Err(e) = self
            .transfer(&req.buyer, MARKETPLACE_FEE_ACCOUNT, fee)
            .await
        {
            let _ = self.transfer(&creator, &req.buyer, royalty).await;
            if let Err(rollback_err) = self.transfer(&seller, &req.buyer, seller_amount).await {
                // Residual risk (see struct docs): seller holds
                // seller_amount, NFT/listing unchanged. Needs manual
                // reconciliation.
                return Err(format!(
                    "Fee transfer failed ({}) and rollback to buyer also failed ({}); \
                     seller {} holds {} base units for uncompleted sale of {}",
                    e, rollback_err, seller, seller_amount, req.nft_id
                ));
            }
            return Err(format!("Fee transfer failed, purchase rolled back: {}", e));
        }

        // Payment settled — now mutate marketplace state.
        if let Some(listing) = listings.get_mut(&req.nft_id) {
            listing.active = false;
        }
        if let Some(nft) = nfts.get_mut(&req.nft_id) {
            nft.owner = req.buyer.clone();
        }

        Ok(json!({
            "success": true,
            "nft_id": req.nft_id,
            "buyer": req.buyer,
            "seller": seller,
            "price": price.to_string(),
            "breakdown": {
                "seller_receives": seller_amount.to_string(),
                "royalty_to_creator": royalty.to_string(),
                "creator": creator,
                "marketplace_fee": fee.to_string(),
                "fee_account": MARKETPLACE_FEE_ACCOUNT
            },
            "message": "NFT purchased successfully"
        }))
    }

    /// Create auction. Seller must own the NFT; an NFT with an active
    /// listing or active auction cannot be auctioned (re-creating an
    /// auction would orphan the escrowed highest bid).
    pub async fn create_auction(
        &self,
        req: CreateAuctionRequest,
    ) -> Result<serde_json::Value, String> {
        let listings = self.listings.read().await;
        let mut auctions = self.auctions.write().await;
        let nfts = self.nfts.read().await;

        let nft = nfts
            .get(&req.nft_id)
            .ok_or_else(|| format!("NFT not found: {}", req.nft_id))?;
        if nft.owner != req.seller {
            return Err("Not the owner of this NFT".to_string());
        }
        if listings.get(&req.nft_id).map(|l| l.active).unwrap_or(false) {
            return Err("NFT has an active listing".to_string());
        }
        if auctions.get(&req.nft_id).map(|a| a.active).unwrap_or(false) {
            return Err("NFT already has an active auction".to_string());
        }

        if req.starting_bid == 0 {
            return Err("Starting bid must be positive".to_string());
        }
        if req.duration < MIN_AUCTION_DURATION_SECS || req.duration > MAX_AUCTION_DURATION_SECS {
            return Err(format!(
                "Auction duration must be between {} and {} seconds",
                MIN_AUCTION_DURATION_SECS, MAX_AUCTION_DURATION_SECS
            ));
        }
        let now = crate::core::module_log::deterministic_now_secs().max(0) as u128;
        let end_time = now
            .checked_add(req.duration)
            .ok_or("Auction end time overflow")?;

        auctions.insert(
            req.nft_id.clone(),
            AuctionItem {
                nft_id: req.nft_id.clone(),
                seller: req.seller,
                starting_bid: req.starting_bid,
                current_bid: req.starting_bid,
                highest_bidder: String::new(),
                end_time,
                active: true,
            },
        );

        Ok(json!({
            "success": true,
            "nft_id": req.nft_id,
            "starting_bid": req.starting_bid.to_string(),
            "duration": req.duration,
            "end_time": end_time,
            "message": "Auction created successfully"
        }))
    }

    /// Place bid on auction. The bid is escrowed in native ZRAX:
    /// bidder -> `system:marketplace:escrow` for the full bid amount,
    /// then the previous highest bidder is refunded from escrow. If
    /// escrowing fails (insufficient balance) nothing changes. If the
    /// refund fails, the new bid is rolled back out of escrow and the
    /// auction keeps the previous highest bid.
    pub async fn place_bid(&self, req: PlaceBidRequest) -> Result<serde_json::Value, String> {
        let mut auctions = self.auctions.write().await;

        let auction = auctions
            .get(&req.nft_id)
            .ok_or_else(|| format!("Auction not found: {}", req.nft_id))?;
        if !auction.active {
            return Err("Auction has ended".to_string());
        }
        let now = crate::core::module_log::deterministic_now_secs().max(0) as u128;
        if now >= auction.end_time {
            return Err("Auction duration has expired".to_string());
        }
        if req.bid_amount <= auction.current_bid {
            return Err(format!(
                "Bid must be higher than current bid: {}",
                auction.current_bid
            ));
        }
        // Batch 31: seller bidding on own auction inflates the
        // price with escrowed self-bids (shill bidding).
        if req.bidder == auction.seller {
            return Err("Seller cannot bid on their own auction".to_string());
        }
        let previous_bidder = auction.highest_bidder.clone();
        let previous_bid = auction.current_bid;
        let has_previous = !previous_bidder.is_empty();

        // Leg 1: escrow the new bid. Fails cleanly on insufficient funds.
        self.transfer(&req.bidder, MARKETPLACE_ESCROW_ACCOUNT, req.bid_amount)
            .await?;

        // Leg 2: refund the outbid bidder from escrow. Escrow holds
        // previous_bid + bid_amount at this point, so this only fails
        // if escrow was drained outside the marketplace or the
        // snapshot was restored against unfunded accounts.
        if has_previous {
            if let Err(e) = self
                .transfer(MARKETPLACE_ESCROW_ACCOUNT, &previous_bidder, previous_bid)
                .await
            {
                if let Err(rollback_err) = self
                    .transfer(MARKETPLACE_ESCROW_ACCOUNT, &req.bidder, req.bid_amount)
                    .await
                {
                    // Residual risk: both bids sit in escrow, auction
                    // still shows the previous highest bid. Manual
                    // reconciliation required.
                    return Err(format!(
                        "Refund of previous bidder failed ({}) and rollback of new bid \
                         also failed ({}); {} base units from {} remain in escrow for {}",
                        e, rollback_err, req.bid_amount, req.bidder, req.nft_id
                    ));
                }
                return Err(format!(
                    "Refund of previous bidder failed, bid rolled back: {}",
                    e
                ));
            }
        }

        let auction = auctions.get_mut(&req.nft_id).unwrap();
        auction.current_bid = req.bid_amount;
        auction.highest_bidder = req.bidder.clone();

        Ok(json!({
            "success": true,
            "nft_id": req.nft_id,
            "bidder": req.bidder,
            "bid_amount": req.bid_amount.to_string(),
            "previous_bid": previous_bid.to_string(),
            "previous_bidder": previous_bidder,
            "refunded_previous": has_previous,
            "escrow_account": MARKETPLACE_ESCROW_ACCOUNT,
            "message": "Bid placed successfully"
        }))
    }

    /// End auction once `now >= end_time`, authorized only for the auction
    /// seller or winning bidder.
    pub async fn end_auction(
        &self,
        nft_id: String,
        caller: Option<&str>,
    ) -> Result<serde_json::Value, String> {
        let mut listings = self.listings.write().await;
        let mut auctions = self.auctions.write().await;
        let mut nfts = self.nfts.write().await;

        let auction = auctions
            .get(&nft_id)
            .ok_or_else(|| format!("Auction not found: {}", nft_id))?;
        if !auction.active {
            return Err("Auction already ended".to_string());
        }
        let now = crate::core::module_log::deterministic_now_secs().max(0) as u128;
        if now < auction.end_time {
            return Err(format!(
                "Auction has not ended yet (ends at {}, now {})",
                auction.end_time, now
            ));
        }
        let seller = auction.seller.clone();
        let winner = auction.highest_bidder.clone();
        let winning_bid = auction.current_bid;
        match caller.map(str::trim).filter(|s| !s.is_empty()) {
            Some(c) if c == seller || (!winner.is_empty() && c == winner) => {}
            Some(c) => {
                return Err(format!(
                    "403: caller {} is not the auction seller or winner",
                    c
                ));
            }
            None => {
                return Err("403: caller (seller or winner) required to end auction".to_string());
            }
        }

        if winner.is_empty() {
            auctions.get_mut(&nft_id).unwrap().active = false;
            return Ok(json!({
                "success": true,
                "nft_id": nft_id,
                "winner": null,
                "winning_bid": "0",
                "message": "Auction ended with no bids"
            }));
        }

        // Verify deliverability before paying anyone.
        let nft = nfts
            .get(&nft_id)
            .ok_or_else(|| "NFT not found".to_string())?;
        if nft.owner != seller {
            return Err("Seller no longer owns this NFT; escrowed bid not released".to_string());
        }

        let fee = self.fee_amount(winning_bid);
        // Batch 31: creator royalty paid from escrow too,
        // carved out of seller proceeds like a direct sale.
        let creator = nft.creator.clone();
        let royalty = Self::royalty_amount(winning_bid, nft.royalty_percentage)?;
        if royalty + fee > winning_bid {
            return Err("Royalty + marketplace fee exceed winning bid".to_string());
        }
        let seller_amount = winning_bid - fee - royalty;

        // Leg 1: escrow -> seller. Leg 2: escrow -> creator.
        // Leg 3: escrow -> fees, with rollback of earlier legs
        // on failure. Auction/NFT mutate only after all settle.
        self.transfer(MARKETPLACE_ESCROW_ACCOUNT, &seller, seller_amount)
            .await
            .map_err(|e| format!("Escrow payout to seller failed, auction unchanged: {}", e))?;
        if let Err(e) = self
            .transfer(MARKETPLACE_ESCROW_ACCOUNT, &creator, royalty)
            .await
        {
            let _ = self
                .transfer(&seller, MARKETPLACE_ESCROW_ACCOUNT, seller_amount)
                .await;
            return Err(format!(
                "Royalty payout from escrow failed, payout rolled back: {}",
                e
            ));
        }
        if let Err(e) = self
            .transfer(MARKETPLACE_ESCROW_ACCOUNT, MARKETPLACE_FEE_ACCOUNT, fee)
            .await
        {
            let _ = self
                .transfer(&creator, MARKETPLACE_ESCROW_ACCOUNT, royalty)
                .await;
            if let Err(rollback_err) = self
                .transfer(&seller, MARKETPLACE_ESCROW_ACCOUNT, seller_amount)
                .await
            {
                return Err(format!(
                    "Fee transfer from escrow failed ({}) and rollback also failed ({}); \
                     seller {} holds {} base units, auction for {} still active",
                    e, rollback_err, seller, seller_amount, nft_id
                ));
            }
            return Err(format!(
                "Fee transfer from escrow failed, payout rolled back: {}",
                e
            ));
        }

        auctions.get_mut(&nft_id).unwrap().active = false;
        // A listing for the same NFT (only possible via restored
        // state, since create_auction rejects active listings) must
        // not survive the ownership change.
        if let Some(listing) = listings.get_mut(&nft_id) {
            listing.active = false;
        }
        if let Some(nft) = nfts.get_mut(&nft_id) {
            nft.owner = winner.clone();
        }

        Ok(json!({
            "success": true,
            "nft_id": nft_id,
            "winner": winner,
            "seller": seller,
            "winning_bid": winning_bid.to_string(),
            "breakdown": {
                "seller_receives": seller_amount.to_string(),
                "royalty_to_creator": royalty.to_string(),
                "creator": creator,
                "marketplace_fee": fee.to_string(),
                "fee_account": MARKETPLACE_FEE_ACCOUNT,
                "escrow_account": MARKETPLACE_ESCROW_ACCOUNT
            },
            "message": "Auction ended successfully"
        }))
    }

    /// Cancel an active listing (batch 55). Seller only; the
    /// NFT stays with the seller and can be re-listed/auctioned.
    pub async fn cancel_listing(
        &self,
        req: CancelMarketplaceRequest,
    ) -> Result<serde_json::Value, String> {
        let mut listings = self.listings.write().await;
        let auctions = self.auctions.read().await;
        let listing = listings
            .get(&req.nft_id)
            .ok_or_else(|| format!("Listing not found: {}", req.nft_id))?;
        if !listing.active {
            return Err("Listing is not active".to_string());
        }
        if listing.seller != req.seller {
            return Err("403: only the seller can cancel this listing".to_string());
        }
        if auctions.get(&req.nft_id).map(|a| a.active).unwrap_or(false) {
            return Err("NFT is in an active auction".to_string());
        }
        listings.get_mut(&req.nft_id).unwrap().active = false;
        Ok(json!({
            "success": true,
            "nft_id": req.nft_id,
            "seller": req.seller,
            "message": "Listing cancelled"
        }))
    }

    /// Cancel an active auction (batch 55). Seller only.
    /// With no bids it can be cancelled any time. With a
    /// highest bid it can only be cancelled BEFORE end_time,
    /// and the escrowed bid is refunded to the bidder first;
    /// after end_time the winner is entitled to settlement
    /// via end_auction, so cancelling then is rejected.
    pub async fn cancel_auction(
        &self,
        req: CancelMarketplaceRequest,
    ) -> Result<serde_json::Value, String> {
        let mut auctions = self.auctions.write().await;
        let auction = auctions
            .get(&req.nft_id)
            .ok_or_else(|| format!("Auction not found: {}", req.nft_id))?;
        if !auction.active {
            return Err("Auction is not active".to_string());
        }
        if auction.seller != req.seller {
            return Err("403: only the seller can cancel this auction".to_string());
        }
        let bidder = auction.highest_bidder.clone();
        let bid = auction.current_bid;
        if !bidder.is_empty() {
            let now = crate::core::module_log::deterministic_now_secs().max(0) as u128;
            if now >= auction.end_time {
                return Err("Auction has ended with bids; settle via end_auction".to_string());
            }
            // Refund escrow before deactivating; on failure the
            // auction is unchanged and the bid stays escrowed.
            self.transfer(MARKETPLACE_ESCROW_ACCOUNT, &bidder, bid)
                .await
                .map_err(|e| format!("Bid refund failed, auction unchanged: {}", e))?;
        }
        auctions.get_mut(&req.nft_id).unwrap().active = false;
        Ok(json!({
            "success": true,
            "nft_id": req.nft_id,
            "seller": req.seller,
            "refunded_bidder": if bidder.is_empty() { serde_json::Value::Null } else { json!(bidder) },
            "refunded_amount": if bidder.is_empty() { "0".to_string() } else { bid.to_string() },
            "message": "Auction cancelled"
        }))
    }

    /// Get all active listings
    pub async fn get_listings(&self) -> Result<serde_json::Value, String> {
        let listings = self.listings.read().await;

        let active_listings: Vec<serde_json::Value> = listings
            .iter()
            .filter(|(_, listing)| listing.active)
            .map(|(_, listing)| {
                json!({
                    "nft_id": listing.nft_id,
                    "seller": listing.seller,
                    "price": listing.price.to_string(),
                    "currency": listing.currency
                })
            })
            .collect();

        Ok(json!({
            "listings": active_listings,
            "count": active_listings.len()
        }))
    }

    /// Get all active auctions
    pub async fn get_auctions(&self) -> Result<serde_json::Value, String> {
        let auctions = self.auctions.read().await;

        let active_auctions: Vec<serde_json::Value> = auctions
            .iter()
            .filter(|(_, auction)| auction.active)
            .map(|(_, auction)| {
                json!({
                    "nft_id": auction.nft_id,
                    "seller": auction.seller,
                    "current_bid": auction.current_bid.to_string(),
                    "highest_bidder": auction.highest_bidder,
                    "end_time": auction.end_time
                })
            })
            .collect();

        Ok(json!({
            "auctions": active_auctions,
            "count": active_auctions.len()
        }))
    }

    /// Get NFT details
    pub async fn get_nft(&self, nft_id: String) -> Result<serde_json::Value, String> {
        let nfts = self.nfts.read().await;

        let nft = nfts
            .get(&nft_id)
            .ok_or_else(|| format!("NFT not found: {}", nft_id))?;

        Ok(json!({
            "token_id": nft.token_id,
            "collection": nft.collection,
            "name": nft.name,
            "description": nft.description,
            "image_uri": nft.image_uri,
            "owner": nft.owner,
            "creator": nft.creator,
            "royalty_percentage": nft.royalty_percentage,
            "attributes": nft.attributes
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ZRAX: u128 = 1_000_000_000_000;

    async fn setup() -> (Arc<WorldState>, NFTMarketplace, String) {
        let state = Arc::new(WorldState::new_in_memory());
        let market = NFTMarketplace::new(state.clone());
        let minted = market
            .mint_marketplace_nft(MintNFTRequest {
                collection: "art".into(),
                name: "Piece".into(),
                description: "desc".into(),
                image_uri: "ipfs://x".into(),
                creator: "seller".into(),
                royalty_percentage: 0.05,
            })
            .await
            .unwrap();
        let nft_id = minted["token_id"].as_str().unwrap().to_string();
        (state, market, nft_id)
    }

    async fn balance(state: &WorldState, addr: &str) -> u128 {
        state.get_balance(addr).await.unwrap_or(0)
    }

    #[tokio::test]
    async fn batch31_royalty_paid_currency_and_wash_guards() {
        let state = Arc::new(WorldState::new_in_memory());
        let market = NFTMarketplace::new(state.clone());
        // Invalid royalty rejected at mint.
        for bad in [-0.1, 0.51, f64::NAN, f64::INFINITY] {
            assert!(market
                .mint_marketplace_nft(MintNFTRequest {
                    collection: "art".into(),
                    name: "Bad".into(),
                    description: "d".into(),
                    image_uri: "ipfs://x".into(),
                    creator: "creator".into(),
                    royalty_percentage: bad,
                })
                .await
                .is_err());
        }
        let minted = market
            .mint_marketplace_nft(MintNFTRequest {
                collection: "art".into(),
                name: "Piece".into(),
                description: "d".into(),
                image_uri: "ipfs://x".into(),
                creator: "creator".into(),
                royalty_percentage: 0.10,
            })
            .await
            .unwrap();
        let nft_id = minted["token_id"].as_str().unwrap().to_string();
        // Creator transfers ownership to seller via a primary
        // sale at 1 ZRAX, then seller relists at 10 ZRAX.
        state.set_balance("seller", 20 * ZRAX).await;
        state.set_balance("buyer", 20 * ZRAX).await;
        market
            .list_nft(ListNFTRequest {
                nft_id: nft_id.clone(),
                seller: "creator".into(),
                price: ZRAX,
                currency: "USD".into(),
            })
            .await
            .unwrap_err(); // currency ignored no more
        market
            .list_nft(ListNFTRequest {
                nft_id: nft_id.clone(),
                seller: "creator".into(),
                price: ZRAX,
                currency: "ZRAX".into(),
            })
            .await
            .unwrap();
        // Wash: creator cannot buy own listing.
        assert!(market
            .buy_nft(BuyNFTRequest {
                nft_id: nft_id.clone(),
                buyer: "creator".into(),
                payment: ZRAX,
            })
            .await
            .is_err());
        market
            .buy_nft(BuyNFTRequest {
                nft_id: nft_id.clone(),
                buyer: "seller".into(),
                payment: ZRAX,
            })
            .await
            .unwrap();
        let creator_after_primary = balance(&state, "creator").await;
        market
            .list_nft(ListNFTRequest {
                nft_id: nft_id.clone(),
                seller: "seller".into(),
                price: 10 * ZRAX,
                currency: "zrax".into(),
            })
            .await
            .unwrap();
        let res = market
            .buy_nft(BuyNFTRequest {
                nft_id: nft_id.clone(),
                buyer: "buyer".into(),
                payment: 10 * ZRAX,
            })
            .await
            .unwrap();
        // 10% royalty = 1 ZRAX to creator, 2.5% fee, seller rest.
        assert_eq!(
            res["breakdown"]["royalty_to_creator"],
            json!(ZRAX.to_string())
        );
        assert_eq!(
            balance(&state, "creator").await,
            creator_after_primary + ZRAX
        );
        assert_eq!(balance(&state, "buyer").await, 10 * ZRAX);
        assert_eq!(
            balance(&state, "seller").await,
            19 * ZRAX + 10 * ZRAX - ZRAX - ZRAX / 4
        );
    }

    #[test]
    fn batch31_royalty_bps_bounds() {
        assert_eq!(royalty_bps(0.0).unwrap(), 0);
        assert_eq!(royalty_bps(0.1).unwrap(), 1000);
        assert_eq!(royalty_bps(0.5).unwrap(), 5000);
        assert!(royalty_bps(0.5001).is_err());
        assert!(royalty_bps(-0.01).is_err());
    }

    #[tokio::test]
    async fn buy_nft_moves_real_balances() {
        let (state, market, nft_id) = setup().await;
        state.set_balance("buyer", 10 * ZRAX).await;
        state.set_balance("seller", 1 * ZRAX).await;
        market
            .list_nft(ListNFTRequest {
                nft_id: nft_id.clone(),
                seller: "seller".into(),
                price: 4 * ZRAX,
                currency: "ZRAX".into(),
            })
            .await
            .unwrap();

        // Declared payment above price: exactly price is charged.
        let res = market
            .buy_nft(BuyNFTRequest {
                nft_id: nft_id.clone(),
                buyer: "buyer".into(),
                payment: 5 * ZRAX,
            })
            .await
            .unwrap();
        assert_eq!(res["breakdown"]["marketplace_fee"], json!("100000000000")); // 2.5% of 4 ZRAX
        assert_eq!(balance(&state, "buyer").await, 6 * ZRAX);
        assert_eq!(
            balance(&state, "seller").await,
            1 * ZRAX + 4 * ZRAX - ZRAX / 10
        );
        assert_eq!(balance(&state, MARKETPLACE_FEE_ACCOUNT).await, ZRAX / 10);
        assert_eq!(
            market.get_nft(nft_id.clone()).await.unwrap()["owner"],
            json!("buyer")
        );
        assert_eq!(market.get_listings().await.unwrap()["count"], json!(0));
        // Listing is inactive: second buy fails, no further movement.
        assert!(market
            .buy_nft(BuyNFTRequest {
                nft_id,
                buyer: "buyer".into(),
                payment: 4 * ZRAX,
            })
            .await
            .is_err());
        assert_eq!(balance(&state, "buyer").await, 6 * ZRAX);
    }

    #[tokio::test]
    async fn buy_nft_insufficient_funds_changes_nothing() {
        let (state, market, nft_id) = setup().await;
        state.set_balance("buyer", 1 * ZRAX).await; // price is 4 ZRAX
        market
            .list_nft(ListNFTRequest {
                nft_id: nft_id.clone(),
                seller: "seller".into(),
                price: 4 * ZRAX,
                currency: "ZRAX".into(),
            })
            .await
            .unwrap();

        // Declared payment covers the price, actual balance does not.
        assert!(market
            .buy_nft(BuyNFTRequest {
                nft_id: nft_id.clone(),
                buyer: "buyer".into(),
                payment: 4 * ZRAX,
            })
            .await
            .is_err());
        assert_eq!(balance(&state, "buyer").await, 1 * ZRAX);
        assert_eq!(balance(&state, "seller").await, 0);
        assert_eq!(balance(&state, MARKETPLACE_FEE_ACCOUNT).await, 0);
        assert_eq!(
            market.get_nft(nft_id).await.unwrap()["owner"],
            json!("seller")
        );
        assert_eq!(market.get_listings().await.unwrap()["count"], json!(1));
    }

    #[tokio::test]
    async fn list_nft_requires_ownership() {
        let (_state, market, nft_id) = setup().await;
        assert!(market
            .list_nft(ListNFTRequest {
                nft_id,
                seller: "not-the-owner".into(),
                price: ZRAX,
                currency: "ZRAX".into(),
            })
            .await
            .is_err());
    }

    #[tokio::test]
    async fn auction_escrows_refunds_and_pays_out() {
        let (state, market, nft_id) = setup().await;
        state.set_balance("alice", 10 * ZRAX).await;
        state.set_balance("bob", 10 * ZRAX).await;
        market
            .create_auction(CreateAuctionRequest {
                nft_id: nft_id.clone(),
                seller: "seller".into(),
                starting_bid: ZRAX,
                duration: 3600,
            })
            .await
            .unwrap();

        // Alice bids 2 ZRAX: escrowed immediately.
        market
            .place_bid(PlaceBidRequest {
                nft_id: nft_id.clone(),
                bidder: "alice".into(),
                bid_amount: 2 * ZRAX,
            })
            .await
            .unwrap();
        assert_eq!(balance(&state, "alice").await, 8 * ZRAX);
        assert_eq!(balance(&state, MARKETPLACE_ESCROW_ACCOUNT).await, 2 * ZRAX);

        // Bob outbids with 3 ZRAX: alice refunded in full from escrow.
        market
            .place_bid(PlaceBidRequest {
                nft_id: nft_id.clone(),
                bidder: "bob".into(),
                bid_amount: 3 * ZRAX,
            })
            .await
            .unwrap();
        assert_eq!(balance(&state, "alice").await, 10 * ZRAX);
        assert_eq!(balance(&state, "bob").await, 7 * ZRAX);
        assert_eq!(balance(&state, MARKETPLACE_ESCROW_ACCOUNT).await, 3 * ZRAX);

        // A bid the bidder cannot cover fails and changes nothing.
        state.set_balance("carol", 1 * ZRAX).await;
        assert!(market
            .place_bid(PlaceBidRequest {
                nft_id: nft_id.clone(),
                bidder: "carol".into(),
                bid_amount: 4 * ZRAX,
            })
            .await
            .is_err());
        assert_eq!(balance(&state, "carol").await, 1 * ZRAX);
        assert_eq!(balance(&state, MARKETPLACE_ESCROW_ACCOUNT).await, 3 * ZRAX);

        // Fast-forward auction end_time past now, then end as seller:
        // seller gets 3 - 2.5% from escrow, fee to fee account, NFT to bob, escrow drained.
        let mut snap = market.snapshot().await;
        snap["auctions"][&nft_id]["end_time"] = json!("1");
        market.restore(snap).await.unwrap();
        let fee = 3 * ZRAX * 25 / 1000;
        market
            .end_auction(nft_id.clone(), Some("seller"))
            .await
            .unwrap();
        assert_eq!(balance(&state, "seller").await, 3 * ZRAX - fee);
        assert_eq!(balance(&state, MARKETPLACE_FEE_ACCOUNT).await, fee);
        assert_eq!(balance(&state, MARKETPLACE_ESCROW_ACCOUNT).await, 0);
        assert_eq!(market.get_nft(nft_id).await.unwrap()["owner"], json!("bob"));
        assert_eq!(market.get_auctions().await.unwrap()["count"], json!(0));
    }

    #[tokio::test]
    async fn end_auction_with_no_bids_just_deactivates() {
        let (_state, market, nft_id) = setup().await;
        market
            .create_auction(CreateAuctionRequest {
                nft_id: nft_id.clone(),
                seller: "seller".into(),
                starting_bid: ZRAX,
                duration: 3600,
            })
            .await
            .unwrap();
        let mut snap = market.snapshot().await;
        snap["auctions"][&nft_id]["end_time"] = json!("1");
        market.restore(snap).await.unwrap();
        let res = market
            .end_auction(nft_id.clone(), Some("seller"))
            .await
            .unwrap();
        assert_eq!(res["winner"], json!(null));
        assert_eq!(
            market.get_nft(nft_id).await.unwrap()["owner"],
            json!("seller")
        );
        assert_eq!(market.get_auctions().await.unwrap()["count"], json!(0));
    }

    #[tokio::test]
    async fn snapshot_restore_round_trip() {
        let (state, market, nft_id) = setup().await;
        state.set_balance("alice", 10 * ZRAX).await;
        market
            .create_auction(CreateAuctionRequest {
                nft_id: nft_id.clone(),
                seller: "seller".into(),
                starting_bid: ZRAX,
                duration: 3600,
            })
            .await
            .unwrap();
        market
            .place_bid(PlaceBidRequest {
                nft_id: nft_id.clone(),
                bidder: "alice".into(),
                bid_amount: 2 * ZRAX,
            })
            .await
            .unwrap();

        // Second NFT with an active listing, to cover listings too.
        let minted = market
            .mint_marketplace_nft(MintNFTRequest {
                collection: "art".into(),
                name: "Piece 2".into(),
                description: "desc".into(),
                image_uri: "ipfs://y".into(),
                creator: "seller".into(),
                royalty_percentage: 0.0,
            })
            .await
            .unwrap();
        let nft2 = minted["token_id"].as_str().unwrap().to_string();
        assert_ne!(nft_id, nft2);
        market
            .list_nft(ListNFTRequest {
                nft_id: nft2.clone(),
                seller: "seller".into(),
                price: 5 * ZRAX,
                currency: "ZRAX".into(),
            })
            .await
            .unwrap();

        let snap = market.snapshot().await;
        assert_eq!(snap["v"], json!(1));

        // Restore into a fresh marketplace sharing the same WorldState
        // (escrow balance lives there): state must match and the
        // restored auction must still settle.
        let market2 = NFTMarketplace::new(state.clone());
        market2.restore(snap.clone()).await.unwrap();
        assert_eq!(market2.snapshot().await, snap);
        assert_eq!(market2.get_listings().await.unwrap()["count"], json!(1));
        assert_eq!(market2.get_auctions().await.unwrap()["count"], json!(1));

        let mut snap = market2.snapshot().await;
        snap["auctions"][&nft_id]["end_time"] = json!("1");
        market2.restore(snap).await.unwrap();
        market2
            .end_auction(nft_id.clone(), Some("seller"))
            .await
            .unwrap();
        assert_eq!(
            market2.get_nft(nft_id).await.unwrap()["owner"],
            json!("alice")
        );
        assert_eq!(balance(&state, MARKETPLACE_ESCROW_ACCOUNT).await, 0);

        // Bad version rejected, state untouched.
        assert!(market2.restore(json!({"v": 99})).await.is_err());
    }

    #[tokio::test]
    async fn c3_7_auction_time_and_caller_enforcement() {
        let (state, market, nft_id) = setup().await;
        state.set_balance("alice", 10 * ZRAX).await;
        state.set_balance("bob", 10 * ZRAX).await;
        market
            .create_auction(CreateAuctionRequest {
                nft_id: nft_id.clone(),
                seller: "seller".into(),
                starting_bid: ZRAX,
                duration: 3600,
            })
            .await
            .unwrap();
        market
            .place_bid(PlaceBidRequest {
                nft_id: nft_id.clone(),
                bidder: "alice".into(),
                bid_amount: 2 * ZRAX,
            })
            .await
            .unwrap();

        // Cannot close auction before end_time even as seller.
        assert!(market
            .end_auction(nft_id.clone(), Some("seller"))
            .await
            .is_err());

        // Expire the auction: bids are rejected, non-seller/non-winner cannot end,
        // winner (or seller) can end cleanly.
        let mut snap = market.snapshot().await;
        snap["auctions"][&nft_id]["end_time"] = json!("1");
        market.restore(snap).await.unwrap();
        assert!(market
            .place_bid(PlaceBidRequest {
                nft_id: nft_id.clone(),
                bidder: "bob".into(),
                bid_amount: 3 * ZRAX,
            })
            .await
            .is_err());
        assert!(market
            .end_auction(nft_id.clone(), Some("attacker"))
            .await
            .is_err());
        assert!(market.end_auction(nft_id.clone(), None).await.is_err());
        market
            .end_auction(nft_id.clone(), Some("alice"))
            .await
            .unwrap();
        assert_eq!(
            market.get_nft(nft_id).await.unwrap()["owner"],
            json!("alice")
        );
    }

    #[tokio::test]
    async fn batch42_fee_integer_bps_exact_at_any_magnitude() {
        let state = Arc::new(WorldState::new_in_memory());
        let market = NFTMarketplace::new(state);
        // Standard 2.5% unchanged, exact above 2^53.
        let amount: u128 = (1u128 << 100) + 12_345;
        assert_eq!(market.fee_amount(amount), amount / 40);
        // Restored nonstandard 3.33% -> 333 bps integer math,
        // not lossy f64 multiplication.
        market
            .marketplace_fee_bits
            .store(0.0333f64.to_bits(), Ordering::SeqCst);
        assert_eq!(
            market.fee_amount(amount),
            (amount / 10_000) * 333 + (amount % 10_000) * 333 / 10_000
        );
        // Invalid rate fails closed (guard rejects the sale).
        market
            .marketplace_fee_bits
            .store(f64::NAN.to_bits(), Ordering::SeqCst);
        assert_eq!(market.fee_amount(amount), amount);
    }

    #[tokio::test]
    async fn batch55_cancel_listing_auction_and_duration_bounds() {
        let (state, market, nft_id) = setup().await;
        state.set_balance("bidder", 10 * ZRAX).await;
        // Zero price / zero starting bid / duration out of bounds.
        assert!(market
            .list_nft(ListNFTRequest {
                nft_id: nft_id.clone(),
                seller: "seller".into(),
                price: 0,
                currency: "ZRAX".into(),
            })
            .await
            .is_err());
        for bad_duration in [0u128, 59, MAX_AUCTION_DURATION_SECS + 1, u128::MAX] {
            assert!(
                market
                    .create_auction(CreateAuctionRequest {
                        nft_id: nft_id.clone(),
                        seller: "seller".into(),
                        starting_bid: ZRAX,
                        duration: bad_duration,
                    })
                    .await
                    .is_err(),
                "duration {bad_duration} must reject"
            );
        }
        assert!(market
            .create_auction(CreateAuctionRequest {
                nft_id: nft_id.clone(),
                seller: "seller".into(),
                starting_bid: 0,
                duration: 3600,
            })
            .await
            .is_err());
        // List, stranger cannot cancel, seller can; then auction.
        market
            .list_nft(ListNFTRequest {
                nft_id: nft_id.clone(),
                seller: "seller".into(),
                price: 4 * ZRAX,
                currency: "ZRAX".into(),
            })
            .await
            .unwrap();
        assert!(market
            .cancel_listing(CancelMarketplaceRequest {
                nft_id: nft_id.clone(),
                seller: "mallory".into(),
            })
            .await
            .is_err());
        market
            .cancel_listing(CancelMarketplaceRequest {
                nft_id: nft_id.clone(),
                seller: "seller".into(),
            })
            .await
            .unwrap();
        // Auction with a bid: cancel refunds escrow in full.
        market
            .create_auction(CreateAuctionRequest {
                nft_id: nft_id.clone(),
                seller: "seller".into(),
                starting_bid: ZRAX,
                duration: 3600,
            })
            .await
            .unwrap();
        market
            .place_bid(PlaceBidRequest {
                nft_id: nft_id.clone(),
                bidder: "bidder".into(),
                bid_amount: 2 * ZRAX,
            })
            .await
            .unwrap();
        assert_eq!(balance(&state, "bidder").await, 8 * ZRAX);
        assert!(market
            .cancel_auction(CancelMarketplaceRequest {
                nft_id: nft_id.clone(),
                seller: "mallory".into(),
            })
            .await
            .is_err());
        let res = market
            .cancel_auction(CancelMarketplaceRequest {
                nft_id: nft_id.clone(),
                seller: "seller".into(),
            })
            .await
            .unwrap();
        assert_eq!(res["refunded_amount"], json!((2 * ZRAX).to_string()));
        assert_eq!(balance(&state, "bidder").await, 10 * ZRAX);
        assert_eq!(balance(&state, MARKETPLACE_ESCROW_ACCOUNT).await, 0);
        // Double cancel rejected; NFT can be listed again.
        assert!(market
            .cancel_auction(CancelMarketplaceRequest {
                nft_id: nft_id.clone(),
                seller: "seller".into(),
            })
            .await
            .is_err());
        market
            .list_nft(ListNFTRequest {
                nft_id: nft_id.clone(),
                seller: "seller".into(),
                price: ZRAX,
                currency: "ZRAX".into(),
            })
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn batch59_restore_invariants_and_counter_repair() {
        let (_state, market, nft_id) = setup().await;
        market
            .list_nft(ListNFTRequest {
                nft_id: nft_id.clone(),
                seller: "seller".into(),
                price: ZRAX,
                currency: "ZRAX".into(),
            })
            .await
            .unwrap();
        let snap = market.snapshot().await;
        // Listing seller no longer owner.
        let mut bad = snap.clone();
        bad["listings"][&nft_id]["seller"] = serde_json::Value::from("mallory");
        assert!(market.restore(bad).await.is_err());
        assert_eq!(market.snapshot().await, snap, "live state untouched");
        // Active listing + active auction at once.
        let mut bad = snap.clone();
        bad["auctions"][&nft_id] = serde_json::json!({
            "seller": "seller", "starting_bid": "1", "current_bid": "1",
            "highest_bidder": "", "end_time": "9999999999", "active": true
        });
        assert!(market.restore(bad).await.is_err());
        // Counter reset: restore repairs it, next mint is fresh.
        let mut reset = snap.clone();
        reset["mint_counter"] = serde_json::Value::from(0);
        market.restore(reset).await.unwrap();
        let minted = market
            .mint_marketplace_nft(MintNFTRequest {
                collection: "art".into(),
                name: "Second".into(),
                description: "d".into(),
                image_uri: "ipfs://y".into(),
                creator: "seller".into(),
                royalty_percentage: 0.0,
            })
            .await
            .unwrap();
        assert_ne!(minted["token_id"].as_str().unwrap(), nft_id);
    }

    #[tokio::test]
    async fn batch65_restore_rejects_phantom_escrow_bids() {
        let (state, market, nft_id) = setup().await;
        state.set_balance("alice", 10 * ZRAX).await;
        market
            .create_auction(CreateAuctionRequest {
                nft_id: nft_id.clone(),
                seller: "seller".into(),
                starting_bid: ZRAX,
                duration: 3600,
            })
            .await
            .unwrap();
        market
            .place_bid(PlaceBidRequest {
                nft_id: nft_id.clone(),
                bidder: "alice".into(),
                bid_amount: 2 * ZRAX,
            })
            .await
            .unwrap();
        assert_eq!(balance(&state, MARKETPLACE_ESCROW_ACCOUNT).await, 2 * ZRAX);
        let snap = market.snapshot().await;
        // Phantom inflated highest bid above escrow balance.
        let mut bad = snap.clone();
        bad["auctions"][&nft_id]["current_bid"] = json!((3 * ZRAX).to_string());
        let err = market.restore(bad).await.unwrap_err();
        assert!(err.contains("phantom bids"), "unexpected: {err}");
        assert_eq!(market.snapshot().await, snap, "live state untouched");
        // Zero-start active auction would settle for 0.
        let mut bad = snap.clone();
        bad["auctions"][&nft_id]["starting_bid"] = json!("0");
        bad["auctions"][&nft_id]["current_bid"] = json!("0");
        assert!(market.restore(bad).await.is_err());
        assert_eq!(market.snapshot().await, snap);
        // Valid snapshot against a drained escrow is phantom.
        state.set_balance(MARKETPLACE_ESCROW_ACCOUNT, 0).await;
        assert!(market.restore(snap.clone()).await.is_err());
        assert_eq!(market.snapshot().await, snap);
        // Escrow funded again: valid snapshot restores and the
        // auction still settles out of escrow.
        state
            .set_balance(MARKETPLACE_ESCROW_ACCOUNT, 2 * ZRAX)
            .await;
        let mut expired = snap.clone();
        expired["auctions"][&nft_id]["end_time"] = json!("1");
        market.restore(expired).await.unwrap();
        market
            .end_auction(nft_id.clone(), Some("seller"))
            .await
            .unwrap();
        assert_eq!(balance(&state, MARKETPLACE_ESCROW_ACCOUNT).await, 0);
        assert_eq!(
            market.get_nft(nft_id).await.unwrap()["owner"],
            json!("alice")
        );
        // A listing-only snapshot carries no escrow obligation
        // and restores with an empty escrow account.
        let (_s2, market2, nft2) = setup().await;
        market2
            .list_nft(ListNFTRequest {
                nft_id: nft2,
                seller: "seller".into(),
                price: 5 * ZRAX,
                currency: "ZRAX".into(),
            })
            .await
            .unwrap();
        let listing_snap = market2.snapshot().await;
        market2.restore(listing_snap).await.unwrap();
    }
}
