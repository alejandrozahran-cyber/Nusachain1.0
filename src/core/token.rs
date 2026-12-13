use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::RwLock;

pub const DEFAULT_DECIMALS: u8 = 12;
pub const MAX_DECIMALS: u8 = 18;

#[allow(dead_code)]
pub struct ERC20Token {
    name: String,
    symbol: String,
    decimals: u8,
    total_supply: u128,
    balances: Arc<RwLock<HashMap<String, u128>>>,
}

#[allow(dead_code)]
impl ERC20Token {
    pub fn new(name: String, symbol: String, total_supply: u128) -> Self {
        Self::new_with_decimals(name, symbol, total_supply, DEFAULT_DECIMALS)
    }

    pub fn new_with_decimals(
        name: String,
        symbol: String,
        total_supply: u128,
        decimals: u8,
    ) -> Self {
        let mut balances = HashMap::new();
        balances.insert("0x0000000000000000000000000000000000000000".to_string(), total_supply);
        
        ERC20Token {
            name,
            symbol,
            decimals,
            total_supply,
            balances: Arc::new(RwLock::new(balances)),
        }
    }

    pub async fn balance_of(&self, address: &str) -> u128 {
        let balances = self.balances. read().await;
        *balances.get(address).unwrap_or(&0)
    }

    pub async fn transfer(&self, from: &str, to: &str, amount: u128) -> Result<bool, String> {
        let mut balances = self.balances. write().await;
        
        let from_balance = *balances.get(from).unwrap_or(&0);
        if from_balance < amount {
            return Err("Insufficient balance". to_string());
        }
        
        balances.insert(from.to_string(), from_balance - amount);
        let to_balance = *balances. get(to).unwrap_or(&0);
        balances.insert(to.to_string(), to_balance + amount);
        
        Ok(true)
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn symbol(&self) -> &str {
        &self.symbol
    }

    pub fn decimals(&self) -> u8 {
        self.decimals
    }

    pub fn total_supply(&self) -> u128 {
        self.total_supply
    }
}

#[allow(dead_code)]
pub struct ERC721Token {
    name: String,
    symbol: String,
    creator: Option<String>,
    owners: Arc<RwLock<HashMap<u128, String>>>,
}

#[allow(dead_code)]
impl ERC721Token {
    pub fn new(name: String, symbol: String) -> Self {
        Self::new_with_creator(name, symbol, None)
    }

    pub fn new_with_creator(name: String, symbol: String, creator: Option<String>) -> Self {
        ERC721Token {
            name,
            symbol,
            creator,
            owners: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    pub fn creator(&self) -> Option<&str> {
        self.creator.as_deref()
    }

    pub async fn mint(&self, token_id: u128, owner: String) -> Result<bool, String> {
        let mut owners = self.owners.write().await;

        if owners.contains_key(&token_id) {
            return Err("Token already exists".to_string());
        }

        owners.insert(token_id, owner);
        Ok(true)
    }

    pub async fn owner_of(&self, token_id: u128) -> Option<String> {
        let owners = self.owners.read().await;
        owners.get(&token_id).cloned()
    }

    pub async fn transfer(&self, token_id: u128, from: &str, to: String) -> Result<bool, String> {
        let mut owners = self.owners.write().await;

        let current_owner = owners
            .get(&token_id)
            .ok_or_else(|| "Token doesn't exist".to_string())?;
        if current_owner != from {
            return Err(format!(
                "403: caller {} is not the owner ({}) of NFT #{}",
                from, current_owner, token_id
            ));
        }

        owners.insert(token_id, to);
        Ok(true)
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn symbol(&self) -> &str {
        &self.symbol
    }
}
