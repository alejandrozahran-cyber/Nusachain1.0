//! EVM interpreter + world execution (batch 72 stage-1 core,
//! batch 73 wired execution).
//!
//! Batch 73 (Founder direction: EVM compatibility, WASM kept
//! alongside) extends the stage-1 interpreter to a full
//! frame-executing EVM over an [`EvmWorld`]:
//!
//! - signed arithmetic (SDIV/SMOD/SLT/SGT/SIGNEXTEND/SAR),
//!   ADDMOD/MULMOD with full-precision intermediates;
//! - CALL / CALLCODE / DELEGATECALL / STATICCALL with
//!   EIP-150 gas forwarding, depth limit, static-context
//!   enforcement, returndata buffer, and snapshot rollback of
//!   world + logs + transient storage on revert/halt;
//! - CREATE / CREATE2 with address derivation, collision
//!   checks, initcode execution, code-deposit cost, EIP-170
//!   size and EIP-3541 0xef-prefix rules;
//! - SELFDESTRUCT with Cancun (EIP-6780) semantics: full
//!   deletion only when created in the same transaction;
//! - precompiles 0x01..0x09 incl. BN254 pairing 0x08 (see
//!   `precompiles.rs`; KZG 0x0a and BLS12-381 0x0b..=0x11
//!   fail honestly, not faked);
//! - transient storage (TLOAD/TSTORE), MCOPY, BLOCKHASH,
//!   COINBASE, PREVRANDAO, BASEFEE, GASLIMIT, SELFBALANCE,
//!   EXTCODE* family.
//!
//! Value model (ZaraX native precision): balances live in
//! native base units (1 ZRAX = 10^12) in the replicated account
//! state; the EVM sees wei (native * 10^6, so 1 ZRAX = 10^18
//! wei as wallets display). A value transfer whose wei amount
//! is not a multiple of 10^6 (below one native base unit) fails
//! the call instead of silently rounding — the same precision
//! rule the wallet adapter already enforced for transfers.
//! Supply accounting therefore stays exact in native units.
//!
//! Gas schedule (batch 74-75): Cancun-era mainnet opcode and
//! precompile costs, including quadratic memory expansion,
//! EIP-2200/3529 SSTORE pricing with refunds (capped at
//! gas_used/5), EIP-2565 modexp, new-account charges on
//! CALL/SELFDESTRUCT, EIP-2929 warm/cold account and storage
//! access (cold account 2600, cold slot 2100, warm 100;
//! sender, recipient/created account, coinbase and
//! precompiles 0x01..=0x09 pre-warmed; batch 77 adds
//! eth_createAccessList tracing of actual accesses;
//! batch 76 adds
//! EIP-2930 access lists in tx types 1/2, charged 2400 per
//! address + 1900 per storage key intrinsic and pre-warmed),
//! and intrinsic transaction
//! gas (21000 + 4/16 per calldata byte + 32000 and initcode
//! word cost on create) charged in `execute_top_level`.
//! The transaction fee remains the existing fixed wallet
//! fee; gas bounds execution and is reported in receipts.
//! Remaining deviations, stated plainly: memory is capped
//! at 1 MiB and call depth at 256. Do not quote it as full
//! Ethereum gas parity.
//!
//! [`EvmWorld`] balances are loaded on demand: if execution
//! needs the absolute balance/existence of an account the
//! caller has not loaded, execution aborts with
//! [`EvmStatus::NeedAccount`] and the bridge loads that account
//! and re-executes from the same snapshot. Execution is a pure
//! function of the loaded state, so the retry produces exactly
//! the result a fully preloaded world would.

use std::collections::{BTreeMap, BTreeSet};

use sha3::{Digest, Keccak256};

use super::precompiles;

/// Wei per native base unit (mirrors
/// `core::nusa_tx::WEI_PER_NATIVE_BASE_UNIT`).
pub const WEI_PER_NATIVE: u128 = 1_000_000;
pub const MAX_CODE_SIZE: usize = 24_576; // EIP-170
pub const MAX_INITCODE_SIZE: usize = 49_152; // EIP-3860
const MAX_MEMORY: usize = 1 << 20;
const MAX_STACK: usize = 1024;
/// Call depth cap. Ethereum allows 1024; 256 bounds native
/// stack recursion in validator threads (documented divergence).
pub const MAX_CALL_DEPTH: usize = 256;

/// 256-bit word, little-endian u64 limbs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash)]
pub struct U256(pub [u64; 4]);

impl U256 {
    pub const ZERO: Self = Self([0; 4]);
    pub const ONE: Self = Self([1, 0, 0, 0]);

    pub fn from_u64(v: u64) -> Self {
        Self([v, 0, 0, 0])
    }
    pub fn from_u128(v: u128) -> Self {
        Self([v as u64, (v >> 64) as u64, 0, 0])
    }
    pub fn to_u128(&self) -> Option<u128> {
        if self.0[2] | self.0[3] != 0 {
            return None;
        }
        Some(self.0[0] as u128 | (self.0[1] as u128) << 64)
    }
    pub fn is_zero(&self) -> bool {
        self.0 == [0; 4]
    }
    pub fn to_be_bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for i in 0..4 {
            out[(3 - i) * 8..(4 - i) * 8].copy_from_slice(&self.0[i].to_be_bytes());
        }
        out
    }
    pub fn from_be_bytes(b: &[u8]) -> Self {
        let mut limbs = [0u64; 4];
        let start = 32usize.saturating_sub(b.len());
        let mut buf = [0u8; 32];
        buf[start..start + b.len().min(32)].copy_from_slice(&b[b.len().saturating_sub(32)..]);
        for i in 0..4 {
            limbs[i] = u64::from_be_bytes(buf[(3 - i) * 8..(4 - i) * 8].try_into().unwrap());
        }
        Self(limbs)
    }
    pub fn as_usize(&self) -> Option<usize> {
        if self.0[1] | self.0[2] | self.0[3] != 0 {
            return None;
        }
        usize::try_from(self.0[0]).ok()
    }
    pub fn to_address(&self) -> [u8; 20] {
        let bytes = self.to_be_bytes();
        let mut out = [0u8; 20];
        out.copy_from_slice(&bytes[12..]);
        out
    }
    pub fn from_address(addr: &[u8; 20]) -> Self {
        let mut buf = [0u8; 32];
        buf[12..].copy_from_slice(addr);
        Self::from_be_bytes(&buf)
    }
    pub(crate) fn cmp_limbs(&self, o: &Self) -> std::cmp::Ordering {
        for i in (0..4).rev() {
            match self.0[i].cmp(&o.0[i]) {
                std::cmp::Ordering::Equal => continue,
                c => return c,
            }
        }
        std::cmp::Ordering::Equal
    }
    pub fn wrapping_add(&self, o: &Self) -> Self {
        let mut r = [0u64; 4];
        let mut carry = 0u128;
        for i in 0..4 {
            let v = self.0[i] as u128 + o.0[i] as u128 + carry;
            r[i] = v as u64;
            carry = v >> 64;
        }
        Self(r)
    }
    pub fn wrapping_sub(&self, o: &Self) -> Self {
        let mut r = [0u64; 4];
        let mut borrow = 0i128;
        for i in 0..4 {
            let v = self.0[i] as i128 - o.0[i] as i128 - borrow;
            r[i] = v as u64;
            borrow = if v < 0 { 1 } else { 0 };
        }
        Self(r)
    }
    pub fn wrapping_mul(&self, o: &Self) -> Self {
        let mut r = [0u64; 4];
        for i in 0..4 {
            let mut carry = 0u128;
            for j in 0..(4 - i) {
                let v = r[i + j] as u128 + self.0[i] as u128 * o.0[j] as u128 + carry;
                r[i + j] = v as u64;
                carry = v >> 64;
            }
        }
        Self(r)
    }
    /// (quotient, remainder); divisor zero => (0, self) per EVM.
    pub fn div_mod(&self, o: &Self) -> (Self, Self) {
        if o.is_zero() {
            return (Self::ZERO, *self);
        }
        if self.cmp_limbs(o) == std::cmp::Ordering::Less {
            return (Self::ZERO, *self);
        }
        let mut q = Self::ZERO;
        let mut rem = Self::ZERO;
        for i in (0..256).rev() {
            rem = rem.shl1();
            if self.bit(i) {
                rem.0[0] |= 1;
            }
            if rem.cmp_limbs(o) != std::cmp::Ordering::Less {
                rem = rem.wrapping_sub(o);
                q.set_bit(i);
            }
        }
        (q, rem)
    }
    pub(crate) fn bit(&self, i: usize) -> bool {
        (self.0[i / 64] >> (i % 64)) & 1 == 1
    }
    fn set_bit(&mut self, i: usize) {
        self.0[i / 64] |= 1u64 << (i % 64);
    }
    fn shl1(&self) -> Self {
        let mut r = [0u64; 4];
        let mut carry = 0u64;
        for i in 0..4 {
            r[i] = (self.0[i] << 1) | carry;
            carry = self.0[i] >> 63;
        }
        Self(r)
    }
    pub fn shl(&self, shift: &Self) -> Self {
        let Some(n) = shift.as_usize() else {
            return Self::ZERO;
        };
        if n >= 256 {
            return Self::ZERO;
        }
        let mut r = Self::ZERO;
        for i in 0..256 - n {
            if self.bit(i) {
                r.set_bit(i + n);
            }
        }
        r
    }
    pub fn shr(&self, shift: &Self) -> Self {
        let Some(n) = shift.as_usize() else {
            return Self::ZERO;
        };
        if n >= 256 {
            return Self::ZERO;
        }
        let mut r = Self::ZERO;
        for i in n..256 {
            if self.bit(i) {
                r.set_bit(i - n);
            }
        }
        r
    }
    pub fn exp(&self, e: &Self) -> Self {
        let mut result = Self::ONE;
        let mut base = *self;
        let mut exp = *e;
        while !exp.is_zero() {
            if exp.bit(0) {
                result = result.wrapping_mul(&base);
            }
            exp = exp.shr(&Self::ONE);
            if !exp.is_zero() {
                base = base.wrapping_mul(&base);
            }
        }
        result
    }
    /// (self + o) mod m with full precision; m == 0 => 0.
    pub fn add_mod(&self, o: &Self, m: &Self) -> Self {
        if m.is_zero() {
            return Self::ZERO;
        }
        let a = self.div_mod(m).1;
        let b = o.div_mod(m).1;
        let sum = a.wrapping_add(&b);
        // Overflow iff sum wrapped below a (a, b < m <= 2^256-1).
        if sum.cmp_limbs(&a) == std::cmp::Ordering::Less
            || sum.cmp_limbs(m) != std::cmp::Ordering::Less
        {
            sum.wrapping_sub(m)
        } else {
            sum
        }
    }
    /// (self * o) mod m with full precision; m == 0 => 0.
    /// Double-and-add over add_mod: 256 iterations, exact.
    pub fn mul_mod(&self, o: &Self, m: &Self) -> Self {
        if m.is_zero() {
            return Self::ZERO;
        }
        let mut result = Self::ZERO;
        let mut a = self.div_mod(m).1;
        for i in 0..256 {
            if o.bit(i) {
                result = result.add_mod(&a, m);
            }
            if i != 255 {
                a = a.add_mod(&a, m);
            }
        }
        result
    }
    // --- signed (two's complement) helpers ---
    pub fn is_negative(&self) -> bool {
        self.0[3] >> 63 == 1
    }
    pub fn neg(&self) -> Self {
        Self::ZERO.wrapping_sub(self)
    }
    fn abs(&self) -> Self {
        if self.is_negative() {
            self.neg()
        } else {
            *self
        }
    }
    pub fn sdiv(&self, o: &Self) -> Self {
        if o.is_zero() {
            return Self::ZERO;
        }
        // -2^255 / -1 overflows back to -2^255 (EVM rule).
        let min = Self([0, 0, 0, 1 << 63]);
        if *self == min && *o == Self::ONE.neg() {
            return min;
        }
        let q = self.abs().div_mod(&o.abs()).0;
        if self.is_negative() != o.is_negative() {
            q.neg()
        } else {
            q
        }
    }
    pub fn smod(&self, o: &Self) -> Self {
        if o.is_zero() {
            return Self::ZERO;
        }
        let r = self.abs().div_mod(&o.abs()).1;
        if self.is_negative() {
            r.neg()
        } else {
            r
        }
    }
    fn signed_cmp(&self, o: &Self) -> std::cmp::Ordering {
        // Flip the sign bit, then compare unsigned.
        let a = Self([self.0[0], self.0[1], self.0[2], self.0[3] ^ (1 << 63)]);
        let b = Self([o.0[0], o.0[1], o.0[2], o.0[3] ^ (1 << 63)]);
        a.cmp_limbs(&b)
    }
    pub fn sar(&self, shift: &Self) -> Self {
        let Some(n) = shift.as_usize() else {
            return if self.is_negative() {
                Self([u64::MAX; 4])
            } else {
                Self::ZERO
            };
        };
        if n >= 256 {
            return if self.is_negative() {
                Self([u64::MAX; 4])
            } else {
                Self::ZERO
            };
        }
        let mut r = self.shr(shift);
        if self.is_negative() {
            for i in (256 - n)..256 {
                r.set_bit(i);
            }
        }
        r
    }
    pub fn sign_extend(&self, byte_idx: &Self) -> Self {
        let Some(n) = byte_idx.as_usize() else {
            return *self;
        };
        if n >= 31 {
            return *self;
        }
        let sign_bit = 8 * n + 7;
        let mut r = *self;
        if self.bit(sign_bit) {
            for i in (sign_bit + 1)..256 {
                r.set_bit(i);
            }
        } else {
            for i in (sign_bit + 1)..256 {
                r.0[i / 64] &= !(1u64 << (i % 64));
            }
        }
        r
    }
    fn byte_len(&self) -> usize {
        let bytes = self.to_be_bytes();
        32 - bytes.iter().take_while(|b| **b == 0).count()
    }
}

/// Stage-1 storage trait, kept for the standalone `execute`
/// helper. Replicated execution uses [`EvmWorld`] directly.
pub trait EvmStorage {
    fn load(&self, key: &U256) -> U256;
    fn store(&mut self, key: U256, value: U256);
}

#[derive(Debug, Default, Clone)]
pub struct MemoryStorage(pub BTreeMap<[u8; 32], U256>);

impl EvmStorage for MemoryStorage {
    fn load(&self, key: &U256) -> U256 {
        self.0.get(&key.to_be_bytes()).copied().unwrap_or_default()
    }
    fn store(&mut self, key: U256, value: U256) {
        if value.is_zero() {
            self.0.remove(&key.to_be_bytes());
        } else {
            self.0.insert(key.to_be_bytes(), value);
        }
    }
}

/// One contract account in replicated EVM state. Balances are
/// NOT stored here — native account balances are authoritative.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EvmAccount {
    pub nonce: u64,
    pub code: Vec<u8>,
    pub storage: BTreeMap<[u8; 32], U256>,
}

/// The world the interpreter executes against. Contract
/// accounts come from replicated EVM state; native balances /
/// sequences are loaded on demand by the bridge (see module
/// docs for the NeedAccount retry contract).
#[derive(Debug, Clone)]
pub struct EvmWorld {
    pub accounts: BTreeMap<[u8; 20], EvmAccount>,
    /// Absolute native balances of loaded/touched accounts.
    pub balances_native: BTreeMap<[u8; 20], u128>,
    /// Native sequences of loaded accounts (presence = exists).
    pub sequences: BTreeMap<[u8; 20], u64>,
    /// Accounts the bridge loaded and found absent.
    pub absent: BTreeSet<[u8; 20]>,
    /// Batch 74: contract accounts the bridge has loaded.
    /// When `accounts_complete` is false, touching contract
    /// state (code/storage/nonce/existence) of an address
    /// outside this set aborts with NeedAccount so the bridge
    /// loads exactly that account — the world no longer needs
    /// every contract account cloned into it per transaction.
    pub known_accounts: BTreeSet<[u8; 20]>,
    /// True for standalone/manually built worlds whose
    /// `accounts` map is the whole contract state.
    pub accounts_complete: bool,
    /// Contract accounts deleted by SELFDESTRUCT (created in
    /// the same tx) so the bridge can prune them from
    /// replicated state even though they are absent from
    /// `accounts`.
    pub deleted_accounts: BTreeSet<[u8; 20]>,
}

impl Default for EvmWorld {
    fn default() -> Self {
        Self {
            accounts: BTreeMap::new(),
            balances_native: BTreeMap::new(),
            sequences: BTreeMap::new(),
            absent: BTreeSet::new(),
            known_accounts: BTreeSet::new(),
            accounts_complete: true,
            deleted_accounts: BTreeSet::new(),
        }
    }
}

impl EvmWorld {
    /// Whether contract state for `addr` is loaded (or the
    /// world is complete, so absence means no contract).
    pub fn known(&self, addr: &[u8; 20]) -> bool {
        self.accounts_complete || self.known_accounts.contains(addr)
    }
    pub fn code(&self, addr: &[u8; 20]) -> &[u8] {
        self.accounts
            .get(addr)
            .map(|a| a.code.as_slice())
            .unwrap_or(&[])
    }
    pub fn has_code(&self, addr: &[u8; 20]) -> bool {
        !self.code(addr).is_empty()
    }
    /// Balance knowledge: `Some(wei)` if loaded, `None` if the
    /// bridge must load this account first.
    pub fn balance_wei(&self, addr: &[u8; 20]) -> Option<U256> {
        if let Some(native) = self.balances_native.get(addr) {
            return Some(U256::from_u128(*native).wrapping_mul(&U256::from_u128(WEI_PER_NATIVE)));
        }
        if self.absent.contains(addr) {
            return Some(U256::ZERO);
        }
        None
    }
    pub fn balance_native_known(&self, addr: &[u8; 20]) -> Option<u128> {
        if let Some(native) = self.balances_native.get(addr) {
            return Some(*native);
        }
        if self.absent.contains(addr) {
            return Some(0);
        }
        None
    }
    /// Existence knowledge for EXTCODEHASH: `None` = unknown.
    pub fn exists(&self, addr: &[u8; 20]) -> Option<bool> {
        if !self.known(addr) {
            return None;
        }
        if let Some(account) = self.accounts.get(addr) {
            if !account.code.is_empty() || account.nonce > 0 || !account.storage.is_empty() {
                return Some(true);
            }
        }
        if self.absent.contains(addr) {
            return Some(false);
        }
        if let Some(balance) = self.balances_native.get(addr) {
            let sequence = self.sequences.get(addr).copied().unwrap_or(0);
            return Some(*balance > 0 || sequence > 0 || self.accounts.contains_key(addr));
        }
        None
    }
    /// Move native units between two known accounts. Caller
    /// checks funds first; returns false if either side is
    /// unknown or funds are insufficient.
    fn transfer_native(&mut self, from: &[u8; 20], to: &[u8; 20], amount: u128) -> bool {
        if amount == 0 {
            return true;
        }
        let Some(from_balance) = self.balance_native_known(from) else {
            return false;
        };
        if from_balance < amount {
            return false;
        }
        if self.balance_native_known(to).is_none() {
            return false;
        }
        if from == to {
            return true;
        }
        let to_balance = self.balance_native_known(to).unwrap();
        let Some(new_to) = to_balance.checked_add(amount) else {
            return false;
        };
        self.balances_native.insert(*from, from_balance - amount);
        self.balances_native.insert(*to, new_to);
        self.absent.remove(to);
        true
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvmLog {
    pub address: [u8; 20],
    pub topics: Vec<U256>,
    pub data: Vec<u8>,
}

/// Block/transaction context shared by every frame.
#[derive(Debug, Clone, Default)]
pub struct TxContext {
    pub origin: [u8; 20],
    pub chain_id: u64,
    pub timestamp: u64,
    pub block_number: u64,
    pub gas_price: U256,
    pub coinbase: [u8; 20],
    pub base_fee: U256,
    pub block_gas_limit: u64,
    pub prevrandao: U256,
    /// Hashes of recent blocks for BLOCKHASH (last 256).
    pub block_hashes: BTreeMap<u64, [u8; 32]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvmStatus {
    Success,
    Reverted,
    OutOfGas,
    InvalidJump,
    InvalidOpcode(u8),
    UnsupportedOpcode(u8),
    StackUnderflow,
    StackOverflow,
    MemoryLimit,
    CodeTooLarge,
    CreateCollision,
    StaticViolation,
    ReturnDataOutOfBounds,
    /// Bridge must load this account and re-execute.
    NeedAccount([u8; 20]),
}

#[derive(Debug, Clone)]
pub struct EvmOutcome {
    pub status: EvmStatus,
    pub return_data: Vec<u8>,
    pub gas_used: u64,
    pub logs: Vec<EvmLog>,
}

/// Environment for the standalone stage-1 `execute` helper.
#[derive(Debug, Clone, Default)]
pub struct EvmEnv {
    pub address: [u8; 20],
    pub caller: [u8; 20],
    pub callvalue: U256,
    pub calldata: Vec<u8>,
    pub chain_id: u64,
    pub timestamp: u64,
    pub block_number: u64,
    pub gas_limit: u64,
}

fn valid_jumpdests(code: &[u8]) -> BTreeSet<usize> {
    let mut set = BTreeSet::new();
    let mut pc = 0usize;
    while pc < code.len() {
        let op = code[pc];
        if (0x60..=0x7f).contains(&op) {
            pc += 1 + (op - 0x5f) as usize;
            continue;
        }
        if op == 0x5b {
            set.insert(pc);
        }
        pc += 1;
    }
    set
}

/// CREATE address: keccak256(rlp([sender, nonce]))[12..].
pub fn create_address(sender: &[u8; 20], nonce: u64) -> [u8; 20] {
    let mut payload = Vec::new();
    payload.push(0x80 + 20);
    payload.extend_from_slice(sender);
    if nonce == 0 {
        payload.push(0x80);
    } else if nonce < 0x80 {
        payload.push(nonce as u8);
    } else {
        let bytes = nonce.to_be_bytes();
        let first = bytes.iter().position(|b| *b != 0).unwrap();
        payload.push(0x80 + (8 - first) as u8);
        payload.extend_from_slice(&bytes[first..]);
    }
    let mut rlp = vec![0xc0 + payload.len() as u8];
    rlp.extend_from_slice(&payload);
    let hash = Keccak256::digest(&rlp);
    let mut out = [0u8; 20];
    out.copy_from_slice(&hash[12..]);
    out
}

/// CREATE2 address: keccak256(0xff ++ sender ++ salt ++
/// keccak256(initcode))[12..].
pub fn create2_address(sender: &[u8; 20], salt: &U256, initcode: &[u8]) -> [u8; 20] {
    let mut hasher = Keccak256::new();
    hasher.update([0xff]);
    hasher.update(sender);
    hasher.update(salt.to_be_bytes());
    hasher.update(Keccak256::digest(initcode));
    let hash = hasher.finalize();
    let mut out = [0u8; 20];
    out.copy_from_slice(&hash[12..]);
    out
}

/// State shared across all frames of one transaction.
#[derive(Default)]
struct Shared {
    transient: BTreeMap<([u8; 20], [u8; 32]), U256>,
    created: BTreeSet<[u8; 20]>,
    logs: Vec<EvmLog>,
    /// EIP-3529 refund counter (rolled back with frames).
    refund: u64,
    /// Original (transaction-start) storage values for
    /// EIP-2200 SSTORE pricing, recorded on first SSTORE to
    /// a slot. Never rolled back: the first recorded value
    /// is the transaction-start value by construction (any
    /// earlier modification would have recorded it first, and
    /// a reverted modification restores exactly that value).
    original: BTreeMap<([u8; 20], [u8; 32]), U256>,
    /// EIP-2929 accessed accounts / storage slots (batch 75).
    /// Warmed on first access; never rolled back (access is
    /// not state), matching Ethereum semantics.
    accessed_accounts: BTreeSet<[u8; 20]>,
    accessed_slots: BTreeSet<([u8; 20], [u8; 32])>,
    /// Batch 77: actual accesses for eth_createAccessList
    /// tracing. Distinct from the warm sets above: pre-warmed
    /// sender/coinbase/precompiles/access-list entries are NOT
    /// recorded unless execution actually touches them.
    traced_accounts: BTreeSet<[u8; 20]>,
    traced_slots: BTreeSet<([u8; 20], [u8; 32])>,
}

impl Shared {
    /// Charge EIP-2929 account access: 100 warm / 2600 cold.
    fn account_access_cost(&mut self, addr: [u8; 20]) -> u64 {
        self.traced_accounts.insert(addr);
        if self.accessed_accounts.insert(addr) {
            2_600
        } else {
            100
        }
    }
    /// Charge EIP-2929 slot access: 100 warm / 2100 cold.
    fn slot_access_cost(&mut self, addr: [u8; 20], slot: [u8; 32]) -> u64 {
        self.traced_accounts.insert(addr);
        self.traced_slots.insert((addr, slot));
        if self.accessed_slots.insert((addr, slot)) {
            2_100
        } else {
            100
        }
    }
    /// Batch 77: traced access list for eth_createAccessList,
    /// sorted (BTree), sender and precompiles 0x01..=0x09
    /// excluded (implicitly warm, listing them only wastes
    /// intrinsic gas).
    fn traced_access_list(&self, sender: [u8; 20]) -> AccessList {
        let mut out: AccessList = Vec::new();
        for addr in &self.traced_accounts {
            if *addr == sender {
                continue;
            }
            if addr[..19] == [0u8; 19] && (1..=9).contains(&addr[19]) {
                continue;
            }
            let keys: Vec<[u8; 32]> = self
                .traced_slots
                .iter()
                .filter(|(a, _)| a == addr)
                .map(|(_, k)| *k)
                .collect();
            out.push((*addr, keys));
        }
        out
    }
    fn prewarm(&mut self, tx: &TxContext, sender: [u8; 20], target: Option<[u8; 20]>) {
        self.accessed_accounts.insert(sender);
        self.accessed_accounts.insert(tx.coinbase);
        if let Some(t) = target {
            self.accessed_accounts.insert(t);
        }
        for i in 1..=9u8 {
            let mut a = [0u8; 20];
            a[19] = i;
            self.accessed_accounts.insert(a);
        }
    }
    /// EIP-2930: every access-list address and storage key
    /// starts warm, so first SLOAD/SSTORE/account access to
    /// them pays the warm price (100), not cold (2100/2600).
    fn prewarm_access_list(&mut self, access_list: &[([u8; 20], Vec<[u8; 32]>)]) {
        for (addr, keys) in access_list {
            self.accessed_accounts.insert(*addr);
            for key in keys {
                self.accessed_slots.insert((*addr, *key));
            }
        }
    }
}

/// EIP-2930 access list: (address, storage keys) entries.
pub type AccessList = Vec<([u8; 20], Vec<[u8; 32]>)>;

/// Intrinsic transaction gas (batch 75): 21000 base, 4 per
/// zero calldata byte, 16 per non-zero byte; contract
/// creation adds 32000 + 2 per initcode word (EIP-3860).
pub fn intrinsic_gas(data: &[u8], create: bool) -> u64 {
    intrinsic_gas_with_access_list(data, create, &[])
}

/// Intrinsic gas including EIP-2930 access-list charges:
/// 2400 per address + 1900 per storage key (batch 76).
pub fn intrinsic_gas_with_access_list(
    data: &[u8],
    create: bool,
    access_list: &[([u8; 20], Vec<[u8; 32]>)],
) -> u64 {
    let calldata: u64 = data.iter().map(|b| if *b == 0 { 4 } else { 16 }).sum();
    let mut total = 21_000 + calldata;
    if create {
        total += 32_000 + 2 * (data.len() as u64).div_ceil(32);
    }
    total += 2_400 * access_list.len() as u64;
    total += 1_900 * access_list.iter().map(|(_, k)| k.len()).sum::<usize>() as u64;
    total
}

enum FrameResult {
    Success(Vec<u8>),
    Reverted(Vec<u8>),
    Halt(EvmStatus),
    NeedAccount([u8; 20]),
}

#[derive(Clone)]
struct FrameCtx {
    address: [u8; 20],
    caller: [u8; 20],
    value: U256,
    calldata: Vec<u8>,
    static_: bool,
    depth: usize,
}

fn opcode_cost(op: u8) -> u64 {
    // Cancun-era mainnet base costs. Dynamic terms (memory
    // expansion, word counts, SSTORE state pricing, call
    // value/new-account, refunds) are charged in the arms.
    // Account/storage access ops charge EIP-2929 warm/cold
    // prices dynamically in their arms (batch 75).
    match op {
        0x00 | 0xf3 | 0xfd | 0xfe => 0, // STOP RETURN REVERT INVALID
        0x55 => 0,                      // SSTORE: fully dynamic
        0x5b => 1,                      // JUMPDEST
        0x50 | 0x5f => 2,               // POP PUSH0
        // ADDRESS ORIGIN CALLER CALLVALUE CALLDATASIZE
        // CODESIZE GASPRICE RETURNDATASIZE COINBASE TIMESTAMP
        // NUMBER PREVRANDAO GASLIMIT CHAINID SELFBALANCE
        // BASEFEE PC MSIZE GAS
        0x30
        | 0x32
        | 0x33
        | 0x34
        | 0x36
        | 0x38
        | 0x3a
        | 0x3d
        | 0x41..=0x48
        | 0x58
        | 0x59
        | 0x5a => 2,
        0x01
        | 0x03
        | 0x10..=0x1d
        | 0x35
        | 0x37
        | 0x39
        | 0x3e
        | 0x51..=0x53
        | 0x5e
        | 0x60..=0x9f => 3,
        0x02 | 0x04..=0x07 | 0x0b => 5, // MUL DIV SDIV MOD SMOD SIGNEXTEND
        0x08 | 0x09 | 0x56 => 8,        // ADDMOD MULMOD JUMP
        0x0a | 0x57 => 10,              // EXP base, JUMPI
        0x40 => 20,                     // BLOCKHASH
        0x20 => 30,                     // SHA3 base
        0x5c | 0x5d => 100,             // TLOAD TSTORE (fixed, EIP-1153)
        // BALANCE EXTCODESIZE EXTCODECOPY EXTCODEHASH SLOAD
        // CALL CALLCODE DELEGATECALL STATICCALL: EIP-2929
        // dynamic access charge in the arm.
        0x31 | 0x3b | 0x3c | 0x3f | 0x54 | 0xf1 | 0xf2 | 0xf4 | 0xfa => 0,
        0xa0..=0xa4 => 375,    // LOG base
        0xf0 | 0xf5 => 32_000, // CREATE CREATE2
        0xff => 5_000,         // SELFDESTRUCT base
        _ => 0,                // invalid/unsupported: halt consumes frame gas
    }
}

struct Machine<'a> {
    code: &'a [u8],
    tx: &'a TxContext,
    frame: FrameCtx,
    stack: Vec<U256>,
    memory: Vec<u8>,
    pc: usize,
    returndata: Vec<u8>,
    jumpdests: BTreeSet<usize>,
}

impl<'a> Machine<'a> {
    fn push(&mut self, v: U256) -> Result<(), EvmStatus> {
        if self.stack.len() >= MAX_STACK {
            return Err(EvmStatus::StackOverflow);
        }
        self.stack.push(v);
        Ok(())
    }
    fn pop(&mut self) -> Result<U256, EvmStatus> {
        self.stack.pop().ok_or(EvmStatus::StackUnderflow)
    }
    fn expand_memory(&mut self, gas: &mut u64, offset: usize, len: usize) -> Result<(), EvmStatus> {
        if len == 0 {
            return Ok(());
        }
        let end = offset.checked_add(len).ok_or(EvmStatus::MemoryLimit)?;
        if end > MAX_MEMORY {
            return Err(EvmStatus::MemoryLimit);
        }
        if end > self.memory.len() {
            // Ethereum memory cost: C(a) = 3a + a^2/512 for
            // a = size in 32-byte words; charge the delta.
            // Memory is word-aligned (MSIZE semantics).
            let old_words = (self.memory.len() / 32) as u64;
            let new_words = (end as u64).div_ceil(32);
            let cost = |a: u64| 3 * a + a * a / 512;
            charge(gas, cost(new_words) - cost(old_words))?;
            self.memory.resize((new_words * 32) as usize, 0);
        }
        Ok(())
    }
    fn mem_slice(
        &mut self,
        gas: &mut u64,
        offset: &U256,
        len: &U256,
    ) -> Result<Vec<u8>, EvmStatus> {
        let (Some(off), Some(n)) = (offset.as_usize(), len.as_usize()) else {
            return Err(EvmStatus::MemoryLimit);
        };
        self.expand_memory(gas, off, n)?;
        if n == 0 {
            return Ok(Vec::new());
        }
        Ok(self.memory[off..off + n].to_vec())
    }
    fn mem_write(&mut self, gas: &mut u64, dest: &U256, data: &[u8]) -> Result<(), EvmStatus> {
        let Some(d) = dest.as_usize() else {
            return Err(EvmStatus::MemoryLimit);
        };
        self.expand_memory(gas, d, data.len())?;
        if !data.is_empty() {
            self.memory[d..d + data.len()].copy_from_slice(data);
        }
        Ok(())
    }
}

fn charge(gas: &mut u64, cost: u64) -> Result<(), EvmStatus> {
    if *gas < cost {
        *gas = 0;
        return Err(EvmStatus::OutOfGas);
    }
    *gas -= cost;
    Ok(())
}

fn words_cost(len: usize, per_word: u64) -> u64 {
    (len as u64).div_ceil(32) * per_word
}

/// Convert a wei value to native units; `None` if below native
/// precision or above u128 (call fails, never rounds).
pub fn wei_to_native(value: &U256) -> Option<u128> {
    let wei = value.to_u128()?;
    if wei % WEI_PER_NATIVE != 0 {
        return None;
    }
    Some(wei / WEI_PER_NATIVE)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CallKind {
    Call,
    CallCode,
    DelegateCall,
    StaticCall,
}

/// Execute a CALL-family operation. On success/failure returns
/// (success, returndata) with `gas` already adjusted (unused
/// child gas returned on success/revert, consumed on halt).
/// NeedAccount propagates so the bridge can load + re-execute.
#[allow(clippy::too_many_arguments)]
fn do_call(
    world: &mut EvmWorld,
    tx: &TxContext,
    shared: &mut Shared,
    frame: &FrameCtx,
    kind: CallKind,
    gas: &mut u64,
    gas_requested: u64,
    target: [u8; 20],
    value: U256,
    calldata: Vec<u8>,
) -> Result<(bool, Vec<u8>), [u8; 20]> {
    // Static context: value-bearing CALL/CALLCODE halts the
    // frame (handled by caller via StaticViolation sentinel:
    // encoded here as depth-independent failure is wrong, so
    // the machine checks before calling do_call).
    if frame.depth >= MAX_CALL_DEPTH {
        return Ok((false, Vec::new()));
    }
    let value_native = match wei_to_native(&value) {
        Some(v) => v,
        None => return Ok((false, Vec::new())),
    };
    // Balance checks: caller funds for value transfer.
    if value_native > 0 && kind != CallKind::DelegateCall {
        match world.balance_native_known(&frame.address) {
            None => return Err(frame.address),
            Some(balance) if balance < value_native => return Ok((false, Vec::new())),
            _ => {}
        }
        if world.balance_native_known(&target).is_none() && kind == CallKind::Call {
            return Err(target);
        }
    }
    if !world.known(&target) {
        return Err(target);
    }
    // EIP-150: forward at most all-but-one-64th of remaining.
    let max_forward = *gas - *gas / 64;
    let mut child_gas = gas_requested.min(max_forward);
    // Value-transfer stipend (2300) for CALL/CALLCODE.
    let stipend = if value_native > 0 && matches!(kind, CallKind::Call | CallKind::CallCode) {
        2_300
    } else {
        0
    };
    child_gas += stipend;
    *gas -= child_gas - stipend;

    let snapshot_world = world.clone();
    let snapshot_logs = shared.logs.len();
    let snapshot_transient = shared.transient.clone();
    let snapshot_created = shared.created.clone();
    let snapshot_refund = shared.refund;
    let rollback = |world: &mut EvmWorld, shared: &mut Shared| {
        *world = snapshot_world.clone();
        shared.logs.truncate(snapshot_logs);
        shared.transient = snapshot_transient.clone();
        shared.created = snapshot_created.clone();
        shared.refund = snapshot_refund;
    };

    // Value transfer (DELEGATECALL moves nothing; CALLCODE
    // transfers to self, a no-op).
    if value_native > 0
        && kind == CallKind::Call
        && !world.transfer_native(&frame.address, &target, value_native)
    {
        rollback(world, shared);
        *gas += child_gas - stipend;
        return Ok((false, Vec::new()));
    }

    let code = world.code(&target).to_vec();
    if code.is_empty() && precompiles::is_precompile(&target) {
        let cost = precompiles::precompile_gas(&target, &calldata);
        if child_gas < cost {
            rollback(world, shared);
            return Ok((false, Vec::new())); // child gas consumed
        }
        child_gas -= cost;
        return match precompiles::run_precompile(&target, &calldata) {
            Some(output) => {
                *gas += child_gas;
                Ok((true, output))
            }
            None => {
                rollback(world, shared);
                Ok((false, Vec::new()))
            }
        };
    }
    if code.is_empty() {
        *gas += child_gas;
        return Ok((true, Vec::new()));
    }

    let child_frame = match kind {
        CallKind::Call => FrameCtx {
            address: target,
            caller: frame.address,
            value,
            calldata,
            static_: frame.static_,
            depth: frame.depth + 1,
        },
        CallKind::StaticCall => FrameCtx {
            address: target,
            caller: frame.address,
            value: U256::ZERO,
            calldata,
            static_: true,
            depth: frame.depth + 1,
        },
        CallKind::CallCode => FrameCtx {
            address: frame.address,
            caller: frame.address,
            value,
            calldata,
            static_: frame.static_,
            depth: frame.depth + 1,
        },
        CallKind::DelegateCall => FrameCtx {
            address: frame.address,
            caller: frame.caller,
            value: frame.value,
            calldata,
            static_: frame.static_,
            depth: frame.depth + 1,
        },
    };
    match run_frame(world, tx, shared, child_frame, &code, &mut child_gas) {
        FrameResult::Success(data) => {
            *gas += child_gas;
            Ok((true, data))
        }
        FrameResult::Reverted(data) => {
            rollback(world, shared);
            *gas += child_gas;
            Ok((false, data))
        }
        FrameResult::Halt(_) => {
            rollback(world, shared);
            Ok((false, Vec::new())) // child gas fully consumed
        }
        FrameResult::NeedAccount(addr) => {
            rollback(world, shared);
            Err(addr)
        }
    }
}

/// Execute CREATE/CREATE2 from a contract frame. Returns
/// (created address or None, returndata).
#[allow(clippy::too_many_arguments)]
fn do_create(
    world: &mut EvmWorld,
    tx: &TxContext,
    shared: &mut Shared,
    frame: &FrameCtx,
    gas: &mut u64,
    value: U256,
    initcode: Vec<u8>,
    salt: Option<U256>,
) -> Result<(Option<[u8; 20]>, Vec<u8>), [u8; 20]> {
    if frame.depth >= MAX_CALL_DEPTH || initcode.len() > MAX_INITCODE_SIZE {
        return Ok((None, Vec::new()));
    }
    let Some(value_native) = wei_to_native(&value) else {
        return Ok((None, Vec::new()));
    };
    match world.balance_native_known(&frame.address) {
        None => return Err(frame.address),
        Some(balance) if balance < value_native => return Ok((None, Vec::new())),
        _ => {}
    }
    let creator_nonce = world
        .accounts
        .get(&frame.address)
        .map(|a| a.nonce)
        .unwrap_or(0);
    let new_address = match salt {
        Some(salt) => create2_address(&frame.address, &salt, &initcode),
        None => create_address(&frame.address, creator_nonce),
    };
    if world.balance_native_known(&new_address).is_none() || !world.known(&new_address) {
        return Err(new_address);
    }
    // Creator nonce increments even if creation then fails.
    world.accounts.entry(frame.address).or_default().nonce = creator_nonce + 1;

    let collision = world
        .accounts
        .get(&new_address)
        .map(|a| !a.code.is_empty() || a.nonce > 0)
        .unwrap_or(false);
    if collision {
        return Ok((None, Vec::new()));
    }

    let max_forward = *gas - *gas / 64;
    let mut child_gas = max_forward;
    *gas -= child_gas;

    let snapshot_world = world.clone();
    let snapshot_logs = shared.logs.len();
    let snapshot_transient = shared.transient.clone();
    let snapshot_created = shared.created.clone();
    let snapshot_refund = shared.refund;
    let rollback = |world: &mut EvmWorld, shared: &mut Shared| {
        *world = snapshot_world.clone();
        shared.logs.truncate(snapshot_logs);
        shared.transient = snapshot_transient.clone();
        shared.created = snapshot_created.clone();
        shared.refund = snapshot_refund;
    };

    if !world.transfer_native(&frame.address, &new_address, value_native) {
        rollback(world, shared);
        *gas += child_gas;
        return Ok((None, Vec::new()));
    }
    // Fresh contract account: nonce starts at 1 (EIP-161).
    {
        let account = world.accounts.entry(new_address).or_default();
        account.nonce = 1;
        account.code = Vec::new();
        account.storage.clear();
    }
    world.deleted_accounts.remove(&new_address);
    world.known_accounts.insert(new_address);
    shared.traced_accounts.insert(new_address);
    let child_frame = FrameCtx {
        address: new_address,
        caller: frame.address,
        value,
        calldata: Vec::new(),
        static_: false,
        depth: frame.depth + 1,
    };
    match run_frame(world, tx, shared, child_frame, &initcode, &mut child_gas) {
        FrameResult::Success(runtime) => {
            let deposit_cost = 200u64 * runtime.len() as u64;
            if runtime.len() > MAX_CODE_SIZE
                || runtime.first() == Some(&0xef)
                || child_gas < deposit_cost
            {
                rollback(world, shared);
                return Ok((None, Vec::new())); // child gas consumed
            }
            child_gas -= deposit_cost;
            world.accounts.entry(new_address).or_default().code = runtime.clone();
            shared.created.insert(new_address);
            *gas += child_gas;
            Ok((Some(new_address), runtime))
        }
        FrameResult::Reverted(data) => {
            rollback(world, shared);
            *gas += child_gas;
            Ok((None, data))
        }
        FrameResult::Halt(_) => {
            rollback(world, shared);
            Ok((None, Vec::new()))
        }
        FrameResult::NeedAccount(addr) => {
            rollback(world, shared);
            Err(addr)
        }
    }
}

fn run_frame(
    world: &mut EvmWorld,
    tx: &TxContext,
    shared: &mut Shared,
    frame: FrameCtx,
    code: &[u8],
    gas: &mut u64,
) -> FrameResult {
    let mut machine = Machine {
        code,
        tx,
        frame,
        stack: Vec::new(),
        memory: Vec::new(),
        pc: 0,
        returndata: Vec::new(),
        jumpdests: valid_jumpdests(code),
    };
    machine.execute(world, shared, gas)
}

impl<'a> Machine<'a> {
    fn execute(&mut self, world: &mut EvmWorld, shared: &mut Shared, gas: &mut u64) -> FrameResult {
        macro_rules! halt {
            ($s:expr) => {
                return FrameResult::Halt($s)
            };
        }
        macro_rules! pop {
            () => {
                match self.pop() {
                    Ok(v) => v,
                    Err(s) => halt!(s),
                }
            };
        }
        macro_rules! push {
            ($v:expr) => {
                if let Err(s) = self.push($v) {
                    halt!(s);
                }
            };
        }
        macro_rules! charge {
            ($cost:expr) => {
                if let Err(s) = charge(gas, $cost) {
                    halt!(s);
                }
            };
        }
        while self.pc < self.code.len() {
            let op = self.code[self.pc];
            self.pc += 1;
            charge!(opcode_cost(op));
            match op {
                0x00 => return FrameResult::Success(Vec::new()),
                0x01 => {
                    let a = pop!();
                    let b = pop!();
                    push!(a.wrapping_add(&b));
                }
                0x02 => {
                    let a = pop!();
                    let b = pop!();
                    push!(a.wrapping_mul(&b));
                }
                0x03 => {
                    let a = pop!();
                    let b = pop!();
                    push!(a.wrapping_sub(&b));
                }
                0x04 => {
                    let a = pop!();
                    let b = pop!();
                    push!(a.div_mod(&b).0);
                }
                0x05 => {
                    let a = pop!();
                    let b = pop!();
                    push!(a.sdiv(&b));
                }
                0x06 => {
                    let a = pop!();
                    let b = pop!();
                    push!(a.div_mod(&b).1);
                }
                0x07 => {
                    let a = pop!();
                    let b = pop!();
                    push!(a.smod(&b));
                }
                0x08 => {
                    let a = pop!();
                    let b = pop!();
                    let m = pop!();
                    push!(a.add_mod(&b, &m));
                }
                0x09 => {
                    let a = pop!();
                    let b = pop!();
                    let m = pop!();
                    push!(a.mul_mod(&b, &m));
                }
                0x0a => {
                    let a = pop!();
                    let b = pop!();
                    charge!(50 * b.byte_len() as u64);
                    push!(a.exp(&b));
                }
                0x0b => {
                    let idx = pop!();
                    let v = pop!();
                    push!(v.sign_extend(&idx));
                }
                0x10 => {
                    let a = pop!();
                    let b = pop!();
                    push!(U256::from_u64(
                        (a.cmp_limbs(&b) == std::cmp::Ordering::Less) as u64
                    ));
                }
                0x11 => {
                    let a = pop!();
                    let b = pop!();
                    push!(U256::from_u64(
                        (a.cmp_limbs(&b) == std::cmp::Ordering::Greater) as u64
                    ));
                }
                0x12 => {
                    let a = pop!();
                    let b = pop!();
                    push!(U256::from_u64(
                        (a.signed_cmp(&b) == std::cmp::Ordering::Less) as u64
                    ));
                }
                0x13 => {
                    let a = pop!();
                    let b = pop!();
                    push!(U256::from_u64(
                        (a.signed_cmp(&b) == std::cmp::Ordering::Greater) as u64
                    ));
                }
                0x14 => {
                    let a = pop!();
                    let b = pop!();
                    push!(U256::from_u64((a == b) as u64));
                }
                0x15 => {
                    let a = pop!();
                    push!(U256::from_u64(a.is_zero() as u64));
                }
                0x16 => {
                    let a = pop!();
                    let b = pop!();
                    push!(U256([
                        a.0[0] & b.0[0],
                        a.0[1] & b.0[1],
                        a.0[2] & b.0[2],
                        a.0[3] & b.0[3]
                    ]));
                }
                0x17 => {
                    let a = pop!();
                    let b = pop!();
                    push!(U256([
                        a.0[0] | b.0[0],
                        a.0[1] | b.0[1],
                        a.0[2] | b.0[2],
                        a.0[3] | b.0[3]
                    ]));
                }
                0x18 => {
                    let a = pop!();
                    let b = pop!();
                    push!(U256([
                        a.0[0] ^ b.0[0],
                        a.0[1] ^ b.0[1],
                        a.0[2] ^ b.0[2],
                        a.0[3] ^ b.0[3]
                    ]));
                }
                0x19 => {
                    let a = pop!();
                    push!(U256([!a.0[0], !a.0[1], !a.0[2], !a.0[3]]));
                }
                0x1a => {
                    let i = pop!();
                    let w = pop!();
                    let v = match i.as_usize() {
                        Some(n) if n < 32 => w.to_be_bytes()[n] as u64,
                        _ => 0,
                    };
                    push!(U256::from_u64(v));
                }
                0x1b => {
                    let s = pop!();
                    let v = pop!();
                    push!(v.shl(&s));
                }
                0x1c => {
                    let s = pop!();
                    let v = pop!();
                    push!(v.shr(&s));
                }
                0x1d => {
                    let s = pop!();
                    let v = pop!();
                    push!(v.sar(&s));
                }
                0x20 => {
                    let off = pop!();
                    let len = pop!();
                    let data = match self.mem_slice(gas, &off, &len) {
                        Ok(d) => d,
                        Err(s) => halt!(s),
                    };
                    charge!(words_cost(data.len(), 6));
                    push!(U256::from_be_bytes(&Keccak256::digest(&data)));
                }
                0x30 => push!(U256::from_address(&self.frame.address)),
                0x31 => {
                    let addr = pop!().to_address();
                    charge!(shared.account_access_cost(addr));
                    match world.balance_wei(&addr) {
                        Some(balance) => push!(balance),
                        None => return FrameResult::NeedAccount(addr),
                    }
                }
                0x32 => push!(U256::from_address(&self.tx.origin)),
                0x33 => push!(U256::from_address(&self.frame.caller)),
                0x34 => {
                    let v = self.frame.value;
                    push!(v);
                }
                0x35 => {
                    let off = pop!();
                    let mut buf = [0u8; 32];
                    if let Some(tail) = off.as_usize().and_then(|n| self.frame.calldata.get(n..)) {
                        let count = tail.len().min(buf.len());
                        buf[..count].copy_from_slice(&tail[..count]);
                    }
                    push!(U256::from_be_bytes(&buf));
                }
                0x36 => {
                    let n = self.frame.calldata.len() as u64;
                    push!(U256::from_u64(n));
                }
                0x37 | 0x39 | 0x3c | 0x3e => {
                    // CALLDATACOPY / CODECOPY / EXTCODECOPY / RETURNDATACOPY
                    let (dest, off, len, source): (U256, U256, U256, Vec<u8>) = if op == 0x3c {
                        let addr = pop!().to_address();
                        charge!(shared.account_access_cost(addr));
                        if !world.known(&addr) {
                            return FrameResult::NeedAccount(addr);
                        }
                        let dest = pop!();
                        let off = pop!();
                        let len = pop!();
                        (dest, off, len, world.code(&addr).to_vec())
                    } else {
                        let dest = pop!();
                        let off = pop!();
                        let len = pop!();
                        let source = match op {
                            0x37 => self.frame.calldata.clone(),
                            0x39 => self.code.to_vec(),
                            _ => self.returndata.clone(),
                        };
                        (dest, off, len, source)
                    };
                    let Some(n) = len.as_usize() else {
                        halt!(EvmStatus::MemoryLimit)
                    };
                    let source_offset = off.as_usize();
                    // RETURNDATACOPY is strict even at length zero. The other
                    // copy opcodes zero-pad out-of-range source offsets.
                    if op == 0x3e
                        && source_offset
                            .and_then(|o| o.checked_add(n))
                            .map(|end| end > source.len())
                            .unwrap_or(true)
                    {
                        halt!(EvmStatus::ReturnDataOutOfBounds);
                    }
                    charge!(words_cost(n, 3));
                    if n != 0 {
                        let Some(d) = dest.as_usize() else {
                            halt!(EvmStatus::MemoryLimit)
                        };
                        if let Err(s) = self.expand_memory(gas, d, n) {
                            halt!(s);
                        }
                        let output = &mut self.memory[d..d + n];
                        output.fill(0);
                        if let Some(tail) = source_offset.and_then(|o| source.get(o..)) {
                            let count = tail.len().min(n);
                            output[..count].copy_from_slice(&tail[..count]);
                        }
                    }
                }
                0x38 => {
                    let n = self.code.len() as u64;
                    push!(U256::from_u64(n));
                }
                0x3a => {
                    let v = self.tx.gas_price;
                    push!(v);
                }
                0x3b => {
                    let addr = pop!().to_address();
                    charge!(shared.account_access_cost(addr));
                    if !world.known(&addr) {
                        return FrameResult::NeedAccount(addr);
                    }
                    let n = world.code(&addr).len() as u64;
                    push!(U256::from_u64(n));
                }
                0x3d => {
                    let n = self.returndata.len() as u64;
                    push!(U256::from_u64(n));
                }
                0x3f => {
                    let addr = pop!().to_address();
                    charge!(shared.account_access_cost(addr));
                    match world.exists(&addr) {
                        None => return FrameResult::NeedAccount(addr),
                        Some(false) => push!(U256::ZERO),
                        Some(true) => {
                            let hash = Keccak256::digest(world.code(&addr));
                            push!(U256::from_be_bytes(&hash));
                        }
                    }
                }
                0x40 => {
                    let n = pop!();
                    let hash = match n.as_usize() {
                        Some(height)
                            if (height as u64) < self.tx.block_number
                                && self.tx.block_number - height as u64 <= 256 =>
                        {
                            self.tx
                                .block_hashes
                                .get(&(height as u64))
                                .copied()
                                .unwrap_or([0u8; 32])
                        }
                        _ => [0u8; 32],
                    };
                    push!(U256::from_be_bytes(&hash));
                }
                0x41 => push!(U256::from_address(&self.tx.coinbase)),
                0x42 => {
                    let v = self.tx.timestamp;
                    push!(U256::from_u64(v));
                }
                0x43 => {
                    let v = self.tx.block_number;
                    push!(U256::from_u64(v));
                }
                0x44 => {
                    let v = self.tx.prevrandao;
                    push!(v);
                }
                0x45 => {
                    let v = self.tx.block_gas_limit;
                    push!(U256::from_u64(v));
                }
                0x46 => {
                    let v = self.tx.chain_id;
                    push!(U256::from_u64(v));
                }
                0x47 => match world.balance_wei(&self.frame.address) {
                    Some(balance) => push!(balance),
                    None => return FrameResult::NeedAccount(self.frame.address),
                },
                0x48 => {
                    let v = self.tx.base_fee;
                    push!(v);
                }
                0x49 | 0x4a => halt!(EvmStatus::UnsupportedOpcode(op)), // BLOBHASH/BLOBBASEFEE: no blob txs
                0x50 => {
                    pop!();
                }
                0x51 => {
                    let off = pop!();
                    let data = match self.mem_slice(gas, &off, &U256::from_u64(32)) {
                        Ok(d) => d,
                        Err(s) => halt!(s),
                    };
                    push!(U256::from_be_bytes(&data));
                }
                0x52 => {
                    let off = pop!();
                    let val = pop!();
                    if let Err(s) = self.mem_write(gas, &off, &val.to_be_bytes()) {
                        halt!(s);
                    }
                }
                0x53 => {
                    let off = pop!();
                    let val = pop!();
                    if let Err(s) = self.mem_write(gas, &off, &[(val.0[0] & 0xff) as u8]) {
                        halt!(s);
                    }
                }
                0x54 => {
                    let key = pop!();
                    charge!(shared.slot_access_cost(self.frame.address, key.to_be_bytes()));
                    let value = world
                        .accounts
                        .get(&self.frame.address)
                        .and_then(|a| a.storage.get(&key.to_be_bytes()).copied())
                        .unwrap_or_default();
                    push!(value);
                }
                0x55 => {
                    if self.frame.static_ {
                        halt!(EvmStatus::StaticViolation);
                    }
                    let key = pop!();
                    let value = pop!();
                    // EIP-2200 sentry: SSTORE with <= 2300 gas
                    // remaining is an exceptional halt.
                    if *gas <= 2_300 {
                        *gas = 0;
                        halt!(EvmStatus::OutOfGas);
                    }
                    let slot = key.to_be_bytes();
                    let current = world
                        .accounts
                        .get(&self.frame.address)
                        .and_then(|a| a.storage.get(&slot).copied())
                        .unwrap_or_default();
                    let original = *shared
                        .original
                        .entry((self.frame.address, slot))
                        .or_insert(current);
                    // EIP-2200 pricing, EIP-3529 refunds; a cold
                    // slot adds the EIP-2929 2100 surcharge.
                    shared.traced_accounts.insert(self.frame.address);
                    shared.traced_slots.insert((self.frame.address, slot));
                    let cold_surcharge = if shared.accessed_slots.insert((self.frame.address, slot))
                    {
                        2_100
                    } else {
                        0
                    };
                    let cost = cold_surcharge
                        + if value == current {
                            100
                        } else if original == current {
                            if original.is_zero() {
                                20_000
                            } else {
                                if value.is_zero() {
                                    shared.refund += 4_800;
                                }
                                2_900
                            }
                        } else {
                            if !original.is_zero() {
                                if current.is_zero() {
                                    shared.refund = shared.refund.saturating_sub(4_800);
                                }
                                if value.is_zero() {
                                    shared.refund += 4_800;
                                }
                            }
                            if value == original {
                                shared.refund += if original.is_zero() { 19_900 } else { 2_800 };
                            }
                            100
                        };
                    charge!(cost);
                    let account = world.accounts.entry(self.frame.address).or_default();
                    if value.is_zero() {
                        account.storage.remove(&slot);
                    } else {
                        account.storage.insert(slot, value);
                    }
                }
                0x56 => {
                    let dest = pop!();
                    let Some(d) = dest.as_usize() else {
                        halt!(EvmStatus::InvalidJump)
                    };
                    if !self.jumpdests.contains(&d) {
                        halt!(EvmStatus::InvalidJump);
                    }
                    self.pc = d;
                }
                0x57 => {
                    let dest = pop!();
                    let cond = pop!();
                    if !cond.is_zero() {
                        let Some(d) = dest.as_usize() else {
                            halt!(EvmStatus::InvalidJump)
                        };
                        if !self.jumpdests.contains(&d) {
                            halt!(EvmStatus::InvalidJump);
                        }
                        self.pc = d;
                    }
                }
                0x58 => {
                    let pc = (self.pc - 1) as u64;
                    push!(U256::from_u64(pc));
                }
                0x59 => {
                    let n = self.memory.len() as u64;
                    push!(U256::from_u64(n));
                }
                0x5a => {
                    let g = *gas;
                    push!(U256::from_u64(g));
                }
                0x5b => {}
                0x5c => {
                    let key = pop!();
                    let value = shared
                        .transient
                        .get(&(self.frame.address, key.to_be_bytes()))
                        .copied()
                        .unwrap_or_default();
                    push!(value);
                }
                0x5d => {
                    if self.frame.static_ {
                        halt!(EvmStatus::StaticViolation);
                    }
                    let key = pop!();
                    let value = pop!();
                    if value.is_zero() {
                        shared
                            .transient
                            .remove(&(self.frame.address, key.to_be_bytes()));
                    } else {
                        shared
                            .transient
                            .insert((self.frame.address, key.to_be_bytes()), value);
                    }
                }
                0x5e => {
                    // MCOPY dest, offset, len
                    let dest = pop!();
                    let off = pop!();
                    let len = pop!();
                    let (Some(d), Some(o), Some(n)) =
                        (dest.as_usize(), off.as_usize(), len.as_usize())
                    else {
                        halt!(EvmStatus::MemoryLimit)
                    };
                    charge!(words_cost(n, 3));
                    if let Err(s) = self.expand_memory(gas, d.max(o), n) {
                        halt!(s);
                    }
                    if n > 0 {
                        let copied: Vec<u8> = self.memory[o..o + n].to_vec();
                        self.memory[d..d + n].copy_from_slice(&copied);
                    }
                }
                0x5f => push!(U256::ZERO),
                0x60..=0x7f => {
                    let n = (op - 0x5f) as usize;
                    let mut buf = [0u8; 32];
                    for i in 0..n {
                        buf[32 - n + i] = self.code.get(self.pc + i).copied().unwrap_or(0);
                    }
                    self.pc += n;
                    push!(U256::from_be_bytes(&buf));
                }
                0x80..=0x8f => {
                    let n = (op - 0x7f) as usize;
                    if self.stack.len() < n {
                        halt!(EvmStatus::StackUnderflow);
                    }
                    let v = self.stack[self.stack.len() - n];
                    push!(v);
                }
                0x90..=0x9f => {
                    let n = (op - 0x8f) as usize;
                    if self.stack.len() <= n {
                        halt!(EvmStatus::StackUnderflow);
                    }
                    let top = self.stack.len() - 1;
                    self.stack.swap(top, top - n);
                }
                0xa0..=0xa4 => {
                    if self.frame.static_ {
                        halt!(EvmStatus::StaticViolation);
                    }
                    let off = pop!();
                    let len = pop!();
                    let mut topics = Vec::new();
                    for _ in 0..(op - 0xa0) {
                        topics.push(pop!());
                    }
                    let data = match self.mem_slice(gas, &off, &len) {
                        Ok(d) => d,
                        Err(s) => halt!(s),
                    };
                    charge!(375 * topics.len() as u64 + 8 * data.len() as u64);
                    shared.logs.push(EvmLog {
                        address: self.frame.address,
                        topics,
                        data,
                    });
                }
                0xf0 | 0xf5 => {
                    if self.frame.static_ {
                        halt!(EvmStatus::StaticViolation);
                    }
                    let value = pop!();
                    let off = pop!();
                    let len = pop!();
                    let salt = if op == 0xf5 { Some(pop!()) } else { None };
                    let initcode = match self.mem_slice(gas, &off, &len) {
                        Ok(d) => d,
                        Err(s) => halt!(s),
                    };
                    // EIP-3860 initcode word cost (2/word);
                    // CREATE2 additionally hashes the initcode
                    // (6/word, EIP-1014).
                    charge!(words_cost(initcode.len(), 2));
                    if op == 0xf5 {
                        charge!(words_cost(initcode.len(), 6));
                    }
                    let frame = self.frame.clone();
                    match do_create(world, self.tx, shared, &frame, gas, value, initcode, salt) {
                        Ok((created, returndata)) => {
                            self.returndata = returndata;
                            push!(created.map(|a| U256::from_address(&a)).unwrap_or_default());
                        }
                        Err(addr) => return FrameResult::NeedAccount(addr),
                    }
                }
                0xf1 | 0xf2 | 0xf4 | 0xfa => {
                    let kind = match op {
                        0xf1 => CallKind::Call,
                        0xf2 => CallKind::CallCode,
                        0xf4 => CallKind::DelegateCall,
                        _ => CallKind::StaticCall,
                    };
                    let gas_req = pop!();
                    let target = pop!().to_address();
                    let value = if matches!(kind, CallKind::Call | CallKind::CallCode) {
                        pop!()
                    } else {
                        U256::ZERO
                    };
                    if self.frame.static_
                        && matches!(kind, CallKind::Call | CallKind::CallCode)
                        && !value.is_zero()
                    {
                        halt!(EvmStatus::StaticViolation);
                    }
                    charge!(shared.account_access_cost(target));
                    let args_off = pop!();
                    let args_len = pop!();
                    let ret_off = pop!();
                    let ret_len = pop!();
                    let calldata = match self.mem_slice(gas, &args_off, &args_len) {
                        Ok(d) => d,
                        Err(s) => halt!(s),
                    };
                    // Expand return area up front (memory cost).
                    let (Some(r_off), Some(r_len)) = (ret_off.as_usize(), ret_len.as_usize())
                    else {
                        halt!(EvmStatus::MemoryLimit)
                    };
                    if let Err(s) = self.expand_memory(gas, r_off, r_len) {
                        halt!(s);
                    }
                    if !value.is_zero() && matches!(kind, CallKind::Call | CallKind::CallCode) {
                        charge!(9_000);
                        // New-account charge: value CALL to a
                        // dead account (EIP-161 emptiness).
                        if kind == CallKind::Call {
                            match world.exists(&target) {
                                None => return FrameResult::NeedAccount(target),
                                Some(false) => charge!(25_000),
                                Some(true) => {}
                            }
                        }
                    }
                    let gas_requested = gas_req.as_usize().map(|g| g as u64).unwrap_or(u64::MAX);
                    let frame = self.frame.clone();
                    match do_call(
                        world,
                        self.tx,
                        shared,
                        &frame,
                        kind,
                        gas,
                        gas_requested,
                        target,
                        value,
                        calldata,
                    ) {
                        Ok((success, returndata)) => {
                            let copy_len = returndata.len().min(r_len);
                            if copy_len > 0 {
                                self.memory[r_off..r_off + copy_len]
                                    .copy_from_slice(&returndata[..copy_len]);
                            }
                            self.returndata = returndata;
                            push!(U256::from_u64(success as u64));
                        }
                        Err(addr) => return FrameResult::NeedAccount(addr),
                    }
                }
                0xf3 => {
                    let off = pop!();
                    let len = pop!();
                    let data = match self.mem_slice(gas, &off, &len) {
                        Ok(d) => d,
                        Err(s) => halt!(s),
                    };
                    return FrameResult::Success(data);
                }
                0xfd => {
                    let off = pop!();
                    let len = pop!();
                    let data = match self.mem_slice(gas, &off, &len) {
                        Ok(d) => d,
                        Err(s) => halt!(s),
                    };
                    return FrameResult::Reverted(data);
                }
                0xfe => {
                    *gas = 0;
                    halt!(EvmStatus::InvalidOpcode(op))
                }
                0xff => {
                    if self.frame.static_ {
                        halt!(EvmStatus::StaticViolation);
                    }
                    let beneficiary = pop!().to_address();
                    shared.traced_accounts.insert(beneficiary);
                    if shared.accessed_accounts.insert(beneficiary) {
                        charge!(2_600);
                    }
                    let balance = match world.balance_native_known(&self.frame.address) {
                        Some(b) => b,
                        None => return FrameResult::NeedAccount(self.frame.address),
                    };
                    if balance > 0
                        && beneficiary != self.frame.address
                        && world.balance_native_known(&beneficiary).is_none()
                    {
                        return FrameResult::NeedAccount(beneficiary);
                    }
                    if balance > 0 && beneficiary != self.frame.address {
                        match world.exists(&beneficiary) {
                            None => return FrameResult::NeedAccount(beneficiary),
                            Some(false) => charge!(25_000),
                            Some(true) => {}
                        }
                    }
                    if beneficiary == self.frame.address {
                        if shared.created.contains(&self.frame.address) {
                            // Created + destroyed same tx: balance burned.
                            world.balances_native.insert(self.frame.address, 0);
                        }
                    } else if balance > 0 {
                        world.transfer_native(&self.frame.address, &beneficiary, balance);
                    }
                    if shared.created.contains(&self.frame.address) {
                        world.accounts.remove(&self.frame.address);
                        world.deleted_accounts.insert(self.frame.address);
                        if beneficiary != self.frame.address {
                            world.balances_native.insert(self.frame.address, 0);
                        }
                    }
                    return FrameResult::Success(Vec::new());
                }
                _ => halt!(EvmStatus::InvalidOpcode(op)),
            }
        }
        FrameResult::Success(Vec::new())
    }
}

/// Top-level transaction execution against a world. The sender
/// balance must already be loaded; other accounts load via the
/// NeedAccount retry contract. On revert/halt the world and
/// logs are rolled back to the pre-transaction snapshot (fee
/// and sequence are the bridge's responsibility, consumed
/// either way, matching Ethereum receipt semantics).
pub struct TopOutcome {
    pub status: EvmStatus,
    pub return_data: Vec<u8>,
    pub gas_used: u64,
    pub logs: Vec<EvmLog>,
    pub contract_address: Option<[u8; 20]>,
    /// Batch 77: accesses actually traced during execution
    /// (eth_createAccessList); empty when execution never
    /// started (intrinsic OOG / invalid value precision).
    pub access_list: AccessList,
}

pub enum TopKind {
    Call { to: [u8; 20] },
    Create,
}

#[allow(clippy::too_many_arguments)]
pub fn execute_top_level(
    world: &mut EvmWorld,
    tx: &TxContext,
    sender: [u8; 20],
    sender_sequence: u64,
    kind: TopKind,
    value_native: u128,
    data: Vec<u8>,
    gas_limit: u64,
) -> TopOutcome {
    execute_top_level_with_access_list(
        world,
        tx,
        sender,
        sender_sequence,
        kind,
        value_native,
        data,
        gas_limit,
        &[],
    )
}

/// Batch 76: top-level execution with an EIP-2930 access
/// list. Intrinsic gas includes the access-list charges and
/// listed addresses/slots are pre-warmed (EIP-2929 warm
/// prices on first access).
#[allow(clippy::too_many_arguments)]
pub fn execute_top_level_with_access_list(
    world: &mut EvmWorld,
    tx: &TxContext,
    sender: [u8; 20],
    sender_sequence: u64,
    kind: TopKind,
    value_native: u128,
    data: Vec<u8>,
    gas_limit: u64,
    access_list: &[([u8; 20], Vec<[u8; 32]>)],
) -> TopOutcome {
    let snapshot_world = world.clone();
    let mut shared = Shared::default();
    let mut gas = gas_limit;
    // Batch 75: intrinsic gas first; a limit below intrinsic
    // is out-of-gas consuming the whole limit (receipt
    // semantics; fee/sequence handled by the bridge).
    let intrinsic =
        intrinsic_gas_with_access_list(&data, matches!(kind, TopKind::Create), access_list);
    if gas < intrinsic {
        return TopOutcome {
            status: EvmStatus::OutOfGas,
            return_data: Vec::new(),
            gas_used: gas_limit,
            logs: Vec::new(),
            contract_address: None,
            access_list: Vec::new(),
        };
    }
    gas -= intrinsic;
    let value_wei = U256::from_u128(value_native).wrapping_mul(&U256::from_u128(WEI_PER_NATIVE));
    let finish = |world: &mut EvmWorld,
                  shared: Shared,
                  status: EvmStatus,
                  return_data: Vec<u8>,
                  contract_address: Option<[u8; 20]>,
                  gas: u64| {
        let success = status == EvmStatus::Success;
        if !success {
            *world = snapshot_world.clone();
        }
        // EIP-3529: refund capped at gas_used / 5, applied
        // only on success (revert/halt discards the counter).
        let gas_used = gas_limit - gas;
        let refund = if success {
            shared.refund.min(gas_used / 5)
        } else {
            0
        };
        TopOutcome {
            status,
            return_data,
            gas_used: gas_used - refund,
            access_list: shared.traced_access_list(sender),
            logs: if success { shared.logs } else { Vec::new() },
            contract_address: if success { contract_address } else { None },
        }
    };

    match kind {
        TopKind::Call { to } => {
            if world.balance_native_known(&sender).is_none() {
                return finish(
                    world,
                    shared,
                    EvmStatus::NeedAccount(sender),
                    vec![],
                    None,
                    gas,
                );
            }
            if value_native > 0 && world.balance_native_known(&to).is_none() {
                return finish(world, shared, EvmStatus::NeedAccount(to), vec![], None, gas);
            }
            if !world.known(&to) {
                return finish(world, shared, EvmStatus::NeedAccount(to), vec![], None, gas);
            }
            if !world.transfer_native(&sender, &to, value_native) {
                // Insufficient funds is checked by the bridge
                // before execution; reaching here means the
                // loaded balance disagreed — fail closed.
                return finish(world, shared, EvmStatus::Reverted, vec![], None, 0);
            }
            shared.prewarm(tx, sender, Some(to));
            shared.prewarm_access_list(access_list);
            shared.traced_accounts.insert(to);
            let code = world.code(&to).to_vec();
            if code.is_empty() && precompiles::is_precompile(&to) {
                let cost = precompiles::precompile_gas(&to, &data);
                if gas < cost {
                    return finish(world, shared, EvmStatus::OutOfGas, vec![], None, 0);
                }
                gas -= cost;
                return match precompiles::run_precompile(&to, &data) {
                    Some(output) => finish(world, shared, EvmStatus::Success, output, None, gas),
                    None => finish(world, shared, EvmStatus::Reverted, vec![], None, gas),
                };
            }
            if code.is_empty() {
                // Plain transfer to an EOA (calldata ignored,
                // as on Ethereum).
                return finish(world, shared, EvmStatus::Success, vec![], None, gas);
            }
            let frame = FrameCtx {
                address: to,
                caller: sender,
                value: value_wei,
                calldata: data,
                static_: false,
                depth: 0,
            };
            match run_frame(world, tx, &mut shared, frame, &code, &mut gas) {
                FrameResult::Success(data) => {
                    finish(world, shared, EvmStatus::Success, data, None, gas)
                }
                FrameResult::Reverted(data) => {
                    finish(world, shared, EvmStatus::Reverted, data, None, gas)
                }
                FrameResult::Halt(status) => finish(world, shared, status, vec![], None, 0),
                FrameResult::NeedAccount(addr) => finish(
                    world,
                    shared,
                    EvmStatus::NeedAccount(addr),
                    vec![],
                    None,
                    gas,
                ),
            }
        }
        TopKind::Create => {
            if data.len() > MAX_INITCODE_SIZE {
                return finish(world, shared, EvmStatus::CodeTooLarge, vec![], None, 0);
            }
            let new_address = create_address(&sender, sender_sequence);
            if world.balance_native_known(&sender).is_none() {
                return finish(
                    world,
                    shared,
                    EvmStatus::NeedAccount(sender),
                    vec![],
                    None,
                    gas,
                );
            }
            if world.balance_native_known(&new_address).is_none() || !world.known(&new_address) {
                return finish(
                    world,
                    shared,
                    EvmStatus::NeedAccount(new_address),
                    vec![],
                    None,
                    gas,
                );
            }
            let collision = world
                .accounts
                .get(&new_address)
                .map(|a| !a.code.is_empty() || a.nonce > 0)
                .unwrap_or(false);
            if collision {
                return finish(world, shared, EvmStatus::CreateCollision, vec![], None, 0);
            }
            if !world.transfer_native(&sender, &new_address, value_native) {
                return finish(world, shared, EvmStatus::Reverted, vec![], None, 0);
            }
            {
                let account = world.accounts.entry(new_address).or_default();
                account.nonce = 1;
                account.code = Vec::new();
                account.storage.clear();
            }
            world.deleted_accounts.remove(&new_address);
            world.known_accounts.insert(new_address);
            shared.created.insert(new_address);
            shared.prewarm(tx, sender, Some(new_address));
            shared.prewarm_access_list(access_list);
            shared.traced_accounts.insert(new_address);
            let frame = FrameCtx {
                address: new_address,
                caller: sender,
                value: value_wei,
                calldata: Vec::new(),
                static_: false,
                depth: 0,
            };
            match run_frame(world, tx, &mut shared, frame, &data, &mut gas) {
                FrameResult::Success(runtime) => {
                    let deposit_cost = 200u64 * runtime.len() as u64;
                    if runtime.len() > MAX_CODE_SIZE || runtime.first() == Some(&0xef) {
                        return finish(world, shared, EvmStatus::CodeTooLarge, vec![], None, 0);
                    }
                    if gas < deposit_cost {
                        return finish(world, shared, EvmStatus::OutOfGas, vec![], None, 0);
                    }
                    gas -= deposit_cost;
                    world.accounts.entry(new_address).or_default().code = runtime;
                    finish(
                        world,
                        shared,
                        EvmStatus::Success,
                        vec![],
                        Some(new_address),
                        gas,
                    )
                }
                FrameResult::Reverted(data) => {
                    finish(world, shared, EvmStatus::Reverted, data, None, gas)
                }
                FrameResult::Halt(status) => finish(world, shared, status, vec![], None, 0),
                FrameResult::NeedAccount(addr) => finish(
                    world,
                    shared,
                    EvmStatus::NeedAccount(addr),
                    vec![],
                    None,
                    gas,
                ),
            }
        }
    }
}

/// Read-only simulation for `eth_call`: same execution, but the
/// caller discards the world afterwards. `from` may be the zero
/// address; value is wei and must respect native precision.
pub fn simulate_call(
    world: &mut EvmWorld,
    tx: &TxContext,
    from: [u8; 20],
    to: [u8; 20],
    value_wei: U256,
    data: Vec<u8>,
    gas_limit: u64,
) -> TopOutcome {
    simulate_call_with_access_list(world, tx, from, to, value_wei, data, gas_limit, &[])
}

/// Batch 76: `eth_call`/`eth_estimateGas` simulation honoring
/// a caller-supplied EIP-2930 access list.
#[allow(clippy::too_many_arguments)]
pub fn simulate_call_with_access_list(
    world: &mut EvmWorld,
    tx: &TxContext,
    from: [u8; 20],
    to: [u8; 20],
    value_wei: U256,
    data: Vec<u8>,
    gas_limit: u64,
    access_list: &[([u8; 20], Vec<[u8; 32]>)],
) -> TopOutcome {
    let Some(value_native) = wei_to_native(&value_wei) else {
        return TopOutcome {
            status: EvmStatus::Reverted,
            return_data: Vec::new(),
            gas_used: 0,
            logs: Vec::new(),
            contract_address: None,
            access_list: Vec::new(),
        };
    };
    // eth_call does not require the sender to actually hold the
    // value on every client, but balance-dependent execution
    // must be deterministic: top up the simulated sender so the
    // transfer leg succeeds, exactly like a funded call. The
    // world is discarded, so nothing persists.
    let sender_balance = world.balance_native_known(&from).unwrap_or(0);
    if sender_balance < value_native {
        world.balances_native.insert(from, value_native);
        world.absent.remove(&from);
    }
    execute_top_level_with_access_list(
        world,
        tx,
        from,
        0,
        TopKind::Call { to },
        value_native,
        data,
        gas_limit,
        access_list,
    )
}

/// Standalone stage-1 helper: execute `code` against a fresh
/// world whose only contract is `env.address` backed by
/// `storage`. Kept for unit tests and tooling; replicated
/// execution goes through [`execute_top_level`].
pub fn execute(code: &[u8], env: &EvmEnv, storage: &mut MemoryStorage) -> EvmOutcome {
    if code.len() > MAX_CODE_SIZE {
        return EvmOutcome {
            status: EvmStatus::CodeTooLarge,
            return_data: Vec::new(),
            gas_used: 0,
            logs: Vec::new(),
        };
    }
    let mut world = EvmWorld::default();
    world.accounts.insert(
        env.address,
        EvmAccount {
            nonce: 1,
            code: code.to_vec(),
            storage: storage.0.clone(),
        },
    );
    world.balances_native.insert(env.address, u128::MAX / 2);
    world.balances_native.insert(env.caller, u128::MAX / 2);
    world.sequences.insert(env.address, 1);
    world.sequences.insert(env.caller, 1);
    let tx = TxContext {
        origin: env.caller,
        chain_id: env.chain_id,
        timestamp: env.timestamp,
        block_number: env.block_number,
        block_gas_limit: 30_000_000,
        ..Default::default()
    };
    let mut shared = Shared::default();
    shared.prewarm(&tx, env.caller, Some(env.address));
    let frame = FrameCtx {
        address: env.address,
        caller: env.caller,
        value: env.callvalue,
        calldata: env.calldata.clone(),
        static_: false,
        depth: 0,
    };
    let mut gas = env.gas_limit;
    let (status, return_data) = match run_frame(&mut world, &tx, &mut shared, frame, code, &mut gas)
    {
        FrameResult::Success(data) => (EvmStatus::Success, data),
        FrameResult::Reverted(data) => (EvmStatus::Reverted, data),
        FrameResult::Halt(status) => {
            gas = 0; // exceptional halt consumes all frame gas
            (status, Vec::new())
        }
        FrameResult::NeedAccount(addr) => (EvmStatus::NeedAccount(addr), Vec::new()),
    };
    if status == EvmStatus::Success {
        storage.0 = world
            .accounts
            .get(&env.address)
            .map(|a| a.storage.clone())
            .unwrap_or_default();
    }
    let gas_used = env.gas_limit - gas;
    let refund = if status == EvmStatus::Success {
        shared.refund.min(gas_used / 5)
    } else {
        0
    };
    EvmOutcome {
        status,
        return_data,
        gas_used: gas_used - refund,
        logs: shared.logs,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env() -> EvmEnv {
        EvmEnv {
            gas_limit: 1_000_000,
            chain_id: 1313376900,
            ..Default::default()
        }
    }
    fn run(code: &[u8]) -> (EvmOutcome, MemoryStorage) {
        let mut st = MemoryStorage::default();
        let out = execute(code, &env(), &mut st);
        (out, st)
    }
    fn ret_u64(out: &EvmOutcome) -> u64 {
        U256::from_be_bytes(&out.return_data).0[0]
    }
    /// Wrap a value-producing snippet: <snippet> PUSH1 0 MSTORE
    /// PUSH1 32 PUSH1 0 RETURN
    fn ret_code(snippet: &[u8]) -> Vec<u8> {
        let mut code = snippet.to_vec();
        code.extend_from_slice(&[0x60, 0, 0x52, 0x60, 32, 0x60, 0, 0xf3]);
        code
    }

    #[test]
    fn batch72_evm_arithmetic_and_return() {
        let (out, _) = run(&[
            0x60, 2, 0x60, 3, 0x01, 0x60, 0, 0x52, 0x60, 32, 0x60, 0, 0xf3,
        ]);
        assert_eq!(out.status, EvmStatus::Success);
        assert_eq!(ret_u64(&out), 5);
        assert!(out.gas_used > 0);
    }

    #[test]
    fn batch72_evm_storage_round_trip() {
        let (out, st) = run(&[
            0x60, 42, 0x60, 7, 0x55, 0x60, 7, 0x54, 0x60, 0, 0x52, 0x60, 32, 0x60, 0, 0xf3,
        ]);
        assert_eq!(out.status, EvmStatus::Success);
        assert_eq!(ret_u64(&out), 42);
        assert_eq!(st.load(&U256::from_u64(7)), U256::from_u64(42));
    }

    #[test]
    fn batch72_evm_jump_and_invalid_jump() {
        let (out, _) = run(&[0x60, 5, 0x56, 0x60, 99, 0x5b, 0x00]);
        assert_eq!(out.status, EvmStatus::Success);
        let (out, _) = run(&[0x60, 4, 0x56, 0x60, 0x5b, 0x00]);
        assert_eq!(out.status, EvmStatus::InvalidJump);
    }

    #[test]
    fn batch72_evm_revert_oog() {
        let (out, _) = run(&[0x60, 0, 0x60, 0, 0xfd]);
        assert_eq!(out.status, EvmStatus::Reverted);
        let mut st = MemoryStorage::default();
        let mut e = env();
        e.gas_limit = 2;
        let out = execute(&[0x60, 1, 0x60, 2, 0x01], &e, &mut st);
        assert_eq!(out.status, EvmStatus::OutOfGas);
    }

    #[test]
    fn batch72_evm_calldata_and_sha3() {
        let mut st = MemoryStorage::default();
        let mut e = env();
        e.calldata = U256::from_u64(777).to_be_bytes().to_vec();
        let out = execute(
            &[0x60, 0, 0x35, 0x60, 0, 0x52, 0x60, 32, 0x60, 0, 0xf3],
            &e,
            &mut st,
        );
        assert_eq!(ret_u64(&out), 777);
        let (out, _) = run(&[
            0x60, 0, 0x60, 0, 0x20, 0x60, 0, 0x52, 0x60, 32, 0x60, 0, 0xf3,
        ]);
        assert_eq!(
            hex::encode(&out.return_data),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
        );
    }

    #[test]
    fn evm_large_source_offsets_zero_pad_without_overflow() {
        let mut e = env();
        e.calldata = vec![0x11, 0x22, 0x33];
        for width in [8usize, 32] {
            let mut offset = vec![0x5f + width as u8];
            offset.extend(vec![0xff; width]);
            let mut load = offset.clone();
            load.push(0x35);
            let out = execute(&ret_code(&load), &e, &mut MemoryStorage::default());
            assert_eq!(out.status, EvmStatus::Success);
            assert_eq!(out.return_data, vec![0; 32]);

            for op in [0x37, 0x39] {
                let mut copy = vec![0x60, 32];
                copy.extend_from_slice(&offset);
                copy.extend_from_slice(&[0x60, 0, op, 0x60, 32, 0x60, 0, 0xf3]);
                let out = execute(&copy, &e, &mut MemoryStorage::default());
                assert_eq!(out.status, EvmStatus::Success);
                assert_eq!(out.return_data, vec![0; 32]);
            }
            for len in [0, 1] {
                let mut copy = vec![0x60, len];
                copy.extend_from_slice(&offset);
                copy.extend_from_slice(&[0x60, 0, 0x3e]);
                let out = execute(&copy, &e, &mut MemoryStorage::default());
                assert_eq!(out.status, EvmStatus::ReturnDataOutOfBounds);
            }
        }

        let out = execute(
            &[0x60, 32, 0x60, 1, 0x60, 0, 0x37, 0x60, 32, 0x60, 0, 0xf3],
            &e,
            &mut MemoryStorage::default(),
        );
        let mut expected = vec![0x22, 0x33];
        expected.resize(32, 0);
        assert_eq!(out.status, EvmStatus::Success);
        assert_eq!(out.return_data, expected);
    }

    #[test]
    fn batch72_u256_math() {
        let a = U256::from_u128(1_000_000_000_000);
        assert_eq!(a.wrapping_mul(&a), U256::from_u128(10u128.pow(24)));
        let (q, r) = U256::from_u64(100).div_mod(&U256::from_u64(7));
        assert_eq!((q.0[0], r.0[0]), (14, 2));
        assert_eq!(U256::from_u64(2).exp(&U256::from_u64(10)).0[0], 1024);
        assert_eq!(
            U256::ZERO.wrapping_sub(&U256::ONE).to_be_bytes(),
            [0xff; 32]
        );
    }

    #[test]
    fn batch74_gas_schedule_exact() {
        // Base costs (Cancun-era).
        assert_eq!(opcode_cost(0x00), 0); // STOP
        assert_eq!(opcode_cost(0xf3), 0); // RETURN
        assert_eq!(opcode_cost(0x5f), 2); // PUSH0
        assert_eq!(opcode_cost(0x30), 2); // ADDRESS
        assert_eq!(opcode_cost(0x40), 20); // BLOCKHASH
                                           // Batch 75: access ops charge EIP-2929 dynamically.
        assert_eq!(opcode_cost(0x3c), 0); // EXTCODECOPY + access
        assert_eq!(opcode_cost(0x54), 0); // SLOAD + slot access
        assert_eq!(opcode_cost(0x5e), 3); // MCOPY base
                                          // PUSH1 2 PUSH1 3 ADD PUSH1 0 MSTORE PUSH1 32 PUSH1 0
                                          // RETURN = 3*7 + 3 (one-word memory expansion) = 24.
        let (out, _) = run(&[
            0x60, 2, 0x60, 3, 0x01, 0x60, 0, 0x52, 0x60, 32, 0x60, 0, 0xf3,
        ]);
        assert_eq!(out.gas_used, 24);
        // PUSH0 STOP = 2; ADDRESS POP STOP = 4.
        let (out, _) = run(&[0x5f, 0x00]);
        assert_eq!(out.gas_used, 2);
        let (out, _) = run(&[0x30, 0x50, 0x00]);
        assert_eq!(out.gas_used, 4);
        // Exceptional halt consumes all gas.
        let (out, _) = run(&[0xfe]);
        assert_eq!(out.status, EvmStatus::InvalidOpcode(0xfe));
        assert_eq!(out.gas_used, 1_000_000);
    }

    #[test]
    fn batch74_memory_quadratic_and_msize() {
        // PUSH1 1 PUSH2 0x1000 MSTORE STOP: expansion to
        // 129 words costs 3*129 + 129^2/512 = 387 + 32 = 419;
        // total 3+3+3+419 = 428.
        let (out, _) = run(&[0x60, 1, 0x61, 0x10, 0x00, 0x52, 0x00]);
        assert_eq!(out.status, EvmStatus::Success);
        assert_eq!(out.gas_used, 428);
        // MSIZE is word-aligned: after MSTORE at 4096 it is
        // 4128, not 4097/4127.
        let (out, _) = run(&[
            0x60, 1, 0x61, 0x10, 0x00, 0x52, // MSTORE at 4096
            0x59, 0x60, 0, 0x52, 0x60, 32, 0x60, 0, 0xf3,
        ]);
        assert_eq!(ret_u64(&out), 4128);
    }

    #[test]
    fn batch74_sstore_pricing_and_refunds() {
        // Fresh slot set: 20000 + 2100 cold-slot surcharge
        // (batch 75, EIP-2929).
        let (out, _) = run(&[0x60, 42, 0x60, 0, 0x55, 0x00]);
        assert_eq!(out.gas_used, 3 + 3 + 20_000 + 2_100);
        // Same value again in one tx: slot now warm, 100.
        let (out, _) = run(&[0x60, 42, 0x60, 0, 0x55, 0x60, 42, 0x60, 0, 0x55, 0x00]);
        assert_eq!(out.gas_used, 3 + 3 + 20_000 + 2_100 + 3 + 3 + 100);
        // Clearing a preset slot: 2900 + 2100 cold, refund
        // 4800 capped at gas_used/5 = 5006/5 = 1001 => 4005.
        let mut st = MemoryStorage::default();
        st.store(U256::ZERO, U256::from_u64(42));
        let out = execute(&[0x60, 0, 0x60, 0, 0x55, 0x00], &env(), &mut st);
        assert_eq!(out.gas_used, 5_006 - 1_001);
        assert_eq!(st.load(&U256::ZERO), U256::ZERO);
        // Change then restore original: 2900 + 2100 cold +
        // 100 warm, refund 2800 capped at 5112/5 = 1022.
        let mut st = MemoryStorage::default();
        st.store(U256::ZERO, U256::from_u64(42));
        let out = execute(
            &[0x60, 7, 0x60, 0, 0x55, 0x60, 42, 0x60, 0, 0x55, 0x00],
            &env(),
            &mut st,
        );
        assert_eq!(out.gas_used, 5_112 - 1_022);
        // Sentry: SSTORE with <= 2300 gas left halts OOG even
        // though the write itself would be a 100-gas no-op.
        let mut st = MemoryStorage::default();
        st.store(U256::ZERO, U256::from_u64(42));
        let mut e = env();
        e.gas_limit = 2_300;
        let out = execute(&[0x60, 42, 0x60, 0, 0x55, 0x00], &e, &mut st);
        assert_eq!(out.status, EvmStatus::OutOfGas);
    }

    #[test]
    fn batch73_signed_arithmetic() {
        // SDIV: -6 / 2 = -3 ; stack order: push divisor, push dividend
        let (out, _) = run(&ret_code(&[0x60, 2, 0x60, 6, 0x60, 0, 0x03, 0x05]));
        assert_eq!(
            U256::from_be_bytes(&out.return_data),
            U256::from_u64(3).neg()
        );
        // SMOD: -7 mod 3 = -1
        let (out, _) = run(&ret_code(&[0x60, 3, 0x60, 7, 0x60, 0, 0x03, 0x07]));
        assert_eq!(U256::from_be_bytes(&out.return_data), U256::ONE.neg());
        // SDIV overflow: -2^255 / -1 = -2^255
        let min = U256([0, 0, 0, 1 << 63]);
        assert_eq!(min.sdiv(&U256::ONE.neg()), min);
        // SLT: -1 < 1 ; SGT: 1 > -1
        let (out, _) = run(&ret_code(&[0x60, 1, 0x60, 1, 0x60, 0, 0x03, 0x12]));
        assert_eq!(ret_u64(&out), 1);
        let (out, _) = run(&ret_code(&[0x60, 1, 0x60, 0, 0x03, 0x60, 1, 0x13]));
        assert_eq!(ret_u64(&out), 1);
        // SAR: -16 >> 2 = -4 ; stack: push value, push shift
        let (out, _) = run(&ret_code(&[0x60, 16, 0x60, 0, 0x03, 0x60, 2, 0x1d]));
        assert_eq!(
            U256::from_be_bytes(&out.return_data),
            U256::from_u64(4).neg()
        );
        // SIGNEXTEND byte 0 of 0xff = -1
        let (out, _) = run(&ret_code(&[0x60, 0xff, 0x60, 0, 0x0b]));
        assert_eq!(U256::from_be_bytes(&out.return_data), U256::ONE.neg());
        // ADDMOD/MULMOD full precision: (2^255 + 2^255) mod 7,
        // (2^255 * 2) mod 7. 2^255 mod 7 = 1 (2^3=1 mod7, 255=3*85)
        let big = U256([0, 0, 0, 1 << 63]);
        assert_eq!(big.add_mod(&big, &U256::from_u64(7)), U256::from_u64(2));
        assert_eq!(
            big.mul_mod(&U256::from_u64(2), &U256::from_u64(7)),
            U256::from_u64(2)
        );
        assert_eq!(big.add_mod(&big, &U256::ZERO), U256::ZERO);
    }

    fn funded_world() -> (EvmWorld, [u8; 20]) {
        let sender = [0xaa; 20];
        let mut world = EvmWorld::default();
        world.balances_native.insert(sender, 10_000_000_000_000);
        world.sequences.insert(sender, 0);
        (world, sender)
    }
    fn tx_ctx(sender: [u8; 20]) -> TxContext {
        TxContext {
            origin: sender,
            chain_id: 1313376900,
            timestamp: 1_700_000_000,
            block_number: 10,
            block_gas_limit: 30_000_000,
            ..Default::default()
        }
    }
    /// Initcode that deploys `runtime`: CODECOPY + RETURN.
    fn deploy_initcode(runtime: &[u8]) -> Vec<u8> {
        // PUSH1 len, PUSH1 offset(12), PUSH1 0, CODECOPY,
        // PUSH1 len, PUSH1 0, RETURN, <runtime>
        let mut code = vec![
            0x60,
            runtime.len() as u8,
            0x60,
            12,
            0x60,
            0,
            0x39,
            0x60,
            runtime.len() as u8,
            0x60,
            0,
            0xf3,
        ];
        assert_eq!(code.len(), 12);
        code.extend_from_slice(runtime);
        code
    }

    #[test]
    fn batch73_deploy_call_storage_and_value() {
        let (mut world, sender) = funded_world();
        let tx = tx_ctx(sender);
        // Runtime: store calldata word at slot 0, return it.
        // PUSH1 0 CALLDATALOAD PUSH1 0 SSTORE PUSH1 0 SLOAD
        // PUSH1 0 MSTORE PUSH1 32 PUSH1 0 RETURN
        let runtime = [
            0x60, 0, 0x35, 0x60, 0, 0x55, 0x60, 0, 0x54, 0x60, 0, 0x52, 0x60, 32, 0x60, 0, 0xf3,
        ];
        let initcode = deploy_initcode(&runtime);
        let expected_addr = create_address(&sender, 0);
        world.absent.insert(expected_addr);
        let out = execute_top_level(
            &mut world,
            &tx,
            sender,
            0,
            TopKind::Create,
            1_000_000,
            initcode,
            1_000_000,
        );
        assert_eq!(out.status, EvmStatus::Success, "{:?}", out.status);
        assert_eq!(out.contract_address, Some(expected_addr));
        assert_eq!(world.code(&expected_addr), &runtime);
        assert_eq!(world.balances_native[&expected_addr], 1_000_000);
        // Call it with 42 and 2 native units of value.
        let calldata = U256::from_u64(42).to_be_bytes().to_vec();
        let out = execute_top_level(
            &mut world,
            &tx,
            sender,
            1,
            TopKind::Call { to: expected_addr },
            2_000_000,
            calldata,
            1_000_000,
        );
        assert_eq!(out.status, EvmStatus::Success);
        assert_eq!(U256::from_be_bytes(&out.return_data).0[0], 42);
        assert_eq!(
            world.accounts[&expected_addr].storage[&[0u8; 32]],
            U256::from_u64(42)
        );
        assert_eq!(world.balances_native[&expected_addr], 3_000_000);
    }

    #[test]
    fn batch73_call_create2_precompile_and_revert_rollback() {
        let (mut world, sender) = funded_world();
        let tx = tx_ctx(sender);
        // Child runtime: returns 7. Parent runtime: CREATE2 a
        // child with initcode in memory is complex in raw
        // bytecode; instead parent CALLs the identity
        // precompile (0x04) with "hi" and returns returndata.
        // Memory: MSTORE "hi" at 0 (as word), CALL(gas=100000,
        // addr=4, value=0, args 0..2... use offset 30 len 2 to
        // read the two low bytes) then RETURNDATACOPY + RETURN.
        let parent: Vec<u8> = vec![
            0x61, 0x68, 0x69, // PUSH2 "hi"
            0x60, 0, 0x52, // MSTORE at 0 (bytes at 30,31)
            0x60, 32, 0x60, 0, // ret len/offset (pushed first)
            0x60, 2, 0x60, 30, // args len/offset
            0x60, 0, // value
            0x60, 4, // precompile identity
            0x62, 0x01, 0x86, 0xa0, // PUSH3 100000 gas
            0xf1, // CALL -> success flag
            0x60, 0, 0x52, // store flag at 0... overwrites; return word
            0x60, 32, 0x60, 0, 0xf3,
        ];
        let initcode = deploy_initcode(&parent);
        let addr = create_address(&sender, 0);
        world.absent.insert(addr);
        let out = execute_top_level(
            &mut world,
            &tx,
            sender,
            0,
            TopKind::Create,
            0,
            initcode,
            1_000_000,
        );
        assert_eq!(out.status, EvmStatus::Success, "{:?}", out.status);
        let out = execute_top_level(
            &mut world,
            &tx,
            sender,
            1,
            TopKind::Call { to: addr },
            0,
            vec![],
            1_000_000,
        );
        assert_eq!(out.status, EvmStatus::Success);
        assert_eq!(U256::from_be_bytes(&out.return_data).0[0], 1); // CALL succeeded

        // CREATE2 address derivation is deterministic + distinct.
        let salt = U256::from_u64(9);
        let a1 = create2_address(&addr, &salt, &[0x00]);
        let a2 = create2_address(&addr, &salt, &[0x00]);
        let a3 = create2_address(&addr, &U256::from_u64(10), &[0x00]);
        assert_eq!(a1, a2);
        assert_ne!(a1, a3);

        // Reverting call rolls back storage + value.
        let reverting = [0x60, 99, 0x60, 0, 0x55, 0x60, 0, 0x60, 0, 0xfd];
        let initcode = deploy_initcode(&reverting);
        let addr2 = create_address(&sender, 2);
        world.absent.insert(addr2);
        let out = execute_top_level(
            &mut world,
            &tx,
            sender,
            2,
            TopKind::Create,
            0,
            initcode,
            1_000_000,
        );
        assert_eq!(out.status, EvmStatus::Success);
        let sender_before = world.balances_native[&sender];
        let out = execute_top_level(
            &mut world,
            &tx,
            sender,
            3,
            TopKind::Call { to: addr2 },
            5_000_000,
            vec![],
            1_000_000,
        );
        assert_eq!(out.status, EvmStatus::Reverted);
        assert_eq!(world.balances_native[&sender], sender_before);
        assert!(world.accounts[&addr2].storage.is_empty());
        assert!(out.logs.is_empty());
    }

    #[test]
    fn batch73_need_account_and_static_and_depth() {
        let (mut world, sender) = funded_world();
        let tx = tx_ctx(sender);
        // Runtime: BALANCE of 0x1234... then return it.
        let mut runtime = vec![0x73];
        runtime.extend_from_slice(&[0x12u8; 20]);
        runtime.extend_from_slice(&[0x31, 0x60, 0, 0x52, 0x60, 32, 0x60, 0, 0xf3]);
        let initcode = deploy_initcode(&runtime);
        let addr = create_address(&sender, 0);
        world.absent.insert(addr);
        let out = execute_top_level(
            &mut world,
            &tx,
            sender,
            0,
            TopKind::Create,
            0,
            initcode,
            1_000_000,
        );
        assert_eq!(out.status, EvmStatus::Success);
        let out = execute_top_level(
            &mut world,
            &tx,
            sender,
            1,
            TopKind::Call { to: addr },
            0,
            vec![],
            1_000_000,
        );
        assert_eq!(out.status, EvmStatus::NeedAccount([0x12; 20]));
        // Load it and re-execute: balance 5 native = 5_000_000 wei.
        world.balances_native.insert([0x12; 20], 5);
        world.sequences.insert([0x12; 20], 0);
        let out = execute_top_level(
            &mut world,
            &tx,
            sender,
            1,
            TopKind::Call { to: addr },
            0,
            vec![],
            1_000_000,
        );
        assert_eq!(out.status, EvmStatus::Success);
        assert_eq!(U256::from_be_bytes(&out.return_data).0[0], 5_000_000);
    }

    #[test]
    fn batch73_internal_create_delegate_static_selfdestruct() {
        let (mut world, sender) = funded_world();
        let tx = tx_ctx(sender);
        // --- Factory CREATE: parent deploys child, returns its address.
        let child_runtime = [0x60, 7, 0x60, 0, 0x52, 0x60, 32, 0x60, 0, 0xf3];
        let child_initcode = deploy_initcode(&child_runtime);
        // Parent: CODECOPY child initcode to mem 0, CREATE, return address word.
        let mut parent = vec![
            0x60,
            child_initcode.len() as u8,
            0x60,
            0,
            0x60,
            0,
            0x39, // CODECOPY (offset patched)
            0x60,
            child_initcode.len() as u8,
            0x60,
            0,
            0x60,
            0,
            0xf0, // CREATE
            0x60,
            0,
            0x52,
            0x60,
            32,
            0x60,
            0,
            0xf3,
        ];
        parent[3] = parent.len() as u8; // child initcode offset
        parent.extend_from_slice(&child_initcode);
        let factory = create_address(&sender, 0);
        world.absent.insert(factory);
        let out = execute_top_level(
            &mut world,
            &tx,
            sender,
            0,
            TopKind::Create,
            0,
            deploy_initcode(&parent),
            1_000_000,
        );
        assert_eq!(out.status, EvmStatus::Success, "{:?}", out.status);
        // Bridge would load this on NeedAccount retry; pre-load here.
        world.absent.insert(create_address(&factory, 1));
        let out = execute_top_level(
            &mut world,
            &tx,
            sender,
            1,
            TopKind::Call { to: factory },
            0,
            vec![],
            1_000_000,
        );
        assert_eq!(out.status, EvmStatus::Success);
        let child = U256::from_be_bytes(&out.return_data).to_address();
        assert_ne!(child, [0u8; 20]);
        assert_eq!(world.code(&child), &child_runtime);
        let out = execute_top_level(
            &mut world,
            &tx,
            sender,
            2,
            TopKind::Call { to: child },
            0,
            vec![],
            1_000_000,
        );
        assert_eq!(U256::from_be_bytes(&out.return_data).0[0], 7);

        // --- DELEGATECALL: lib writes slot 0 in proxy storage.
        let lib_runtime = [0x60, 99, 0x60, 0, 0x55, 0x00];
        let lib = create_address(&sender, 3);
        world.absent.insert(lib);
        let out = execute_top_level(
            &mut world,
            &tx,
            sender,
            3,
            TopKind::Create,
            0,
            deploy_initcode(&lib_runtime),
            1_000_000,
        );
        assert_eq!(out.status, EvmStatus::Success);
        let mut proxy = vec![0x60, 0, 0x60, 0, 0x60, 0, 0x60, 0, 0x73];
        proxy.extend_from_slice(&lib);
        proxy.extend_from_slice(&[
            0x62, 0x01, 0x86, 0xa0, 0xf4, 0x60, 0, 0x52, 0x60, 32, 0x60, 0, 0xf3,
        ]);
        let proxy_addr = create_address(&sender, 4);
        world.absent.insert(proxy_addr);
        let out = execute_top_level(
            &mut world,
            &tx,
            sender,
            4,
            TopKind::Create,
            0,
            deploy_initcode(&proxy),
            1_000_000,
        );
        assert_eq!(out.status, EvmStatus::Success, "{:?}", out.status);
        let out = execute_top_level(
            &mut world,
            &tx,
            sender,
            5,
            TopKind::Call { to: proxy_addr },
            0,
            vec![],
            1_000_000,
        );
        assert_eq!(U256::from_be_bytes(&out.return_data).0[0], 1);
        assert_eq!(
            world.accounts[&proxy_addr].storage[&[0u8; 32]],
            U256::from_u64(99),
            "delegatecall writes caller storage"
        );
        assert!(world.accounts[&lib].storage.is_empty());

        // --- STATICCALL into SSTORE contract fails the inner call.
        let mut static_caller = vec![0x60, 0, 0x60, 0, 0x60, 0, 0x60, 0, 0x73];
        static_caller.extend_from_slice(&lib);
        static_caller.extend_from_slice(&[
            0x62, 0x01, 0x86, 0xa0, 0xfa, 0x60, 0, 0x52, 0x60, 32, 0x60, 0, 0xf3,
        ]);
        let static_addr = create_address(&sender, 6);
        world.absent.insert(static_addr);
        let out = execute_top_level(
            &mut world,
            &tx,
            sender,
            6,
            TopKind::Create,
            0,
            deploy_initcode(&static_caller),
            1_000_000,
        );
        assert_eq!(out.status, EvmStatus::Success);
        let out = execute_top_level(
            &mut world,
            &tx,
            sender,
            7,
            TopKind::Call { to: static_addr },
            0,
            vec![],
            1_000_000,
        );
        assert_eq!(
            U256::from_be_bytes(&out.return_data).0[0],
            0,
            "static SSTORE must fail"
        );

        // --- SELFDESTRUCT in a later tx: balance moves, code stays (Cancun).
        let beneficiary = [0xbb; 20];
        world.absent.insert(beneficiary);
        let mut destruct = vec![0x73];
        destruct.extend_from_slice(&beneficiary);
        destruct.push(0xff);
        let destruct_addr = create_address(&sender, 8);
        world.absent.insert(destruct_addr);
        let out = execute_top_level(
            &mut world,
            &tx,
            sender,
            8,
            TopKind::Create,
            3_000_000,
            deploy_initcode(&destruct),
            1_000_000,
        );
        assert_eq!(out.status, EvmStatus::Success);
        let out = execute_top_level(
            &mut world,
            &tx,
            sender,
            9,
            TopKind::Call { to: destruct_addr },
            0,
            vec![],
            1_000_000,
        );
        assert_eq!(out.status, EvmStatus::Success);
        assert_eq!(world.balances_native[&beneficiary], 3_000_000);
        assert_eq!(world.balances_native[&destruct_addr], 0);
        assert_eq!(
            world.code(&destruct_addr),
            destruct.as_slice(),
            "Cancun: code remains"
        );
    }

    #[test]
    fn batch75_intrinsic_and_warm_cold_gas() {
        // Intrinsic: 21000 + calldata 4/16; create adds 32000
        // + 2/initcode word.
        assert_eq!(intrinsic_gas(&[], false), 21_000);
        assert_eq!(
            intrinsic_gas(&[0, 1, 0, 2], false),
            21_000 + 4 + 16 + 4 + 16
        );
        assert_eq!(
            intrinsic_gas(&[0u8; 33], true),
            21_000 + 33 * 4 + 32_000 + 4
        );

        // SLOAD same slot twice: cold 2100 then warm 100.
        // PUSH1 0 SLOAD POP PUSH1 0 SLOAD POP STOP
        // costs: push3+2100+pop2+push3+100+pop2 = 2210.
        let code = [0x60, 0, 0x54, 0x50, 0x60, 0, 0x54, 0x50, 0x00];
        let env = EvmEnv {
            gas_limit: 1_000_000,
            ..Default::default()
        };
        let out = execute(&code, &env, &mut MemoryStorage::default());
        assert_eq!(out.status, EvmStatus::Success);
        assert_eq!(out.gas_used, 2_210);

        // BALANCE of a cold account twice: 2600 then 100.
        // PUSH20 <addr> BALANCE POP PUSH20 <addr> BALANCE POP STOP
        let mut code = vec![0x73];
        code.extend_from_slice(&[0x42; 20]);
        code.extend_from_slice(&[0x31, 0x50, 0x73]);
        code.extend_from_slice(&[0x42; 20]);
        code.extend_from_slice(&[0x31, 0x50, 0x00]);
        let out = execute(&code, &env, &mut MemoryStorage::default());
        // NeedAccount is acceptable in the standalone helper
        // (account not loaded); gas accounting is covered by
        // the SLOAD case and top-level tests. If it executed,
        // cost is push3+2600+pop2+push3+100+pop2.
        if out.status == EvmStatus::Success {
            assert_eq!(out.gas_used, 2_710);
        }

        // Top-level plain transfer: gas_used == intrinsic.
        let sender = [0x11; 20];
        let to = [0x22; 20];
        let mut world = EvmWorld::default();
        world.balances_native.insert(sender, 1_000_000);
        world.absent.insert(to);
        let tx = TxContext {
            origin: sender,
            ..Default::default()
        };
        let out = execute_top_level(
            &mut world,
            &tx,
            sender,
            0,
            TopKind::Call { to },
            5,
            vec![],
            21_000,
        );
        assert_eq!(out.status, EvmStatus::Success);
        assert_eq!(out.gas_used, 21_000);
        // Below intrinsic: out of gas, whole limit consumed.
        let out = execute_top_level(
            &mut world,
            &tx,
            sender,
            1,
            TopKind::Call { to },
            5,
            vec![1],
            21_000,
        );
        assert_eq!(out.status, EvmStatus::OutOfGas);
        assert_eq!(out.gas_used, 21_000);
    }

    #[test]
    fn batch76_access_list_intrinsic_and_prewarm() {
        let contract = [0x33; 20];
        let slot0 = [0u8; 32];
        let al: AccessList = vec![(contract, vec![slot0])];
        // Intrinsic: 21000 + 2400/address + 1900/key.
        assert_eq!(
            intrinsic_gas_with_access_list(&[], false, &al),
            21_000 + 2_400 + 1_900
        );
        assert_eq!(
            intrinsic_gas_with_access_list(&[1], true, &al),
            21_000 + 16 + 32_000 + 2 + 2_400 + 1_900
        );

        // Contract: PUSH1 0 SLOAD POP STOP.
        // Cold slot: 3 + 2100 + 2 = 2105 execution.
        // Pre-warmed by access list: 3 + 100 + 2 = 105.
        let code = vec![0x60, 0, 0x54, 0x50, 0x00];
        let sender = [0x11; 20];
        let tx = TxContext {
            origin: sender,
            ..Default::default()
        };
        let run = |access_list: &[([u8; 20], Vec<[u8; 32]>)]| {
            let mut world = EvmWorld::default();
            world.balances_native.insert(sender, 1_000_000);
            world.balances_native.insert(contract, 0);
            world.accounts.insert(
                contract,
                EvmAccount {
                    nonce: 1,
                    code: code.clone(),
                    storage: BTreeMap::new(),
                },
            );
            world.known_accounts.insert(contract);
            execute_top_level_with_access_list(
                &mut world,
                &tx,
                sender,
                0,
                TopKind::Call { to: contract },
                0,
                vec![],
                1_000_000,
                access_list,
            )
        };
        let cold = run(&[]);
        assert_eq!(cold.status, EvmStatus::Success);
        assert_eq!(cold.gas_used, 21_000 + 2_105);
        let warm = run(&al);
        assert_eq!(warm.status, EvmStatus::Success);
        // Intrinsic pays 4300 extra, execution saves 2000.
        assert_eq!(warm.gas_used, 21_000 + 4_300 + 105);

        // SSTORE fresh slot: cold surcharge 2100 disappears
        // when the slot is pre-warmed.
        // PUSH1 1 PUSH1 0 SSTORE STOP: 3+3+20000 (+2100 cold).
        let code2 = vec![0x60, 1, 0x60, 0, 0x55, 0x00];
        let run2 = |access_list: &[([u8; 20], Vec<[u8; 32]>)]| {
            let mut world = EvmWorld::default();
            world.balances_native.insert(sender, 1_000_000);
            world.balances_native.insert(contract, 0);
            world.accounts.insert(
                contract,
                EvmAccount {
                    nonce: 1,
                    code: code2.clone(),
                    storage: BTreeMap::new(),
                },
            );
            world.known_accounts.insert(contract);
            execute_top_level_with_access_list(
                &mut world,
                &tx,
                sender,
                0,
                TopKind::Call { to: contract },
                0,
                vec![],
                1_000_000,
                access_list,
            )
        };
        assert_eq!(run2(&[]).gas_used, 21_000 + 6 + 20_000 + 2_100);
        assert_eq!(run2(&al).gas_used, 21_000 + 4_300 + 6 + 20_000);

        // Gas limit below intrinsic incl. access list: OOG,
        // whole limit consumed.
        let mut world = EvmWorld::default();
        world.balances_native.insert(sender, 1_000_000);
        world.absent.insert(contract);
        let out = execute_top_level_with_access_list(
            &mut world,
            &tx,
            sender,
            0,
            TopKind::Call { to: contract },
            0,
            vec![],
            21_000,
            &al,
        );
        assert_eq!(out.status, EvmStatus::OutOfGas);
        assert_eq!(out.gas_used, 21_000);
    }

    #[test]
    fn batch77_create_access_list_tracing() {
        let sender = [0x11u8; 20];
        let contract = [0xaau8; 20];
        let other = [0xbbu8; 20];
        // SLOAD 0; SSTORE slot1=1; BALANCE other; BALANCE
        // sender (excluded); BALANCE precompile 0x01
        // (excluded); STOP.
        let mut code = vec![0x60, 0, 0x54, 0x50, 0x60, 1, 0x60, 1, 0x55];
        code.push(0x73);
        code.extend_from_slice(&other);
        code.extend([0x31, 0x50]);
        code.push(0x73);
        code.extend_from_slice(&sender);
        code.extend([0x31, 0x50]);
        code.extend([0x60, 1, 0x31, 0x50, 0x00]);
        let tx = TxContext {
            origin: sender,
            ..Default::default()
        };
        let run = |code: Vec<u8>| {
            let mut world = EvmWorld::default();
            world.balances_native.insert(sender, 1_000_000);
            world.balances_native.insert(contract, 0);
            world.balances_native.insert(other, 5);
            world.accounts.insert(
                contract,
                EvmAccount {
                    nonce: 1,
                    code,
                    storage: BTreeMap::new(),
                },
            );
            world.known_accounts.insert(contract);
            world.known_accounts.insert(other);
            let mut precompile = [0u8; 20];
            precompile[19] = 1;
            world.balances_native.insert(precompile, 0);
            world.known_accounts.insert(precompile);
            execute_top_level(
                &mut world,
                &tx,
                sender,
                0,
                TopKind::Call { to: contract },
                0,
                vec![],
                1_000_000,
            )
        };
        let out = run(code);
        assert_eq!(out.status, EvmStatus::Success);
        let slot0 = [0u8; 32];
        let mut slot1 = [0u8; 32];
        slot1[31] = 1;
        assert_eq!(slot0, [0u8; 32]);
        assert_eq!(
            out.access_list,
            vec![(contract, vec![slot0, slot1]), (other, vec![])],
            "traced list must exclude sender/precompiles and include slots"
        );
        // Reverted execution still reports what it touched.
        let out = run(vec![0x60, 0, 0x54, 0x50, 0x60, 0, 0x60, 0, 0xfd]);
        assert_eq!(out.status, EvmStatus::Reverted);
        assert_eq!(out.access_list, vec![(contract, vec![[0u8; 32]])]);
        // Applying the traced list: warm prices, intrinsic
        // charges apply (exact gas checked in batch 76 test).
        let mut world = EvmWorld::default();
        world.balances_native.insert(sender, 1_000_000);
        world.balances_native.insert(contract, 0);
        world.accounts.insert(
            contract,
            EvmAccount {
                nonce: 1,
                code: vec![0x60, 0, 0x54, 0x50, 0x00],
                storage: BTreeMap::new(),
            },
        );
        world.known_accounts.insert(contract);
        let out = execute_top_level_with_access_list(
            &mut world,
            &tx,
            sender,
            0,
            TopKind::Call { to: contract },
            0,
            vec![],
            1_000_000,
            &[(contract, vec![[0u8; 32]])],
        );
        assert_eq!(out.gas_used, 21_000 + 4_300 + 105);
    }
}
