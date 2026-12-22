//! Batch 72 — EVM foundation, stage 1 (Founder correction
//! 22 Dec 2026: direction is EVM compatibility, NOT
//! WASM-only; the WASM VM keeps running alongside).
//!
//! This is a pure, deterministic bytecode interpreter core:
//! 256-bit stack words, byte memory with expansion cost,
//! storage behind a trait, gas metering, jump-destination
//! validation (push-data aware), calldata, logs, RETURN /
//! REVERT. It is **not yet wired** into consensus, state, or
//! `eth_call` — that integration (contract account/code
//! storage in replicated state, CREATE/CALL family, gas
//! schedule parity, precompiles) is the next stage and must
//! not be claimed before it is wired and tested. Until then
//! `eth_call` keeps returning an honest error.
//!
//! Gas costs are a simplified schedule (documented per
//! opcode family), not mainnet-identical; do not quote them
//! as Ethereum gas parity.

use std::collections::{BTreeMap, BTreeSet};

use sha3::{Digest, Keccak256};

/// 256-bit word, little-endian u64 limbs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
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
    fn cmp_limbs(&self, o: &Self) -> std::cmp::Ordering {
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
        // Bitwise long division: simple, deterministic, and
        // fast enough for a stage-1 core (256 iterations).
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
    fn bit(&self, i: usize) -> bool {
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
        let Some(n) = shift.as_usize() else { return Self::ZERO };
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
        let Some(n) = shift.as_usize() else { return Self::ZERO };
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
}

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
}

#[derive(Debug, Clone)]
pub struct EvmOutcome {
    pub status: EvmStatus,
    pub return_data: Vec<u8>,
    pub gas_used: u64,
    pub logs: Vec<(Vec<U256>, Vec<u8>)>,
}

const MAX_CODE_SIZE: usize = 24_576; // EIP-170
const MAX_MEMORY: usize = 1 << 20;
const MAX_STACK: usize = 1024;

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

struct Machine<'a, S: EvmStorage> {
    code: &'a [u8],
    env: &'a EvmEnv,
    storage: &'a mut S,
    stack: Vec<U256>,
    memory: Vec<u8>,
    pc: usize,
    gas: u64,
    logs: Vec<(Vec<U256>, Vec<u8>)>,
    jumpdests: BTreeSet<usize>,
}

impl<'a, S: EvmStorage> Machine<'a, S> {
    fn charge(&mut self, cost: u64) -> Result<(), EvmStatus> {
        if self.gas < cost {
            self.gas = 0;
            return Err(EvmStatus::OutOfGas);
        }
        self.gas -= cost;
        Ok(())
    }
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
    fn expand_memory(&mut self, offset: usize, len: usize) -> Result<(), EvmStatus> {
        let end = offset.checked_add(len).ok_or(EvmStatus::MemoryLimit)?;
        if end > MAX_MEMORY {
            return Err(EvmStatus::MemoryLimit);
        }
        if end > self.memory.len() {
            let words = (end - self.memory.len()).div_ceil(32) as u64;
            self.charge(words * 3)?;
            self.memory.resize(end, 0);
        }
        Ok(())
    }
    fn mem_slice(&mut self, offset: &U256, len: &U256) -> Result<Vec<u8>, EvmStatus> {
        let (Some(off), Some(n)) = (offset.as_usize(), len.as_usize()) else {
            return Err(EvmStatus::MemoryLimit);
        };
        self.expand_memory(off, n)?;
        Ok(self.memory[off..off + n].to_vec())
    }

    fn run(&mut self) -> EvmOutcome {
        let start_gas = self.gas;
        let result = self.execute();
        let (status, return_data) = match result {
            Ok(data) => (EvmStatus::Success, data),
            Err((EvmStatus::Reverted, data)) => (EvmStatus::Reverted, data),
            Err((s, _)) => (s, Vec::new()),
        };
        EvmOutcome {
            status,
            return_data,
            gas_used: start_gas - self.gas,
            logs: std::mem::take(&mut self.logs),
        }
    }

    fn execute(&mut self) -> Result<Vec<u8>, (EvmStatus, Vec<u8>)> {
        macro_rules! fail {
            ($s:expr) => {
                return Err(($s, Vec::new()))
            };
        }
        while self.pc < self.code.len() {
            let op = self.code[self.pc];
            self.pc += 1;
            // Simplified stage-1 gas schedule.
            let cost: u64 = match op {
                0x00 | 0x5b => 1,
                0x01 | 0x03 | 0x10..=0x15 | 0x19 | 0x1a | 0x1b | 0x1c => 3,
                0x02 | 0x04 | 0x06 => 5,
                0x0a => 10,
                0x20 => 30,
                0x54 => 100,
                0x55 => 5_000,
                0x56 => 8,
                0x57 => 10,
                0xa0..=0xa4 => 375,
                _ => 3,
            };
            if let Err(s) = self.charge(cost) {
                fail!(s);
            }
            match op {
                0x00 => return Ok(Vec::new()), // STOP
                0x01 => { let a = self.pop().map_err(|s| (s, vec![]))?; let b = self.pop().map_err(|s| (s, vec![]))?; self.push(a.wrapping_add(&b)).map_err(|s| (s, vec![]))?; }
                0x02 => { let a = self.pop().map_err(|s| (s, vec![]))?; let b = self.pop().map_err(|s| (s, vec![]))?; self.push(a.wrapping_mul(&b)).map_err(|s| (s, vec![]))?; }
                0x03 => { let a = self.pop().map_err(|s| (s, vec![]))?; let b = self.pop().map_err(|s| (s, vec![]))?; self.push(a.wrapping_sub(&b)).map_err(|s| (s, vec![]))?; }
                0x04 => { let a = self.pop().map_err(|s| (s, vec![]))?; let b = self.pop().map_err(|s| (s, vec![]))?; self.push(a.div_mod(&b).0).map_err(|s| (s, vec![]))?; }
                0x06 => { let a = self.pop().map_err(|s| (s, vec![]))?; let b = self.pop().map_err(|s| (s, vec![]))?; self.push(a.div_mod(&b).1).map_err(|s| (s, vec![]))?; }
                0x0a => { let a = self.pop().map_err(|s| (s, vec![]))?; let b = self.pop().map_err(|s| (s, vec![]))?; self.push(a.exp(&b)).map_err(|s| (s, vec![]))?; }
                0x10 => { let a = self.pop().map_err(|s| (s, vec![]))?; let b = self.pop().map_err(|s| (s, vec![]))?; self.push(U256::from_u64((a.cmp_limbs(&b) == std::cmp::Ordering::Less) as u64)).map_err(|s| (s, vec![]))?; }
                0x11 => { let a = self.pop().map_err(|s| (s, vec![]))?; let b = self.pop().map_err(|s| (s, vec![]))?; self.push(U256::from_u64((a.cmp_limbs(&b) == std::cmp::Ordering::Greater) as u64)).map_err(|s| (s, vec![]))?; }
                0x14 => { let a = self.pop().map_err(|s| (s, vec![]))?; let b = self.pop().map_err(|s| (s, vec![]))?; self.push(U256::from_u64((a == b) as u64)).map_err(|s| (s, vec![]))?; }
                0x15 => { let a = self.pop().map_err(|s| (s, vec![]))?; self.push(U256::from_u64(a.is_zero() as u64)).map_err(|s| (s, vec![]))?; }
                0x16 => { let a = self.pop().map_err(|s| (s, vec![]))?; let b = self.pop().map_err(|s| (s, vec![]))?; self.push(U256([a.0[0]&b.0[0],a.0[1]&b.0[1],a.0[2]&b.0[2],a.0[3]&b.0[3]])).map_err(|s| (s, vec![]))?; }
                0x17 => { let a = self.pop().map_err(|s| (s, vec![]))?; let b = self.pop().map_err(|s| (s, vec![]))?; self.push(U256([a.0[0]|b.0[0],a.0[1]|b.0[1],a.0[2]|b.0[2],a.0[3]|b.0[3]])).map_err(|s| (s, vec![]))?; }
                0x18 => { let a = self.pop().map_err(|s| (s, vec![]))?; let b = self.pop().map_err(|s| (s, vec![]))?; self.push(U256([a.0[0]^b.0[0],a.0[1]^b.0[1],a.0[2]^b.0[2],a.0[3]^b.0[3]])).map_err(|s| (s, vec![]))?; }
                0x19 => { let a = self.pop().map_err(|s| (s, vec![]))?; self.push(U256([!a.0[0],!a.0[1],!a.0[2],!a.0[3]])).map_err(|s| (s, vec![]))?; }
                0x1a => { // BYTE: index, word
                    let i = self.pop().map_err(|s| (s, vec![]))?;
                    let w = self.pop().map_err(|s| (s, vec![]))?;
                    let v = match i.as_usize() {
                        Some(n) if n < 32 => w.to_be_bytes()[n] as u64,
                        _ => 0,
                    };
                    self.push(U256::from_u64(v)).map_err(|s| (s, vec![]))?;
                }
                0x1b => { let s = self.pop().map_err(|e| (e, vec![]))?; let v = self.pop().map_err(|e| (e, vec![]))?; self.push(v.shl(&s)).map_err(|e| (e, vec![]))?; }
                0x1c => { let s = self.pop().map_err(|e| (e, vec![]))?; let v = self.pop().map_err(|e| (e, vec![]))?; self.push(v.shr(&s)).map_err(|e| (e, vec![]))?; }
                0x20 => { // SHA3 offset, len
                    let off = self.pop().map_err(|s| (s, vec![]))?;
                    let len = self.pop().map_err(|s| (s, vec![]))?;
                    let data = self.mem_slice(&off, &len).map_err(|s| (s, vec![]))?;
                    let hash = Keccak256::digest(&data);
                    self.push(U256::from_be_bytes(&hash)).map_err(|s| (s, vec![]))?;
                }
                0x30 => { let mut b = [0u8; 32]; b[12..].copy_from_slice(&self.env.address); self.push(U256::from_be_bytes(&b)).map_err(|s| (s, vec![]))?; }
                0x33 => { let mut b = [0u8; 32]; b[12..].copy_from_slice(&self.env.caller); self.push(U256::from_be_bytes(&b)).map_err(|s| (s, vec![]))?; }
                0x34 => { let v = self.env.callvalue; self.push(v).map_err(|s| (s, vec![]))?; }
                0x35 => { // CALLDATALOAD
                    let off = self.pop().map_err(|s| (s, vec![]))?;
                    let mut buf = [0u8; 32];
                    if let Some(n) = off.as_usize() {
                        for i in 0..32 {
                            if let Some(byte) = self.env.calldata.get(n + i) {
                                buf[i] = *byte;
                            }
                        }
                    }
                    self.push(U256::from_be_bytes(&buf)).map_err(|s| (s, vec![]))?;
                }
                0x36 => { let n = self.env.calldata.len() as u64; self.push(U256::from_u64(n)).map_err(|s| (s, vec![]))?; }
                0x37 => { // CALLDATACOPY dest, offset, len
                    let dest = self.pop().map_err(|s| (s, vec![]))?;
                    let off = self.pop().map_err(|s| (s, vec![]))?;
                    let len = self.pop().map_err(|s| (s, vec![]))?;
                    let (Some(d), Some(o), Some(n)) = (dest.as_usize(), off.as_usize(), len.as_usize()) else { fail!(EvmStatus::MemoryLimit) };
                    self.expand_memory(d, n).map_err(|s| (s, vec![]))?;
                    for i in 0..n {
                        self.memory[d + i] = self.env.calldata.get(o + i).copied().unwrap_or(0);
                    }
                }
                0x38 => { let n = self.code.len() as u64; self.push(U256::from_u64(n)).map_err(|s| (s, vec![]))?; }
                0x42 => { let v = self.env.timestamp; self.push(U256::from_u64(v)).map_err(|s| (s, vec![]))?; }
                0x43 => { let v = self.env.block_number; self.push(U256::from_u64(v)).map_err(|s| (s, vec![]))?; }
                0x46 => { let v = self.env.chain_id; self.push(U256::from_u64(v)).map_err(|s| (s, vec![]))?; }
                0x50 => { self.pop().map_err(|s| (s, vec![]))?; }
                0x51 => { // MLOAD
                    let off = self.pop().map_err(|s| (s, vec![]))?;
                    let data = self.mem_slice(&off, &U256::from_u64(32)).map_err(|s| (s, vec![]))?;
                    self.push(U256::from_be_bytes(&data)).map_err(|s| (s, vec![]))?;
                }
                0x52 => { // MSTORE offset, value
                    let off = self.pop().map_err(|s| (s, vec![]))?;
                    let val = self.pop().map_err(|s| (s, vec![]))?;
                    let Some(o) = off.as_usize() else { fail!(EvmStatus::MemoryLimit) };
                    self.expand_memory(o, 32).map_err(|s| (s, vec![]))?;
                    self.memory[o..o + 32].copy_from_slice(&val.to_be_bytes());
                }
                0x53 => { // MSTORE8
                    let off = self.pop().map_err(|s| (s, vec![]))?;
                    let val = self.pop().map_err(|s| (s, vec![]))?;
                    let Some(o) = off.as_usize() else { fail!(EvmStatus::MemoryLimit) };
                    self.expand_memory(o, 1).map_err(|s| (s, vec![]))?;
                    self.memory[o] = (val.0[0] & 0xff) as u8;
                }
                0x54 => { let k = self.pop().map_err(|s| (s, vec![]))?; let v = self.storage.load(&k); self.push(v).map_err(|s| (s, vec![]))?; }
                0x55 => { let k = self.pop().map_err(|s| (s, vec![]))?; let v = self.pop().map_err(|s| (s, vec![]))?; self.storage.store(k, v); }
                0x56 => { // JUMP
                    let dest = self.pop().map_err(|s| (s, vec![]))?;
                    let Some(d) = dest.as_usize() else { fail!(EvmStatus::InvalidJump) };
                    if !self.jumpdests.contains(&d) {
                        fail!(EvmStatus::InvalidJump);
                    }
                    self.pc = d;
                }
                0x57 => { // JUMPI dest, cond
                    let dest = self.pop().map_err(|s| (s, vec![]))?;
                    let cond = self.pop().map_err(|s| (s, vec![]))?;
                    if !cond.is_zero() {
                        let Some(d) = dest.as_usize() else { fail!(EvmStatus::InvalidJump) };
                        if !self.jumpdests.contains(&d) {
                            fail!(EvmStatus::InvalidJump);
                        }
                        self.pc = d;
                    }
                }
                0x58 => { let pc = (self.pc - 1) as u64; self.push(U256::from_u64(pc)).map_err(|s| (s, vec![]))?; }
                0x59 => { let n = self.memory.len() as u64; self.push(U256::from_u64(n)).map_err(|s| (s, vec![]))?; }
                0x5a => { let g = self.gas; self.push(U256::from_u64(g)).map_err(|s| (s, vec![]))?; }
                0x5b => {} // JUMPDEST
                0x5f => { self.push(U256::ZERO).map_err(|s| (s, vec![]))?; } // PUSH0
                0x60..=0x7f => {
                    let n = (op - 0x5f) as usize;
                    let mut buf = [0u8; 32];
                    for i in 0..n {
                        buf[32 - n + i] = self.code.get(self.pc + i).copied().unwrap_or(0);
                    }
                    self.pc += n;
                    self.push(U256::from_be_bytes(&buf)).map_err(|s| (s, vec![]))?;
                }
                0x80..=0x8f => {
                    let n = (op - 0x7f) as usize;
                    if self.stack.len() < n {
                        fail!(EvmStatus::StackUnderflow);
                    }
                    let v = self.stack[self.stack.len() - n];
                    self.push(v).map_err(|s| (s, vec![]))?;
                }
                0x90..=0x9f => {
                    let n = (op - 0x8f) as usize;
                    if self.stack.len() <= n {
                        fail!(EvmStatus::StackUnderflow);
                    }
                    let top = self.stack.len() - 1;
                    self.stack.swap(top, top - n);
                }
                0xa0..=0xa4 => { // LOG0..LOG4 offset, len, topics...
                    let off = self.pop().map_err(|s| (s, vec![]))?;
                    let len = self.pop().map_err(|s| (s, vec![]))?;
                    let mut topics = Vec::new();
                    for _ in 0..(op - 0xa0) {
                        topics.push(self.pop().map_err(|s| (s, vec![]))?);
                    }
                    let data = self.mem_slice(&off, &len).map_err(|s| (s, vec![]))?;
                    self.logs.push((topics, data));
                }
                0xf3 => { // RETURN offset, len
                    let off = self.pop().map_err(|s| (s, vec![]))?;
                    let len = self.pop().map_err(|s| (s, vec![]))?;
                    let data = self.mem_slice(&off, &len).map_err(|s| (s, vec![]))?;
                    return Ok(data);
                }
                0xfd => { // REVERT offset, len
                    let off = self.pop().map_err(|s| (s, vec![]))?;
                    let len = self.pop().map_err(|s| (s, vec![]))?;
                    let data = self.mem_slice(&off, &len).map_err(|s| (s, vec![]))?;
                    return Err((EvmStatus::Reverted, data));
                }
                0xfe => fail!(EvmStatus::InvalidOpcode(op)),
                // Stage boundary, honest: CREATE/CALL family,
                // precompiles, signed arithmetic, ADDMOD/MULMOD,
                // code-copy/balance/blockhash family land with
                // replicated-state integration, not before.
                0x05 | 0x07 | 0x08 | 0x09 | 0x0b | 0x12 | 0x13 | 0x1d
                | 0x31 | 0x32 | 0x39 | 0x3a | 0x3b | 0x3c | 0x3d | 0x3e
                | 0x3f | 0x40 | 0x41 | 0x44 | 0x45 | 0x47 | 0x48
                | 0xf0 | 0xf1 | 0xf2 | 0xf4 | 0xf5 | 0xfa | 0xff => {
                    fail!(EvmStatus::UnsupportedOpcode(op))
                }
                _ => fail!(EvmStatus::InvalidOpcode(op)),
            }
        }
        Ok(Vec::new())
    }
}

/// Execute `code` against `storage`. Deterministic; storage
/// writes apply in place (callers wanting revert-rollback
/// snapshot before calling — consensus integration stage).
pub fn execute<S: EvmStorage>(code: &[u8], env: &EvmEnv, storage: &mut S) -> EvmOutcome {
    if code.len() > MAX_CODE_SIZE {
        return EvmOutcome {
            status: EvmStatus::CodeTooLarge,
            return_data: Vec::new(),
            gas_used: 0,
            logs: Vec::new(),
        };
    }
    let mut machine = Machine {
        code,
        env,
        storage,
        stack: Vec::new(),
        memory: Vec::new(),
        pc: 0,
        gas: env.gas_limit,
        logs: Vec::new(),
        jumpdests: valid_jumpdests(code),
    };
    machine.run()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env() -> EvmEnv {
        EvmEnv { gas_limit: 1_000_000, chain_id: 1313376900, ..Default::default() }
    }
    fn run(code: &[u8]) -> (EvmOutcome, MemoryStorage) {
        let mut st = MemoryStorage::default();
        let out = execute(code, &env(), &mut st);
        (out, st)
    }
    fn ret_u64(out: &EvmOutcome) -> u64 {
        U256::from_be_bytes(&out.return_data).0[0]
    }

    #[test]
    fn batch72_evm_arithmetic_and_return() {
        // PUSH1 2, PUSH1 3, ADD, PUSH1 0, MSTORE, PUSH1 32, PUSH1 0, RETURN
        let (out, _) = run(&[0x60, 2, 0x60, 3, 0x01, 0x60, 0, 0x52, 0x60, 32, 0x60, 0, 0xf3]);
        assert_eq!(out.status, EvmStatus::Success);
        assert_eq!(ret_u64(&out), 5);
        assert!(out.gas_used > 0);
    }

    #[test]
    fn batch72_evm_storage_round_trip() {
        // PUSH1 42, PUSH1 7, SSTORE, PUSH1 7, SLOAD, PUSH1 0, MSTORE, return32
        let (out, st) = run(&[0x60, 42, 0x60, 7, 0x55, 0x60, 7, 0x54, 0x60, 0, 0x52, 0x60, 32, 0x60, 0, 0xf3]);
        assert_eq!(out.status, EvmStatus::Success);
        assert_eq!(ret_u64(&out), 42);
        assert_eq!(st.load(&U256::from_u64(7)), U256::from_u64(42));
    }

    #[test]
    fn batch72_evm_jump_and_invalid_jump() {
        // PUSH1 5, JUMP, (skipped PUSH1 99), JUMPDEST at 5, STOP
        let (out, _) = run(&[0x60, 5, 0x56, 0x60, 99, 0x5b, 0x00]);
        assert_eq!(out.status, EvmStatus::Success);
        // Jump into push data is invalid even though byte is 0x5b.
        let (out, _) = run(&[0x60, 4, 0x56, 0x60, 0x5b, 0x00]);
        assert_eq!(out.status, EvmStatus::InvalidJump);
    }

    #[test]
    fn batch72_evm_revert_oog_unsupported() {
        // PUSH1 0, PUSH1 0, REVERT
        let (out, _) = run(&[0x60, 0, 0x60, 0, 0xfd]);
        assert_eq!(out.status, EvmStatus::Reverted);
        // Out of gas: gas_limit 2 cannot pay PUSH1+PUSH1+ADD.
        let mut st = MemoryStorage::default();
        let mut e = env();
        e.gas_limit = 2;
        let out = execute(&[0x60, 1, 0x60, 2, 0x01], &e, &mut st);
        assert_eq!(out.status, EvmStatus::OutOfGas);
        // CALL is a stage boundary, honestly unsupported.
        let (out, _) = run(&[0xf1]);
        assert_eq!(out.status, EvmStatus::UnsupportedOpcode(0xf1));
    }

    #[test]
    fn batch72_evm_calldata_and_sha3() {
        // CALLDATALOAD 0 -> return it
        let mut st = MemoryStorage::default();
        let mut e = env();
        e.calldata = U256::from_u64(777).to_be_bytes().to_vec();
        let out = execute(&[0x60, 0, 0x35, 0x60, 0, 0x52, 0x60, 32, 0x60, 0, 0xf3], &e, &mut st);
        assert_eq!(ret_u64(&out), 777);
        // SHA3 of empty memory = keccak256("")
        let (out, _) = run(&[0x60, 0, 0x60, 0, 0x20, 0x60, 0, 0x52, 0x60, 32, 0x60, 0, 0xf3]);
        assert_eq!(
            hex::encode(&out.return_data),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
        );
    }

    #[test]
    fn batch72_u256_math() {
        let a = U256::from_u128(1_000_000_000_000);
        assert_eq!(a.wrapping_mul(&a), U256::from_be_bytes(&U256::from_u128(10u128.pow(24)).to_be_bytes()));
        let (q, r) = U256::from_u64(100).div_mod(&U256::from_u64(7));
        assert_eq!((q.0[0], r.0[0]), (14, 2));
        assert_eq!(U256::from_u64(2).exp(&U256::from_u64(10)).0[0], 1024);
        assert_eq!(U256::ZERO.wrapping_sub(&U256::ONE).to_be_bytes(), [0xff; 32]);
    }
}
