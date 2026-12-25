//! EVM precompiled contracts (batch 73, extended batch 74).
//!
//! Implemented: 0x01 ecrecover, 0x02 SHA-256, 0x03 RIPEMD-160
//! (pure Rust, no new dependency), 0x04 identity, 0x05 modexp
//! (EIP-198, length-capped; EIP-2565 gas), 0x06 BN254 ecAdd,
//! 0x07 BN254 ecMul (EIP-196), 0x08 BN254 pairing check
//! (EIP-197, batch 74: Tate Miller loop over the
//! Fp2/Fp6/Fp12 tower with the standard easy+hard final
//! exponentiation, G2 subgroup check enforced), 0x09 BLAKE2f
//! (EIP-152, pure Rust compression; dispatch wired batch 74 —
//! batch 73 defined it but never routed 0x09 to it).
//!
//! Honest gaps, NOT implemented and never faked:
//! - 0x0a KZG point evaluation (EIP-4844) fails the call. It
//!   needs a BLS12-381 pairing (a different curve from BN254)
//!   plus the Ethereum trusted-setup ceremony point [s]G2.
//!   Vendoring that constant without a verified provenance
//!   chain against the official ceremony transcript would risk
//!   silently wrong proof verification, which is worse than an
//!   honest failure. Revisit only with the ceremony parameters
//!   verified out-of-band and a tested BLS12-381 tower.
//! - Prague BLS12-381 precompiles 0x0b..=0x11 are recognised
//!   (batch 74) so calls to them fail honestly instead of
//!   succeeding as empty-account calls; they are not executed.
//!
//! Precompile gas is the Cancun-era mainnet schedule
//! (EIP-1108 pairing/ecAdd/ecMul, EIP-2565 modexp). Remaining
//! gas deviations are documented in `evm.rs`.

use num_bigint::BigUint;
use sha2::{Digest, Sha256};

use super::evm::U256;

/// Precompile addresses this build recognises: 0x01..=0x0a
/// executed or honestly failed (KZG), 0x0b..=0x11 BLS12-381
/// recognised-but-not-executed (fail-closed, see module docs).
pub fn is_precompile(addr: &[u8; 20]) -> bool {
    addr[..19] == [0u8; 19] && (1..=0x11).contains(&addr[19])
}

/// Gas charged for a precompile call under the simplified
/// schedule. `input_len` is the calldata length; modexp and
/// blake2f read their length/round fields from the input.
pub fn precompile_gas(addr: &[u8; 20], input: &[u8]) -> u64 {
    let words = (input.len() as u64).div_ceil(32);
    match addr[19] {
        0x01 => 3_000,
        0x02 => 60 + 12 * words,
        0x03 => 600 + 120 * words,
        0x04 => 15 + 3 * words,
        0x05 => modexp_gas(input),
        0x06 => 150,
        0x07 => 6_000,
        0x08 => 45_000 + 34_000 * (input.len() as u64 / 192),
        0x09 => {
            if input.len() == 213 {
                u32::from_be_bytes(input[0..4].try_into().unwrap()) as u64
            } else {
                0
            }
        }
        0x0a => 50_000,
        // BLS12-381 (EIP-2537) base costs. These calls always
        // fail (not implemented); charging the standard base
        // cost keeps the failure from being free. MSM discount
        // tables are not reproduced — the per-point base is
        // charged undiscounted, a documented overcharge on a
        // call that fails anyway.
        0x0b => 375,                                          // G1ADD
        0x0c => 12_000 * (input.len() as u64 / 160).max(1),   // G1MSM
        0x0d => 600,                                          // G2ADD
        0x0e => 22_500 * (input.len() as u64 / 288).max(1),   // G2MSM
        0x0f => 37_700 + 32_600 * (input.len() as u64 / 384), // PAIRING
        0x10 => 5_500,                                        // MAP_FP_TO_G1
        0x11 => 23_800,                                       // MAP_FP2_TO_G2
        _ => 0,
    }
}

/// Run a precompile. `None` = call failure (push 0), matching
/// Ethereum semantics for invalid input / unsupported precompile.
pub fn run_precompile(addr: &[u8; 20], input: &[u8]) -> Option<Vec<u8>> {
    match addr[19] {
        0x01 => ecrecover(input),
        0x02 => Some(Sha256::digest(input).to_vec()),
        0x03 => {
            let mut out = vec![0u8; 12];
            out.extend_from_slice(&ripemd160(input));
            Some(out)
        }
        0x04 => Some(input.to_vec()),
        0x05 => modexp(input),
        0x06 => bn254_add(input),
        0x07 => bn254_mul(input),
        0x08 => bn254_pairing(input),
        0x09 => blake2f(input),
        // 0x0a KZG and 0x0b..=0x11 BLS12-381: not implemented
        // (see module docs). Fail the call honestly.
        _ => None,
    }
}

fn word(input: &[u8], idx: usize) -> U256 {
    let mut buf = [0u8; 32];
    let start = idx * 32;
    if start < input.len() {
        let n = (input.len() - start).min(32);
        buf[..n].copy_from_slice(&input[start..start + n]);
    }
    U256::from_be_bytes(&buf)
}

fn ecrecover(input: &[u8]) -> Option<Vec<u8>> {
    let hash = word(input, 0).to_be_bytes();
    let v = word(input, 1);
    if v.0[1] | v.0[2] | v.0[3] != 0 || !(27..=28).contains(&v.0[0]) {
        return Some(Vec::new());
    }
    let r = word(input, 2).to_be_bytes();
    let s = word(input, 3).to_be_bytes();
    // Curve order bounds: r, s in [1, n-1].
    const N: [u8; 32] = [
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xfe, 0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36,
        0x41, 0x41,
    ];
    if r == [0u8; 32] || s == [0u8; 32] || r >= N || s >= N {
        return Some(Vec::new());
    }
    let mut sig = [0u8; 65];
    sig[..32].copy_from_slice(&r);
    sig[32..64].copy_from_slice(&s);
    sig[64] = (v.0[0] - 27) as u8;
    match crate::core::nusa_tx::NusaTxV1::recover_secp256k1_account(&hash, &sig) {
        Ok(account) => {
            let mut out = vec![0u8; 12];
            out.extend_from_slice(&account);
            Some(out)
        }
        Err(_) => Some(Vec::new()),
    }
}

/// EIP-198 modexp with a hard length cap: base/exp/mod lengths
/// above 256 bytes fail the call (Ethereum allows larger; the
/// cap bounds validator CPU under the fixed-fee model and is a
/// documented divergence, not a silent truncation).
pub const MAX_MODEXP_LEN: usize = 256;

fn modexp_lengths(input: &[u8]) -> Option<(usize, usize, usize)> {
    let read = |idx: usize| -> Option<usize> {
        let w = word(input, idx);
        if w.0[1] | w.0[2] | w.0[3] != 0 {
            return None;
        }
        usize::try_from(w.0[0]).ok()
    };
    Some((read(0)?, read(1)?, read(2)?))
}

fn modexp_gas(input: &[u8]) -> u64 {
    // Exact EIP-2565 (Berlin/Cancun-era) formula:
    //   complexity = ceil(max(base_len, mod_len) / 8)^2
    //   iterations = max(8 * max(exp_len - 32, 0)
    //                    + bit_length(exponent head) - 1, 1)
    //   gas = max(200, complexity * iterations / 3)
    // The exponent head is the first min(exp_len, 32) exponent
    // bytes (client behaviour). Lengths above the local
    // MAX_MODEXP_LEN cap fail execution; gas is still computed
    // on the declared lengths, saturating instead of wrapping.
    let Some((base_len, exp_len, mod_len)) = modexp_lengths(input) else {
        return 200;
    };
    let words = (base_len.max(mod_len) as u64).div_ceil(8);
    let complexity = words.saturating_mul(words);
    let exp_start = 96usize.saturating_add(base_len);
    let head_len = exp_len.min(32);
    let mut head_bit_len = 0u64;
    for i in 0..head_len {
        let byte = input.get(exp_start + i).copied().unwrap_or(0);
        if byte != 0 {
            head_bit_len = ((head_len - i - 1) * 8 + (8 - byte.leading_zeros() as usize)) as u64;
            break;
        }
    }
    let iterations = (8u64
        .saturating_mul(exp_len.saturating_sub(32) as u64)
        .saturating_add(head_bit_len.saturating_sub(1)))
    .max(1);
    (complexity.saturating_mul(iterations) / 3).max(200)
}

fn modexp(input: &[u8]) -> Option<Vec<u8>> {
    let (base_len, exp_len, mod_len) = modexp_lengths(input)?;
    if base_len > MAX_MODEXP_LEN || exp_len > MAX_MODEXP_LEN || mod_len > MAX_MODEXP_LEN {
        return None;
    }
    if mod_len == 0 {
        return Some(Vec::new());
    }
    let mut padded = input.to_vec();
    padded.resize(96 + base_len + exp_len + mod_len, 0);
    let base = BigUint::from_bytes_be(&padded[96..96 + base_len]);
    let exp = BigUint::from_bytes_be(&padded[96 + base_len..96 + base_len + exp_len]);
    let modulus =
        BigUint::from_bytes_be(&padded[96 + base_len + exp_len..96 + base_len + exp_len + mod_len]);
    if modulus == BigUint::from(0u32) {
        return Some(vec![0u8; mod_len]);
    }
    let result = base.modpow(&exp, &modulus);
    let bytes = result.to_bytes_be();
    let mut out = vec![0u8; mod_len];
    out[mod_len - bytes.len()..].copy_from_slice(&bytes);
    Some(out)
}

// ---------- RIPEMD-160 (pure Rust) ----------

const RIPEMD_R1: [u32; 80] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5,
    2, 14, 11, 8, 3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12, 1, 9, 11, 10, 0, 8, 12, 4,
    13, 3, 7, 15, 14, 5, 6, 2, 4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13,
];
const RIPEMD_R2: [u32; 80] = [
    5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12, 6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12,
    4, 9, 1, 2, 15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13, 8, 6, 4, 1, 3, 11, 15, 0, 5,
    12, 2, 13, 9, 7, 10, 14, 12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11,
];
const RIPEMD_S1: [u32; 80] = [
    11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8, 7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15,
    9, 11, 7, 13, 12, 11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5, 11, 12, 14, 15, 14,
    15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12, 9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6,
];
const RIPEMD_S2: [u32; 80] = [
    8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6, 9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12,
    7, 6, 15, 13, 11, 9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5, 15, 5, 8, 11, 14, 14,
    6, 14, 6, 9, 12, 9, 12, 5, 15, 8, 8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11,
];

fn ripemd_f(round: usize, x: u32, y: u32, z: u32) -> u32 {
    match round {
        0 => x ^ y ^ z,
        1 => (x & y) | (!x & z),
        2 => (x | !y) ^ z,
        3 => (x & z) | (y & !z),
        _ => x ^ (y | !z),
    }
}

pub fn ripemd160(data: &[u8]) -> [u8; 20] {
    const K1: [u32; 5] = [0x00000000, 0x5a827999, 0x6ed9eba1, 0x8f1bbcdc, 0xa953fd4e];
    const K2: [u32; 5] = [0x50a28be6, 0x5c4dd124, 0x6d703ef3, 0x7a6d76e9, 0x00000000];
    let mut msg = data.to_vec();
    let bit_len = (data.len() as u64) * 8;
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());
    let (mut h0, mut h1, mut h2, mut h3, mut h4) = (
        0x67452301u32,
        0xefcdab89,
        0x98badcfe,
        0x10325476,
        0xc3d2e1f0,
    );
    for block in msg.chunks_exact(64) {
        let mut x = [0u32; 16];
        for i in 0..16 {
            x[i] = u32::from_le_bytes(block[i * 4..i * 4 + 4].try_into().unwrap());
        }
        let (mut a1, mut b1, mut c1, mut d1, mut e1) = (h0, h1, h2, h3, h4);
        let (mut a2, mut b2, mut c2, mut d2, mut e2) = (h0, h1, h2, h3, h4);
        for j in 0..80 {
            let round = j / 16;
            let t = a1
                .wrapping_add(ripemd_f(round, b1, c1, d1))
                .wrapping_add(x[RIPEMD_R1[j] as usize])
                .wrapping_add(K1[round])
                .rotate_left(RIPEMD_S1[j])
                .wrapping_add(e1);
            a1 = e1;
            e1 = d1;
            d1 = c1.rotate_left(10);
            c1 = b1;
            b1 = t;
            let t = a2
                .wrapping_add(ripemd_f(4 - round, b2, c2, d2))
                .wrapping_add(x[RIPEMD_R2[j] as usize])
                .wrapping_add(K2[round])
                .rotate_left(RIPEMD_S2[j])
                .wrapping_add(e2);
            a2 = e2;
            e2 = d2;
            d2 = c2.rotate_left(10);
            c2 = b2;
            b2 = t;
        }
        let t = h1.wrapping_add(c1).wrapping_add(d2);
        h1 = h2.wrapping_add(d1).wrapping_add(e2);
        h2 = h3.wrapping_add(e1).wrapping_add(a2);
        h3 = h4.wrapping_add(a1).wrapping_add(b2);
        h4 = h0.wrapping_add(b1).wrapping_add(c2);
        h0 = t;
    }
    let mut out = [0u8; 20];
    for (i, h) in [h0, h1, h2, h3, h4].iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&h.to_le_bytes());
    }
    out
}

// ---------- BN254 G1 (EIP-196) ----------

/// Field prime p.
fn bn_p() -> U256 {
    U256::from_be_bytes(&[
        0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29, 0xb8, 0x50, 0x45, 0xb6, 0x81, 0x81, 0x58,
        0x5d, 0x97, 0x81, 0x6a, 0x91, 0x68, 0x71, 0xca, 0x8d, 0x3c, 0x20, 0x8c, 0x16, 0xd8, 0x7c,
        0xfd, 0x47,
    ])
}

fn fp_add(a: &U256, b: &U256) -> U256 {
    a.add_mod(b, &bn_p())
}
fn fp_sub(a: &U256, b: &U256) -> U256 {
    let p = bn_p();
    if a.cmp_limbs(b) != std::cmp::Ordering::Less {
        a.wrapping_sub(b)
    } else {
        a.wrapping_add(&p).wrapping_sub(b)
    }
}
/// BN254 field prime in little-endian limbs.
const BN_P_LIMBS: [u64; 4] = [
    0x3c20_8c16_d87c_fd47,
    0x9781_6a91_6871_ca8d,
    0xb850_45b6_8181_585d,
    0x3064_4e72_e131_a029,
];
/// -p^{-1} mod 2^64 (Montgomery reduction constant).
const BN_P_PRIME: u64 = 0x87d2_0782_e486_6389;
/// R^2 mod p for R = 2^256 (Montgomery form conversion).
const BN_R2: U256 = U256([
    0xf32c_fc5b_538a_fa89,
    0xb5e7_1911_d445_01fb,
    0x47ab_1eff_0a41_7ff6,
    0x6d89_f71c_ab83_51f,
]);

/// Montgomery multiplication: a * b * R^{-1} mod p, R = 2^256.
/// Inputs must be < p (every caller maintains reduced form).
/// Batch 74: replaces the double-and-add `U256::mul_mod` on the
/// BN254 path — pairing needs ~10^5 field multiplications,
/// which the generic path made minutes-slow.
fn mont_mul(a: &U256, b: &U256) -> U256 {
    let mut t = [0u64; 8];
    for i in 0..4 {
        let mut carry: u128 = 0;
        for j in 0..4 {
            let cur = t[i + j] as u128 + a.0[i] as u128 * b.0[j] as u128 + carry;
            t[i + j] = cur as u64;
            carry = cur >> 64;
        }
        let mut k = i + 4;
        while carry != 0 {
            let cur = t[k] as u128 + carry;
            t[k] = cur as u64;
            carry = cur >> 64;
            k += 1;
        }
    }
    for i in 0..4 {
        let m = t[i].wrapping_mul(BN_P_PRIME);
        let mut carry: u128 = 0;
        for j in 0..4 {
            let cur = t[i + j] as u128 + m as u128 * BN_P_LIMBS[j] as u128 + carry;
            t[i + j] = cur as u64;
            carry = cur >> 64;
        }
        let mut k = i + 4;
        while carry != 0 {
            let cur = t[k] as u128 + carry;
            t[k] = cur as u64;
            carry = cur >> 64;
            k += 1;
        }
    }
    let result = U256([t[4], t[5], t[6], t[7]]);
    if result.cmp_limbs(&bn_p()) != std::cmp::Ordering::Less {
        result.wrapping_sub(&bn_p())
    } else {
        result
    }
}

fn fp_mul(a: &U256, b: &U256) -> U256 {
    // Plain-form product via two Montgomery steps:
    // mont(a, b) = ab/R, mont(ab/R, R^2) = ab.
    mont_mul(&mont_mul(a, b), &BN_R2)
}
fn fp_inv(a: &U256) -> U256 {
    // Fermat: a^(p-2) mod p.
    let exp = bn_p().wrapping_sub(&U256::from_u64(2));
    let mut result = U256::ONE;
    let mut base = *a;
    for i in 0..256 {
        if exp.bit(i) {
            result = fp_mul(&result, &base);
        }
        if i != 255 {
            base = fp_mul(&base, &base);
        }
    }
    result
}

#[derive(Clone, Copy)]
struct Jacobian {
    x: U256,
    y: U256,
    z: U256, // z == 0 => infinity
}

impl Jacobian {
    fn infinity() -> Self {
        Self {
            x: U256::ZERO,
            y: U256::ONE,
            z: U256::ZERO,
        }
    }
    fn from_affine(x: U256, y: U256) -> Self {
        if x.is_zero() && y.is_zero() {
            Self::infinity()
        } else {
            Self { x, y, z: U256::ONE }
        }
    }
    fn to_affine(&self) -> (U256, U256) {
        if self.z.is_zero() {
            return (U256::ZERO, U256::ZERO);
        }
        let z_inv = fp_inv(&self.z);
        let z_inv2 = fp_mul(&z_inv, &z_inv);
        let z_inv3 = fp_mul(&z_inv2, &z_inv);
        (fp_mul(&self.x, &z_inv2), fp_mul(&self.y, &z_inv3))
    }
    fn double(&self) -> Self {
        if self.z.is_zero() || self.y.is_zero() {
            return Self::infinity();
        }
        // a = 0 curve: S = 4XY^2, M = 3X^2
        let y2 = fp_mul(&self.y, &self.y);
        let s = fp_mul(&U256::from_u64(4), &fp_mul(&self.x, &y2));
        let m = fp_mul(&U256::from_u64(3), &fp_mul(&self.x, &self.x));
        let x3 = fp_sub(&fp_mul(&m, &m), &fp_mul(&U256::from_u64(2), &s));
        let y4 = fp_mul(&y2, &y2);
        let y3 = fp_sub(
            &fp_mul(&m, &fp_sub(&s, &x3)),
            &fp_mul(&U256::from_u64(8), &y4),
        );
        let z3 = fp_mul(&U256::from_u64(2), &fp_mul(&self.y, &self.z));
        Self {
            x: x3,
            y: y3,
            z: z3,
        }
    }
    fn add(&self, other: &Self) -> Self {
        if self.z.is_zero() {
            return *other;
        }
        if other.z.is_zero() {
            return *self;
        }
        let z1z1 = fp_mul(&self.z, &self.z);
        let z2z2 = fp_mul(&other.z, &other.z);
        let u1 = fp_mul(&self.x, &z2z2);
        let u2 = fp_mul(&other.x, &z1z1);
        let s1 = fp_mul(&self.y, &fp_mul(&other.z, &z2z2));
        let s2 = fp_mul(&other.y, &fp_mul(&self.z, &z1z1));
        if u1 == u2 {
            if s1 != s2 {
                return Self::infinity();
            }
            return self.double();
        }
        let h = fp_sub(&u2, &u1);
        let r = fp_sub(&s2, &s1);
        let h2 = fp_mul(&h, &h);
        let h3 = fp_mul(&h, &h2);
        let x3 = fp_sub(
            &fp_sub(&fp_mul(&r, &r), &h3),
            &fp_mul(&U256::from_u64(2), &fp_mul(&u1, &h2)),
        );
        let y3 = fp_sub(
            &fp_mul(&r, &fp_sub(&fp_mul(&u1, &h2), &x3)),
            &fp_mul(&s1, &h3),
        );
        let z3 = fp_mul(&h, &fp_mul(&self.z, &other.z));
        Self {
            x: x3,
            y: y3,
            z: z3,
        }
    }
    fn mul(&self, scalar: &U256) -> Self {
        let mut result = Self::infinity();
        for i in (0..256).rev() {
            result = result.double();
            if scalar.bit(i) {
                result = result.add(self);
            }
        }
        result
    }
}

fn bn_point(input: &[u8], idx: usize) -> Option<(U256, U256)> {
    let x = word(input, idx * 2);
    let y = word(input, idx * 2 + 1);
    let p = bn_p();
    if x.cmp_limbs(&p) != std::cmp::Ordering::Less || y.cmp_limbs(&p) != std::cmp::Ordering::Less {
        return None;
    }
    if x.is_zero() && y.is_zero() {
        return Some((x, y)); // infinity
    }
    // y^2 == x^3 + 3 (mod p)
    let lhs = fp_mul(&y, &y);
    let rhs = fp_add(&fp_mul(&fp_mul(&x, &x), &x), &U256::from_u64(3));
    if lhs != rhs {
        return None;
    }
    Some((x, y))
}

fn bn_out(point: (U256, U256)) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&point.0.to_be_bytes());
    out.extend_from_slice(&point.1.to_be_bytes());
    out
}

fn bn254_add(input: &[u8]) -> Option<Vec<u8>> {
    let (x1, y1) = bn_point(input, 0)?;
    let (x2, y2) = bn_point(input, 1)?;
    let sum = Jacobian::from_affine(x1, y1).add(&Jacobian::from_affine(x2, y2));
    Some(bn_out(sum.to_affine()))
}

fn bn254_mul(input: &[u8]) -> Option<Vec<u8>> {
    let (x, y) = bn_point(input, 0)?;
    let scalar = word(input, 2);
    let product = Jacobian::from_affine(x, y).mul(&scalar);
    Some(bn_out(product.to_affine()))
}

// ---------- BN254 pairing (EIP-197, batch 74) ----------
//
// Tower: Fp2 = Fp[i]/(i^2+1), Fp6 = Fp2[v]/(v^3 - xi) with
// xi = 9 + i, Fp12 = Fp6[w]/(w^2 - v). G2 lives on the sextic
// twist y^2 = x^3 + 3/xi over Fp2 (EIP-197 encoding: each Fp2
// coordinate is (imaginary, real)). The twist isomorphism
// psi(x, y) = (x*v, y*v*w) maps G2 into E(Fp12).
//
// Pairing: Tate pairing e(P, Q) = f_{r,P}(psi(Q))^((p^12-1)/r)
// with r the group order. Miller loop over the bits of r with
// line functions through multiples of P (G1, affine); vertical
// line denominators lie in Fp6 and are killed by the final
// exponent (which is a multiple of p^6-1), so they are skipped
// — including the final addition step T = -P, whose line is
// exactly that vertical line. Final exponentiation: easy part
// f^(p^6-1) via conjugation/inverse, then f^(p^2+1) via the
// p^2-Frobenius, then the hard part ^((p^4-p^2+1)/r).
// Validated against bilinearity identities and the EIP-197
// generator points in tests; product over pairs shares one
// final exponentiation.

/// Group order r in little-endian limbs.
const BN_R_LIMBS: [u64; 4] = [
    0x43e1_f593_f000_0001,
    0x2833_e848_79b9_7091,
    0xb850_45b6_8181_585d,
    0x3064_4e72_e131_a029,
];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Fp2 {
    c0: U256,
    c1: U256,
}

impl Fp2 {
    const ZERO: Self = Self {
        c0: U256::ZERO,
        c1: U256::ZERO,
    };
    const ONE: Self = Self {
        c0: U256::ONE,
        c1: U256::ZERO,
    };
    fn is_zero(&self) -> bool {
        self.c0.is_zero() && self.c1.is_zero()
    }
    fn add(&self, o: &Self) -> Self {
        Self {
            c0: fp_add(&self.c0, &o.c0),
            c1: fp_add(&self.c1, &o.c1),
        }
    }
    fn sub(&self, o: &Self) -> Self {
        Self {
            c0: fp_sub(&self.c0, &o.c0),
            c1: fp_sub(&self.c1, &o.c1),
        }
    }
    fn neg(&self) -> Self {
        Self::ZERO.sub(self)
    }
    fn mul(&self, o: &Self) -> Self {
        // Karatsuba: 3 Fp multiplications.
        let ac = fp_mul(&self.c0, &o.c0);
        let bd = fp_mul(&self.c1, &o.c1);
        let sum = fp_mul(&fp_add(&self.c0, &self.c1), &fp_add(&o.c0, &o.c1));
        Self {
            c0: fp_sub(&ac, &bd),
            c1: fp_sub(&fp_sub(&sum, &ac), &bd),
        }
    }
    fn mul_fp(&self, s: &U256) -> Self {
        Self {
            c0: fp_mul(&self.c0, s),
            c1: fp_mul(&self.c1, s),
        }
    }
    fn inv(&self) -> Self {
        let norm = fp_add(&fp_mul(&self.c0, &self.c0), &fp_mul(&self.c1, &self.c1));
        let norm_inv = fp_inv(&norm);
        Self {
            c0: fp_mul(&self.c0, &norm_inv),
            c1: fp_mul(&fp_sub(&U256::ZERO, &self.c1), &norm_inv),
        }
    }
    /// Multiply by xi = 9 + i.
    fn mul_xi(&self) -> Self {
        // (9+i)(c0 + c1 i) = (9c0 - c1) + (c0 + 9c1) i
        let nine = U256::from_u64(9);
        Self {
            c0: fp_sub(&fp_mul(&self.c0, &nine), &self.c1),
            c1: fp_add(&self.c0, &fp_mul(&self.c1, &nine)),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Fp6 {
    c0: Fp2,
    c1: Fp2,
    c2: Fp2,
}

impl Fp6 {
    const ZERO: Self = Self {
        c0: Fp2::ZERO,
        c1: Fp2::ZERO,
        c2: Fp2::ZERO,
    };
    const ONE: Self = Self {
        c0: Fp2::ONE,
        c1: Fp2::ZERO,
        c2: Fp2::ZERO,
    };
    fn add(&self, o: &Self) -> Self {
        Self {
            c0: self.c0.add(&o.c0),
            c1: self.c1.add(&o.c1),
            c2: self.c2.add(&o.c2),
        }
    }
    fn sub(&self, o: &Self) -> Self {
        Self {
            c0: self.c0.sub(&o.c0),
            c1: self.c1.sub(&o.c1),
            c2: self.c2.sub(&o.c2),
        }
    }
    fn neg(&self) -> Self {
        Self {
            c0: self.c0.neg(),
            c1: self.c1.neg(),
            c2: self.c2.neg(),
        }
    }
    fn mul(&self, o: &Self) -> Self {
        // Schoolbook with v^3 = xi reduction.
        let t0 = self.c0.mul(&o.c0);
        let t1 = self.c0.mul(&o.c1).add(&self.c1.mul(&o.c0));
        let t2 = self
            .c0
            .mul(&o.c2)
            .add(&self.c1.mul(&o.c1))
            .add(&self.c2.mul(&o.c0));
        let t3 = self.c1.mul(&o.c2).add(&self.c2.mul(&o.c1));
        let t4 = self.c2.mul(&o.c2);
        Self {
            c0: t0.add(&t3.mul_xi()),
            c1: t1.add(&t4.mul_xi()),
            c2: t2,
        }
    }
    fn mul_v(&self) -> Self {
        // v * (c0 + c1 v + c2 v^2) = xi*c2 + c0 v + c1 v^2
        Self {
            c0: self.c2.mul_xi(),
            c1: self.c0,
            c2: self.c1,
        }
    }
    fn inv(&self) -> Self {
        // Solve via the standard adjugate formulas for
        // Fp2[v]/(v^3-xi): with
        //   A = c0^2 - xi c1 c2
        //   B = xi c2^2 - c0 c1
        //   C = c1^2 - c0 c2
        //   F = c0 A + xi (c2 B + c1 C)
        // inverse = (A, B, C) / F.
        let a = self.c0.mul(&self.c0).sub(&self.c1.mul(&self.c2).mul_xi());
        let b = self.c2.mul(&self.c2).mul_xi().sub(&self.c0.mul(&self.c1));
        let c = self.c1.mul(&self.c1).sub(&self.c0.mul(&self.c2));
        let f = self
            .c0
            .mul(&a)
            .add(&self.c2.mul(&b).add(&self.c1.mul(&c)).mul_xi());
        let f_inv = f.inv();
        Self {
            c0: a.mul(&f_inv),
            c1: b.mul(&f_inv),
            c2: c.mul(&f_inv),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Fp12 {
    c0: Fp6,
    c1: Fp6,
}

impl Fp12 {
    const ONE: Self = Self {
        c0: Fp6::ONE,
        c1: Fp6::ZERO,
    };
    fn mul(&self, o: &Self) -> Self {
        let ac = self.c0.mul(&o.c0);
        let bd = self.c1.mul(&o.c1);
        let sum = self.c0.add(&self.c1).mul(&o.c0.add(&o.c1));
        Self {
            c0: ac.add(&bd.mul_v()),
            c1: sum.sub(&ac).sub(&bd),
        }
    }
    fn sqr(&self) -> Self {
        self.mul(self)
    }
    fn inv(&self) -> Self {
        let den = self.c0.mul(&self.c0).sub(&self.c1.mul(&self.c1).mul_v());
        let den_inv = den.inv();
        Self {
            c0: self.c0.mul(&den_inv),
            c1: self.c1.neg().mul(&den_inv),
        }
    }
    fn conj(&self) -> Self {
        // p^6-Frobenius: c0 + c1 w -> c0 - c1 w.
        Self {
            c0: self.c0,
            c1: self.c1.neg(),
        }
    }
    fn pow_limbs(&self, exp: &[u64]) -> Self {
        let mut result = Self::ONE;
        let mut started = false;
        for i in (0..exp.len() * 64).rev() {
            if started {
                result = result.sqr();
            }
            if (exp[i / 64] >> (i % 64)) & 1 == 1 {
                if started {
                    result = result.mul(self);
                } else {
                    result = *self;
                    started = true;
                }
            }
        }
        result
    }
    /// p^2-Frobenius. Fp2 coefficients are fixed by p^2;
    /// v -> zeta*v and w -> eta*w with zeta, eta in Fp:
    /// zeta = xi^((p^2-1)/3), eta^2 = zeta (eta = w^(p^2-1)).
    /// Constants verified in tests against naive ^(p^2).
    fn frobenius_p2(&self) -> Self {
        const ZETA: U256 = U256([
            0xe4bd_44e5_607c_fd48,
            0xc28f_069f_bb96_6e3d,
            0x5e6d_d9e7_e0ac_ccb0,
            0x3064_4e72_e131_a029,
        ]);
        const ETA: U256 = U256([
            0xe4bd_44e5_607c_fd49,
            0xc28f_069f_bb96_6e3d,
            0x5e6d_d9e7_e0ac_ccb0,
            0x3064_4e72_e131_a029,
        ]);
        let zeta2 = fp_mul(&ZETA, &ZETA);
        let f6 = |c: &Fp6| Fp6 {
            c0: c.c0,
            c1: c.c1.mul_fp(&ZETA),
            c2: c.c2.mul_fp(&zeta2),
        };
        let d1 = f6(&self.c1);
        Self {
            c0: f6(&self.c0),
            c1: Fp6 {
                c0: d1.c0.mul_fp(&ETA),
                c1: d1.c1.mul_fp(&ETA),
                c2: d1.c2.mul_fp(&ETA),
            },
        }
    }
}

/// Hard-part final exponent (p^4 - p^2 + 1) / r, little-endian.
const BN_FINAL_EXP_HARD: [u64; 12] = [
    0xe81b_b482_ccdf_42b1,
    0x5abf_5cc4_f49c_36d4,
    0xf115_4e7e_1da0_14fd,
    0xdcc7_b44c_87cd_bacf,
    0xaaa4_41e3_954b_cf8a,
    0x6b88_7d56_d509_5f23,
    0x7958_1e16_f3fd_90c6,
    0x3b1b_1355_d189_227d,
    0x4e52_9a58_6187_6f6b,
    0x6c0e_b522_d5b1_2278,
    0x331e_c151_8317_7faf,
    0x01ba_aa71_0b07_59ad,
];

fn final_exponentiation(f: &Fp12) -> Fp12 {
    // Easy part 1: f^(p^6 - 1) = conj(f) / f.
    let g = f.conj().mul(&f.inv());
    // Easy part 2: g^(p^2 + 1).
    let g = g.frobenius_p2().mul(&g);
    // Hard part: g^((p^4 - p^2 + 1) / r).
    g.pow_limbs(&BN_FINAL_EXP_HARD)
}

/// G2 point on the twist, affine; `None` = infinity.
type G2Point = Option<(Fp2, Fp2)>;

fn twist_b() -> Fp2 {
    // 3 / (9 + i), precomputed limbs.
    Fp2 {
        c0: U256([
            0x3267_e6dc_24a1_38e5,
            0xb5b4_c5e5_59db_efa3,
            0x81be_1899_1be0_6ac3,
            0x2b14_9d40_ceb8_aaae,
        ]),
        c1: U256([
            0xe4a2_bd06_85c3_15d2,
            0xa74f_a084_e52d_1852,
            0xcd2c_afad_eed8_fdf4,
            0x0971_3b03_af0f_ed4,
        ]),
    }
}

fn g2_parse(input: &[u8], offset: usize) -> Option<G2Point> {
    let word_at = |i: usize| -> Option<U256> {
        let start = offset + i * 32;
        let w = U256::from_be_bytes(input.get(start..start + 32)?);
        if w.cmp_limbs(&bn_p()) != std::cmp::Ordering::Less {
            return None;
        }
        Some(w)
    };
    // EIP-197 encoding: (x_imag, x_real, y_imag, y_real).
    let x = Fp2 {
        c0: word_at(1)?,
        c1: word_at(0)?,
    };
    let y = Fp2 {
        c0: word_at(3)?,
        c1: word_at(2)?,
    };
    if x.is_zero() && y.is_zero() {
        return Some(None);
    }
    if y.mul(&y) != x.mul(&x).mul(&x).add(&twist_b()) {
        return None;
    }
    Some(Some((x, y)))
}

/// G2 Jacobian point (z == 0 is infinity) for the subgroup
/// check: scalar multiplication by r with no field inversions.
#[derive(Clone, Copy)]
struct G2Jacobian {
    x: Fp2,
    y: Fp2,
    z: Fp2,
}

impl G2Jacobian {
    fn infinity() -> Self {
        Self {
            x: Fp2::ZERO,
            y: Fp2::ONE,
            z: Fp2::ZERO,
        }
    }
    fn double(&self) -> Self {
        if self.z.is_zero() || self.y.is_zero() {
            return Self::infinity();
        }
        let y2 = self.y.mul(&self.y);
        let s = self.x.mul(&y2).mul_fp(&U256::from_u64(4));
        let m = self.x.mul(&self.x).mul_fp(&U256::from_u64(3));
        let x3 = m.mul(&m).sub(&s.mul_fp(&U256::from_u64(2)));
        let y3 = m
            .mul(&s.sub(&x3))
            .sub(&y2.mul(&y2).mul_fp(&U256::from_u64(8)));
        let z3 = self.y.mul(&self.z).mul_fp(&U256::from_u64(2));
        Self {
            x: x3,
            y: y3,
            z: z3,
        }
    }
    fn add(&self, other: &Self) -> Self {
        if self.z.is_zero() {
            return *other;
        }
        if other.z.is_zero() {
            return *self;
        }
        let z1z1 = self.z.mul(&self.z);
        let z2z2 = other.z.mul(&other.z);
        let u1 = self.x.mul(&z2z2);
        let u2 = other.x.mul(&z1z1);
        let s1 = self.y.mul(&other.z.mul(&z2z2));
        let s2 = other.y.mul(&self.z.mul(&z1z1));
        if u1 == u2 {
            if s1 != s2 {
                return Self::infinity();
            }
            return self.double();
        }
        let h = u2.sub(&u1);
        let r_ = s2.sub(&s1);
        let h2 = h.mul(&h);
        let h3 = h.mul(&h2);
        let x3 = r_
            .mul(&r_)
            .sub(&h3)
            .sub(&u1.mul(&h2).mul_fp(&U256::from_u64(2)));
        let y3 = r_.mul(&u1.mul(&h2).sub(&x3)).sub(&s1.mul(&h3));
        let z3 = h.mul(&self.z).mul(&other.z);
        Self {
            x: x3,
            y: y3,
            z: z3,
        }
    }
}

fn g2_mul_r_is_infinity(p: &(Fp2, Fp2)) -> bool {
    let mut result = G2Jacobian::infinity();
    let mut base = G2Jacobian {
        x: p.0,
        y: p.1,
        z: Fp2::ONE,
    };
    for i in 0..256 {
        if (BN_R_LIMBS[i / 64] >> (i % 64)) & 1 == 1 {
            result = result.add(&base);
        }
        if i != 255 {
            base = base.double();
        }
    }
    result.z.is_zero()
}

/// Miller loop f_{r,P}(psi(Q)); P affine G1, Q affine G2,
/// both non-infinity. T is tracked in Jacobian coordinates;
/// line functions are scaled by Fp factors (killed by the
/// final exponentiation, like the Fp6 vertical denominators)
/// so no field inversion is needed per step:
/// - doubling line scaled by 2y*Z^6:
///     c0 = (3X^3 - 2Y^2) - 3X^2 Z^2 * qx * v
///     c1 = 2Y Z^3 * qy * v
/// - addition line (T + P) scaled by (x_P - x)*Z^5:
///     c0 = [(y_P Z^3 - Y)X - (x_P Z^2 - X)Y]
///          - (y_P Z^3 - Y)Z^2 * qx * v
///     c1 = (x_P Z^2 - X)Z^3 * qy * v
fn miller(p: (U256, U256), q: (Fp2, Fp2)) -> Fp12 {
    let (qx, qy) = q;
    let line = |c0_const: U256, c0_v: Fp2, c1_v: Fp2| -> Fp12 {
        Fp12 {
            c0: Fp6 {
                c0: Fp2 {
                    c0: c0_const,
                    c1: U256::ZERO,
                },
                c1: c0_v,
                c2: Fp2::ZERO,
            },
            c1: Fp6 {
                c0: Fp2::ZERO,
                c1: c1_v,
                c2: Fp2::ZERO,
            },
        }
    };
    let doubling_line = |t: &Jacobian| -> Fp12 {
        let x2 = fp_mul(&t.x, &t.x);
        let z2 = fp_mul(&t.z, &t.z);
        let z3 = fp_mul(&z2, &t.z);
        let c0_const = fp_sub(
            &fp_mul(&U256::from_u64(3), &fp_mul(&x2, &t.x)),
            &fp_mul(&U256::from_u64(2), &fp_mul(&t.y, &t.y)),
        );
        let c0_v = qx
            .mul_fp(&fp_mul(&U256::from_u64(3), &fp_mul(&x2, &z2)))
            .neg();
        let c1_v = qy.mul_fp(&fp_mul(&U256::from_u64(2), &fp_mul(&t.y, &z3)));
        line(c0_const, c0_v, c1_v)
    };
    let addition_line = |t: &Jacobian| -> Fp12 {
        let z2 = fp_mul(&t.z, &t.z);
        let z3 = fp_mul(&z2, &t.z);
        // dx = x_P Z^2 - X, dy = y_P Z^3 - Y
        let dx = fp_sub(&fp_mul(&p.0, &z2), &t.x);
        let dy = fp_sub(&fp_mul(&p.1, &z3), &t.y);
        let c0_const = fp_sub(&fp_mul(&dy, &t.x), &fp_mul(&dx, &t.y));
        let c0_v = qx.mul_fp(&fp_mul(&dy, &z2)).neg();
        let c1_v = qy.mul_fp(&fp_mul(&dx, &z3));
        line(c0_const, c0_v, c1_v)
    };

    let p_jac = Jacobian::from_affine(p.0, p.1);
    let mut f = Fp12::ONE;
    let mut t = p_jac;
    // Bits of r below the most significant bit (bit 253).
    for i in (0..253).rev() {
        f = f.sqr().mul(&doubling_line(&t));
        t = t.double();
        if (BN_R_LIMBS[i / 64] >> (i % 64)) & 1 == 1 {
            // T = -P exactly when the addition lands on
            // infinity; its line is the vertical line x - x_P
            // (Fp6-valued, killed by the final exponentiation),
            // so it is skipped. That happens only at i == 0.
            let next = t.add(&p_jac);
            if !next.z.is_zero() {
                // T == P needs the doubling line; the addition
                // formula degenerates (dx = dy = 0) there.
                let (tx, ty) = t.to_affine();
                if tx == p.0 && ty == p.1 {
                    f = f.mul(&doubling_line(&t));
                } else {
                    f = f.mul(&addition_line(&t));
                }
                t = next;
            }
        }
    }
    f
}

/// EIP-197 pairing check: product of e(P_i, Q_i) == 1.
/// Empty input is the empty product = 1. Invalid encodings,
/// off-curve points, and G2 points outside the prime-order
/// subgroup fail the call (`None`).
fn bn254_pairing(input: &[u8]) -> Option<Vec<u8>> {
    if !input.len().is_multiple_of(192) {
        return None;
    }
    let mut acc = Fp12::ONE;
    for chunk in input.chunks_exact(192) {
        let g1 = bn_point(chunk, 0)?;
        let g2 = g2_parse(chunk, 64)?;
        // Subgroup check (EIP-197): r * Q must be infinity.
        // G1 needs none: its cofactor is 1.
        if let Some(q) = &g2 {
            if !g2_mul_r_is_infinity(q) {
                return None;
            }
        }
        let g1_infinity = g1.0.is_zero() && g1.1.is_zero();
        if g1_infinity || g2.is_none() {
            continue; // pairing with infinity is 1
        }
        acc = acc.mul(&miller(g1, g2.unwrap()));
    }
    let result = final_exponentiation(&acc);
    let mut out = vec![0u8; 32];
    if result == Fp12::ONE {
        out[31] = 1;
    }
    Some(out)
}

// ---------- BLAKE2f (EIP-152) ----------

const BLAKE2_IV: [u64; 8] = [
    0x6a09e667f3bcc908,
    0xbb67ae8584caa73b,
    0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1,
    0x510e527fade682d1,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,
];
const BLAKE2_SIGMA: [[usize; 16]; 12] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
];

fn blake2f(input: &[u8]) -> Option<Vec<u8>> {
    if input.len() != 213 {
        return None;
    }
    let rounds = u32::from_be_bytes(input[0..4].try_into().unwrap());
    // Bound validator CPU: EIP-152 charges 1 gas/round, and the
    // call's gas budget already bounds rounds in practice; this
    // cap additionally rejects absurd round counts outright.
    if rounds > 1_000_000 {
        return None;
    }
    let read64 = |off: usize| u64::from_le_bytes(input[off..off + 8].try_into().unwrap());
    let mut h = [0u64; 8];
    for i in 0..8 {
        h[i] = read64(4 + i * 8);
    }
    let mut m = [0u64; 16];
    for i in 0..16 {
        m[i] = read64(68 + i * 8);
    }
    let t0 = read64(196);
    let t1 = read64(204);
    let f = input[212];
    if f > 1 {
        return None;
    }
    let mut v = [0u64; 16];
    v[..8].copy_from_slice(&h);
    v[8..].copy_from_slice(&BLAKE2_IV);
    v[12] ^= t0;
    v[13] ^= t1;
    if f == 1 {
        v[14] = !v[14];
    }
    fn g(v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize, x: u64, y: u64) {
        v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
        v[d] = (v[d] ^ v[a]).rotate_right(32);
        v[c] = v[c].wrapping_add(v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(24);
        v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
        v[d] = (v[d] ^ v[a]).rotate_right(16);
        v[c] = v[c].wrapping_add(v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(63);
    }
    for round in 0..rounds as usize {
        let s = &BLAKE2_SIGMA[round % 12];
        g(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
        g(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
        g(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
        g(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
        g(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
        g(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
        g(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
        g(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
    }
    let mut out = Vec::with_capacity(64);
    for i in 0..8 {
        out.extend_from_slice(&(h[i] ^ v[i] ^ v[i + 8]).to_le_bytes());
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(n: u8) -> [u8; 20] {
        let mut a = [0u8; 20];
        a[19] = n;
        a
    }

    #[test]
    fn batch73_ripemd160_vectors() {
        assert_eq!(
            hex::encode(ripemd160(b"")),
            "9c1185a5c5e9fc54612808977ee8f548b2258d31"
        );
        assert_eq!(
            hex::encode(ripemd160(b"abc")),
            "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"
        );
        assert_eq!(
            hex::encode(ripemd160(b"a")),
            "0bdc9d2d256b3ee9daae347be6f4dc835a467ffe"
        );
    }

    #[test]
    fn batch73_precompile_basics() {
        // identity
        assert_eq!(run_precompile(&addr(4), b"hello").unwrap(), b"hello");
        // sha256("")
        assert_eq!(
            hex::encode(run_precompile(&addr(2), b"").unwrap()),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        // ripemd160 precompile output is left-padded to 32 bytes
        let out = run_precompile(&addr(3), b"abc").unwrap();
        assert_eq!(out.len(), 32);
        assert_eq!(
            hex::encode(&out[12..]),
            "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"
        );
        // Pairing of infinity with infinity is the empty
        // product identity (batch 74); KZG / BLS fail honestly.
        let out = run_precompile(&addr(8), &[0u8; 192]).unwrap();
        assert_eq!(out[31], 1);
        assert!(run_precompile(&addr(10), &[0u8; 192]).is_none());
        assert!(run_precompile(&addr(0x0b), &[0u8; 128]).is_none());
        assert!(is_precompile(&addr(0x11)));
        assert!(!is_precompile(&addr(0x12)));
    }

    #[test]
    fn batch73_ecrecover_precompile() {
        let mut key = [0u8; 32];
        key[31] = 1;
        let signing_key = k256::ecdsa::SigningKey::from_bytes((&key).into()).unwrap();
        let hash = [7u8; 32];
        let (sig, recovery_id) = signing_key.sign_prehash_recoverable(&hash).unwrap();
        let mut input = Vec::new();
        input.extend_from_slice(&hash);
        let mut v = [0u8; 32];
        v[31] = 27 + recovery_id.to_byte();
        input.extend_from_slice(&v);
        input.extend_from_slice(&sig.to_bytes());
        let out = run_precompile(&addr(1), &input).unwrap();
        assert_eq!(
            hex::encode(&out[12..]),
            "7e5f4552091a69125d5dfcb7b8c2659029395bdf"
        );
        // Invalid v returns empty (Ethereum semantics), not failure.
        let mut bad = input.clone();
        bad[63] = 29;
        assert_eq!(run_precompile(&addr(1), &bad).unwrap(), Vec::<u8>::new());
    }

    #[test]
    fn batch73_modexp() {
        let mut input = Vec::new();
        for len in [1u8, 1, 1] {
            let mut w = [0u8; 32];
            w[31] = len;
            input.extend_from_slice(&w);
        }
        input.extend_from_slice(&[3, 4, 5]); // 3^4 mod 5 = 1
        assert_eq!(run_precompile(&addr(5), &input).unwrap(), vec![1]);
        // Oversize length fails the call.
        let mut big = Vec::new();
        for len in [0u16, 0, 257] {
            let mut w = [0u8; 32];
            w[30..].copy_from_slice(&len.to_be_bytes());
            big.extend_from_slice(&w);
        }
        assert!(run_precompile(&addr(5), &big).is_none());
    }

    #[test]
    fn batch73_bn254_add_mul() {
        // G = (1, 2)
        let mut g = Vec::new();
        g.extend_from_slice(&U256::ONE.to_be_bytes());
        g.extend_from_slice(&U256::from_u64(2).to_be_bytes());
        // G + G == 2*G
        let mut add_input = g.clone();
        add_input.extend_from_slice(&g);
        let sum = run_precompile(&addr(6), &add_input).unwrap();
        let mut mul_input = g.clone();
        mul_input.extend_from_slice(&U256::from_u64(2).to_be_bytes());
        let product = run_precompile(&addr(7), &mul_input).unwrap();
        assert_eq!(sum, product);
        assert_ne!(sum, vec![0u8; 64]);
        // 1*G == G, 0*G == infinity
        let mut one = g.clone();
        one.extend_from_slice(&U256::ONE.to_be_bytes());
        assert_eq!(run_precompile(&addr(7), &one).unwrap(), g);
        let mut zero = g.clone();
        zero.extend_from_slice(&U256::ZERO.to_be_bytes());
        assert_eq!(run_precompile(&addr(7), &zero).unwrap(), vec![0u8; 64]);
        // G + (-G) == infinity; -G = (1, p-2)
        let neg_y = bn_p().wrapping_sub(&U256::from_u64(2));
        let mut add_neg = g.clone();
        add_neg.extend_from_slice(&U256::ONE.to_be_bytes());
        add_neg.extend_from_slice(&neg_y.to_be_bytes());
        assert_eq!(run_precompile(&addr(6), &add_neg).unwrap(), vec![0u8; 64]);
        // Point not on curve fails.
        let mut bad = Vec::new();
        bad.extend_from_slice(&U256::ONE.to_be_bytes());
        bad.extend_from_slice(&U256::ONE.to_be_bytes());
        bad.extend_from_slice(&g);
        assert!(run_precompile(&addr(6), &bad).is_none());
    }

    // EIP-197 generator encodings (G1 = (1,2), G2 = P2 from
    // the EIP) and small multiples, cross-checked against an
    // independent Python implementation of the same tower.
    const G1_HEX: &str = "00000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000002";
    const NEG_G1_HEX: &str = "000000000000000000000000000000000000000000000000000000000000000130644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd45";
    const G2_HEX: &str = "198e9393920d483a7260bfb731fb5d25f1aa493335a9e71297e485b7aef312c21800deef121f1e76426a00665e5c4479674322d4f75edadd46debd5cd992f6ed090689d0585ff075ec9e99ad690c3395bc4b313370b38ef355acdadcd122975b12c85ea5db8c6deb4aab71808dcb408fe3d1e7690c43d37b4ce6cc0166fa7daa";
    const G1_3_HEX: &str = "0769bf9ac56bea3ff40232bcb1b6bd159315d84715b8e679f2d355961915abf02ab799bee0489429554fdb7c8d086475319e63b40b9c5b57cdf1ff3dd9fe2261";
    const G2_3_HEX: &str = "1014772f57bb9742735191cd5dcfe4ebbc04156b6878a0a7c9824f32ffb66e8506064e784db10e9051e52826e192715e8d7e478cb09a5e0012defa0694fbc7f5021e2335f3354bb7922ffcc2f38d3323dd9453ac49b55441452aeaca147711b2058e1d5681b5b9e0074b0f9c8d2c68a069b920d74521e79765036d57666c5597";
    // On-twist point outside the prime-order subgroup
    // (x = 1, y from the twist equation; r*Q != infinity).
    const G2_NON_SUBGROUP_HEX: &str = "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000010d1271953ed9ea0836846e70a1934187998c7f790cb4d7511b7f8da82de048a42869111d5381f072f8e2728fdb825a51aadd70e52c9830e9ab4b871c0531f1bb";

    fn pairing_result(pairs: &[(&str, &str)]) -> Option<u8> {
        let mut input = Vec::new();
        for (g1, g2) in pairs {
            input.extend_from_slice(&hex::decode(g1).unwrap());
            input.extend_from_slice(&hex::decode(g2).unwrap());
        }
        run_precompile(&addr(8), &input).map(|out| out[31])
    }

    #[test]
    fn batch74_pairing_eip197_generators() {
        // Empty product = 1.
        assert_eq!(pairing_result(&[]), Some(1));
        // e(G1, G2) != 1 (non-degenerate).
        assert_eq!(pairing_result(&[(G1_HEX, G2_HEX)]), Some(0));
        // e(G1, G2) * e(-G1, G2) = 1.
        assert_eq!(
            pairing_result(&[(G1_HEX, G2_HEX), (NEG_G1_HEX, G2_HEX)]),
            Some(1)
        );
        // Bilinearity: e(3G1, G2) * e(-G1, 3G2) = 1, but
        // e(3G1, 3G2) alone != 1.
        assert_eq!(
            pairing_result(&[(G1_3_HEX, G2_HEX), (NEG_G1_HEX, G2_3_HEX)]),
            Some(1)
        );
        assert_eq!(pairing_result(&[(G1_3_HEX, G2_3_HEX)]), Some(0));
        // Infinity pairs contribute 1.
        let zero_g1 = "00".repeat(64);
        let zero_g2 = "00".repeat(128);
        assert_eq!(
            pairing_result(&[(&zero_g1, G2_HEX), (G1_HEX, &zero_g2)]),
            Some(1)
        );
    }

    #[test]
    fn batch74_pairing_rejects_invalid() {
        // Length not a multiple of 192.
        assert!(run_precompile(&addr(8), &[0u8; 191]).is_none());
        assert!(run_precompile(&addr(8), &[0u8; 193]).is_none());
        // G1 off-curve (1, 1).
        let mut bad_g1 = vec![0u8; 64];
        bad_g1[31] = 1;
        bad_g1[63] = 1;
        let mut input = bad_g1;
        input.extend_from_slice(&hex::decode(G2_HEX).unwrap());
        assert!(run_precompile(&addr(8), &input).is_none());
        // G2 off-twist: generator with y_real incremented.
        let mut g2 = hex::decode(G2_HEX).unwrap();
        g2[127] ^= 1;
        let mut input = hex::decode(G1_HEX).unwrap();
        input.extend_from_slice(&g2);
        assert!(run_precompile(&addr(8), &input).is_none());
        // G2 on-twist but outside the subgroup.
        assert_eq!(pairing_result(&[(G1_HEX, G2_NON_SUBGROUP_HEX)]), None);
        // Coordinate >= p.
        let mut input = hex::decode(G1_HEX).unwrap();
        input[..32].copy_from_slice(&bn_p().to_be_bytes());
        input.extend_from_slice(&hex::decode(G2_HEX).unwrap());
        assert!(run_precompile(&addr(8), &input).is_none());
    }

    #[test]
    fn batch74_montgomery_fp_mul_matches_generic() {
        let p = bn_p();
        let cases = [
            (U256::ZERO, U256::ONE),
            (U256::ONE, U256::ONE),
            (p.wrapping_sub(&U256::ONE), p.wrapping_sub(&U256::ONE)),
            (p.wrapping_sub(&U256::ONE), U256::from_u64(2)),
            (
                U256([0xdead_beef, 0x1234_5678, 0x9abc_def0, 0x0fed_cba9]),
                U256([0x1111_2222, 0x3333_4444, 0x5555_6666, 0x0777_8888]),
            ),
        ];
        for (a, b) in cases {
            assert_eq!(fp_mul(&a, &b), a.mul_mod(&b, &p), "fp_mul({a:?}, {b:?})");
        }
        // Twist constant really is 3/(9+i).
        let xi = Fp2 {
            c0: U256::from_u64(9),
            c1: U256::ONE,
        };
        assert_eq!(
            twist_b().mul(&xi),
            Fp2 {
                c0: U256::from_u64(3),
                c1: U256::ZERO
            }
        );
    }

    #[test]
    fn batch74_frobenius_p2_matches_naive_pow() {
        // A fixed non-trivial Fp12 element; naive ^(p^2) via
        // square-and-multiply over the 508-bit exponent.
        let f = Fp12 {
            c0: Fp6 {
                c0: Fp2 {
                    c0: U256::from_u64(3),
                    c1: U256::from_u64(5),
                },
                c1: Fp2 {
                    c0: U256::from_u64(7),
                    c1: U256::from_u64(11),
                },
                c2: Fp2 {
                    c0: U256::from_u64(13),
                    c1: U256::from_u64(17),
                },
            },
            c1: Fp6 {
                c0: Fp2 {
                    c0: U256::from_u64(19),
                    c1: U256::from_u64(23),
                },
                c1: Fp2 {
                    c0: U256::from_u64(29),
                    c1: U256::from_u64(31),
                },
                c2: Fp2 {
                    c0: U256::from_u64(37),
                    c1: U256::from_u64(41),
                },
            },
        };
        // p^2 limbs via U256 arithmetic is not available
        // (overflow); build the exponent from p's limbs with
        // a small schoolbook square in the test.
        let p_limbs = BN_P_LIMBS;
        let mut p2 = [0u64; 8];
        for i in 0..4 {
            let mut carry: u128 = 0;
            for j in 0..4 {
                let cur = p2[i + j] as u128 + p_limbs[i] as u128 * p_limbs[j] as u128 + carry;
                p2[i + j] = cur as u64;
                carry = cur >> 64;
            }
            p2[i + 4] = carry as u64;
        }
        assert_eq!(f.frobenius_p2(), f.pow_limbs(&p2));
        // Fp6/Fp12 inverses round-trip.
        assert_eq!(f.mul(&f.inv()), Fp12::ONE);
    }

    #[test]
    fn batch74_modexp_gas_eip2565() {
        let gas = |base_len: u8, exp: &[u8], mod_len: u8| -> u64 {
            let mut input = Vec::new();
            for len in [base_len, exp.len() as u8, mod_len] {
                let mut w = [0u8; 32];
                w[31] = len;
                input.extend_from_slice(&w);
            }
            input.extend_from_slice(&vec![1u8; base_len as usize]);
            input.extend_from_slice(exp);
            input.extend_from_slice(&vec![1u8; mod_len as usize]);
            precompile_gas(&addr(5), &input)
        };
        // Tiny: floor of 200.
        assert_eq!(gas(1, &[4], 1), 200);
        // 32-byte operands, exponent 65537 (bitlen 17):
        // words=4, complexity=16, iterations=16,
        // 16*16/3 = 85 -> floor 200.
        assert_eq!(gas(32, &[1, 0, 1], 32), 200);
        // 256-byte operands, exponent 65537:
        // words=32, complexity=1024, iterations=16,
        // 1024*16/3 = 5461.
        assert_eq!(gas(255, &[1, 0, 1], 255), 5_461);
        // Exponent 0 and 1 both give iterations=1.
        assert_eq!(gas(255, &[0], 255), 341);
        assert_eq!(gas(255, &[1], 255), 341);
    }

    #[test]
    fn batch73_blake2f_abc_vector() {
        // BLAKE2b-512("abc") via one final compression:
        // h = IV, m = "abc" || 0..., t = 3, f = 1, rounds = 12.
        let mut input = Vec::new();
        input.extend_from_slice(&12u32.to_be_bytes());
        for word in BLAKE2_IV {
            input.extend_from_slice(&word.to_le_bytes());
        }
        let mut block = [0u8; 128];
        block[..3].copy_from_slice(b"abc");
        input.extend_from_slice(&block);
        input.extend_from_slice(&3u64.to_le_bytes());
        input.extend_from_slice(&0u64.to_le_bytes());
        input.push(1);
        assert_eq!(input.len(), 213);
        // NOTE: h must be IV with parameter block XORed for a
        // real BLAKE2b-512 digest (h0 ^= 0x01010000 ^ 64). Apply
        // it so the expected digest below is the standard one.
        let h0 = BLAKE2_IV[0] ^ 0x0101_0000 ^ 64;
        input[4..12].copy_from_slice(&h0.to_le_bytes());
        let out = blake2f(&input).unwrap();
        // Batch 74: 0x09 dispatch actually routes here.
        assert_eq!(run_precompile(&addr(9), &input).unwrap(), out);
        assert_eq!(
            hex::encode(out),
            "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"
        );
        // Wrong length / bad final flag fail.
        assert!(blake2f(&input[..212]).is_none());
        let mut bad = input.clone();
        bad[212] = 2;
        assert!(blake2f(&bad).is_none());
    }
}
