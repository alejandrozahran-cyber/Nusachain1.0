# Pre-testnet PQ migration: ML-DSA-44 transaction v4

Legacy Dilithium2 (native hybrid tx v2) is retired before public testnet.
RUSTSEC-2026-0593 has no upstream patch. The shared Rust crate uses the
FIPS 204 implementation fips204 0.5.2, which includes fixes for
RUSTSEC-2026-0682 and RUSTSEC-2026-0707. Independent security review is
still required. This is not an assertion of a validated FIPS module.

- Native hybrid wire version is 4. Versions 1 (Ed25519) and 3
  (secp256k1/EVM) and chain IDs and tokenomics are unchanged.
- Hybrid address commitment domain: `nusa-addr:mldsa44:v4`.
  Tx signing: `nusa-tx-ed25519:mldsa44:v4` and
  `nusa-tx-pq:mldsa44:v4`. Request PQ domain:
  `nusa-signed-request-pq:mldsa44:v4`. Headers:
  `x-nusa-mldsa44-pubkey`, `x-nusa-mldsa44-sig`.
  FIPS 204 pure mode with empty context signs these protocol inputs.
- Public key is 1312 bytes, signature 2420 bytes, secret 32-byte FIPS 204
  keygen seed. Same-sized legacy public/signature bytes do not imply
  compatibility; old wire version and old authentication headers reject.
  FFI names are explicitly ml-dsa-44/65/87; legacy names reject.
- Existing hybrid addresses change; no automatic account balance/nonce
  migration, and existing secret files must never be overwritten.
  This is a pre-public-testnet protocol cutover, not safe for an existing
  funded network. Back up the old keys and data; only regenerate with
  explicit operator authority. For a fresh testnet keep the existing
  Ed25519 seed if desired and generate a NEW ML-DSA seed. Use
  `NUSA_SIG_ALG=ml-dsa-44 NUSA_KEY_OUT=/path/to/new-keys.env`
  with `gen_nusa_tx` (existing Ed25519 seed via NUSA_PRIVKEY); do not
  expose key material. Validator-kit rejects old key schema and requires
  new configuration with coordinated genesis/peer identities.
- Post-quantum is still opt-in and limited to native hybrid transactions
  and signed module requests. Consensus, Ethereum tx, L3, bridge and
  browser wallet are not end-to-end quantum-resistant.
- Verify all CI jobs, cargo audit, Python audit, known vectors,
  null/malformed/tampered rejection and fresh testnet interoperability.
  No mainnet release or migration of funded accounts is authorized.
