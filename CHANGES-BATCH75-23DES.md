# Batch 75 — Rebrand Zarax (ZRAX / ZRAXD) + EVM warm/cold & intrinsic gas (23 Dec 2026)

Founder decision (23 Dec 2026, ~02:12 WIB): rebrand now, before any
public testnet, because the previous identity collided on three
layers with live projects found the same night:

- Chain name "NusaChain" — also NusaCoin (NUX), nusachain.org,
  Bitcoin-Core fork, PoW X11, genesis 1 Dec 2025, cap 18M, no EVM;
  plus a separate NUSAChain/NST at nusatoken.com.
- Coin ticker "NUSA" — Nusa Finance (Indonesian DeFi, BEP-20 since
  2022, Indodax NUSA-IDR pair).
- Stablecoin ticker "NUSD" — Neutrl USD and Nexus USD (Synapse).

New identity, chosen by the Founder: **chain Zarax, native coin
ZRAX, stablecoin ZRAXD** (wrapped native: WZRAX). Checked before
adoption: no live crypto project named Zarax found; ZAR (Zarix),
ZARX (rand stablecoin), ZARA and ZUSD (GMO USD / Zasset) are taken,
hence ZRAX / ZRAXD. Domain registrar availability and DJKI
trademark are **not yet verified** — do not claim them.

## What changed

- User-facing identity everywhere current: code asset strings
  (native leg, DEX pairs `ZRAX-USDC` / `ZRAXD-USDC`, stablecoin
  symbol, bridge native asset, reserved tickers), config examples,
  wallet (EIP-3085 chainName `Zarax` / `Zarax Testnet`,
  nativeCurrency ZRAX), explorer, web wallet, docs, README,
  TOKENOMICS.
- Historical `CHANGES-*.md` batch records are **not** rewritten;
  they remain the audit trail under the old name.
- GitHub repository name and domains are **not** renamed (separate
  Founder decision); repo URLs still point at Nusachain1.0.

## What deliberately did not change

- Chain IDs: mainnet 1313376900, testnet 1313376901.
- Economics: cap 19,000,000 = dev fund 2,000,000 + Founder
  1,000,000 + public emission 16,000,000; BFT-only (miner disabled
  fail-closed), reward 5, halving 1,600,000 blocks, 12s block time,
  dynamic UBI equal split.
- Protocol identifiers kept for compatibility, documented as
  legacy: `nusa1...` bech32 address prefix, `NUSA_*` environment
  variable prefix, `x-nusa-*` signed headers, crate/module names
  (`nusa_chain`, `nusa_tx`), auditor rule ids NUSA000-113. Renaming
  these would break existing keys, configs and clients for no
  user-facing gain; revisit only with a coordinated migration.
- No anti-spam fee, no QRIS/payments, VPS/testnet untouched.

## EVM gap closure

- EIP-2929 warm/cold access: cold account 2600, cold slot 2100,
  warm 100, applied to BALANCE, EXTCODESIZE, EXTCODECOPY,
  EXTCODEHASH, SLOAD, SSTORE (cold surcharge), CALL family and
  SELFDESTRUCT beneficiary. Sender, recipient/created account,
  coinbase and precompiles 0x01..=0x09 are pre-warmed. EIP-2930
  access lists are not in the tx format yet.
- Intrinsic transaction gas in `execute_top_level`: 21000 +
  4/16 per calldata byte; creation adds 32000 + 2 per initcode
  word (EIP-3860). A gas limit below intrinsic is out-of-gas
  consuming the whole limit. `eth_estimateGas` no longer adds
  21000 on top (gas_used already includes intrinsic).
- KZG point evaluation (0x0a) and BLS12-381 (0x0b..=0x11) remain
  fail-closed: no trusted-setup constants are vendored without
  verified provenance.
- EVM scheme string bumped to `evm-v3:...` in the config hash, so
  pre-75 nodes are rejected at handshake instead of diverging.
  Asset-symbol strings are part of replicated state; this is a
  coordinated upgrade while the public testnet is OFF.

## Remaining Founder decisions

Signer multisig addresses/threshold, UBI provider, bridge
withdraw, GameFi rules, public testnet timing, external audit,
domain/trademark registration for Zarax, repository rename.
