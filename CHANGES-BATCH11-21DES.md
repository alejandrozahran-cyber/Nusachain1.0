# Batch 11 (21 Dec 2026): gate 4 supply invariant, snapshot MAC, contract persistence

- CI: already green at c8e97b2 (run 50709557220, all 11 jobs success incl. Rust workspace); fee6a9e failure was fixed by batch 10.
- Gate 4: genesis allocations, dev faucet, PoW miner/pool now counted toward total_minted and cap-checked (MAX_SUPPLY unchanged 19M); UBI/bridge/rollup are escrow transfers; fee burn counted; tampered tokenomics fail closed. Adversarial tests incl. full equality sum(balances)+burned == minted on fresh chain.
- Snapshot MAC: HMAC-SHA256, NUSA_SNAPSHOT_MAC_KEY, fail-closed in mainnet/testnet/validators/production, dev warns. Symmetric key; quorum remains trust anchor.
- Contract registry persistence: NUSA_CONTRACT_REGISTRY_PATH file store, atomic rewrite, fail-closed corruption, deploy rollback on persist failure, ABI survives restart. Per-node (deploy not consensus-replicated).
Limits: historical uncounted dev credits not backfillable; raw add_balance primitives remain pub (test/bench only); PG paths of new helpers need integration run; miner UBI address mismatch pre-existing.
