# Pre-testnet hardening 06 — EVM block gas reservation (candidate)

The v3 wallet transaction already enforces a maximum declared gas
limit of 30,000,000 per transaction, matching the EVM block context.
However, a block could contain many such transactions without a limit
on the sum of their gas reservations.

This change enforces a deterministic aggregate maximum of 30,000,000
declared gas across all v3 transactions in a block, using checked
arithmetic before effects. Both decoded proposal validation and
finalized block application reject an over-budget block. The common
block execution path performs the same check before unbonding or
other mutations, including speculative execution. Reverted/failed
included transactions still reserve their declared gas.

Both the BFT proposer and the single-node developer producer take a
FIFO gas-bounded prefix, leaving the remainder in the mempool; they
do not skip ahead and reorder the sender sequence. Native v1/v4
transactions contribute no EVM gas. The context uses the same shared
block limit and the rule is included in the consensus config hash,
so pre-change peers cannot silently negotiate mixed rules. Coordinate
the upgraded pre-testnet nodes; this is not a mainnet activation.

Regression tests exercise exact cap, over-cap signed transactions,
native transactions, malformed gas and the execution rejection before
state changes, plus the developer producer retaining deferred txs.
The declared limit is deliberately conservative: unused gas headroom
is not reclaimed in the same block. No gas price, wallet fixed fee,
reward, supply, or chain ID changes. Actual-fee accounting, other
compute and memory budgets, external audit and independent testnet
remain separate work.
