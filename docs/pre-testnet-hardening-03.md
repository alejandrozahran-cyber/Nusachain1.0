# Pre-testnet hardening 03 — committed RPC reads (candidate)

The ambient block transaction and speculative module ledgers were shared
by process-wide WorldState clones. External callers could briefly see
a balance, receipt, or tip that subsequently rolled back.

This candidate serializes state-sensitive JSON-RPC queries/admission
and ordinary REST reads against the existing execution mutex, with a
bounded five-second acquisition wait, bounded read response execution,
and retryable busy errors. Mutating admission is not timed out mid-write.
Snapshot export/import, local faucet, and internal loopback own their
guards; no double-lock. Event long polls, websocket tip watcher and
metrics use short non-queuing guards on reads; never hold across sleeps,
streaming or outbound metrics requests. Read-only WASM call gets a
non-queuing compute permit while holding the committed read guard.
Receipt waiting probes under a short non-queuing guard and drops it
before notifications/timers, so a speculative persisted receipt is
never cached as finalized by the wait path. Slash-op admission also
serializes its receipt lookup, releasing the guard before gossip.

Regression coverage includes a blocked JSON-RPC balance read across
ambient rollback and rejection of a speculative persisted receipt,
alongside guard classification. This is a correctness-first isolation
approach, not a throughput optimization. It does not certify all
remaining P2P consensus reads, REST surfaces or resource budgets;
independent testnet, stress/soak, external audit and further review
remain required. No tokenomics/chain ID changes or deployment.
