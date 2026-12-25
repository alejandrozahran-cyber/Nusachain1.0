# Pre-testnet hardening 07 — bridge relayer cursor integrity (candidate)

Previously the relayer swallowed exceptions from selected deposit logs
and continued scanning. It could attest a partial events root and
advance its persisted cursor past an unparseable deposit.

The relayer now verifies the entire bounded scan window before
submitting a claim, reserving a nonce or updating the cursor. It
rejects malformed ABI/quantity data, missing or duplicate log identity,
removed logs, unexpected decoded args, out-of-range events, wrong
configured topic and blockHash mismatches. Consecutive fetched EVM
blocks must link by their actual EVM hashes within the scanned window.
The exact ABI deposit topic is required in live configuration; dry-run
can use it too. A contract with unsupported asset or noncanonical RPC
transaction hash fails closed. No change to claim/event ID format for
canonical RPC logs.

Regression tests use mocked EVM/ZaraX RPCs and temporary state files.
A mixed valid/malformed batch must make zero submissions and leave both
in-memory and persisted state unchanged; the corrected batch can retry.
Other regressions reject duplicate/removed/wrong-topic/unsafe quantities,
inconsistent block hashes and missing live topic.

This does not verify receipt trie proofs, establish trusted EVM finality
or independently verify every RPC result. In particular, parent hash
checking is within the scan window, not an authenticated transition
across restarts. The relayer and committee remain trust assumptions.
No vault, withdraw relayer, fiat integration, real transaction, or
deployment; external audit and independent testnet remain prerequisites.
