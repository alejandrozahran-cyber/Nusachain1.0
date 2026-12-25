# Pre-testnet hardening 05 — snapshot transfer resource budget (candidate)

The previous peer assembler retained up to 32 MiB of raw chunks for
each peer (up to 128 peers, roughly 4 GiB of chunk storage alone).
Snapshot transfers now require an outstanding local request and one of
four node-wide receive slots. A request expires after 60 seconds;
expired slots are reclaimed on request or chunk activity and when a
connection closes. A completed snapshot retains its slot through
certificate checking and state import. Busy peers still use block sync.
Unsolicited or late chunks do not decode or allocate an assembly.

All chunks must agree on transfer hash, height, block hash, post-state
root and chunk count. Non-final chunks must have the canonical size;
conflicting duplicates, invalid metadata and mismatched decoded
envelopes are rejected. Hex decoding is capped before allocation.

P2P exports use two node-wide non-queuing slots. A shared slot is
retained by queued frames through socket writes or queue destruction;
a stalled write has a 30-second deadline. Failed queueing stops the
transfer. Wire serialization aborts when it would exceed 32 MiB instead
of constructing an unlimited serialized blob first.

Tests cover slot exhaustion/expiry, unsolicited and duplicate chunks,
metadata mismatch, completed-import slot ownership, queued export
slot ownership and capped serialization. The four receive slots cap
raw stored chunks at 128 MiB; additional reassembly, JSON parsing,
state import, outbound hex/frame and allocator overhead remain. This is
not a whole-process RSS bound: full state materialization, RPC export,
other peer messages, block execution and gas limits require separate
hardening. No tokenomics, chain ID, deployment or external audit claim.
