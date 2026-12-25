# Pre-testnet hardening 08 — strict BFT count quorum (candidate)

The existing weighted threshold is strictly greater than two thirds, but
the count fallback accepted ceil(2n/3). When n was divisible by three,
exactly two thirds could pass. Static epoch-0 and equal-weight validators
now also require floor(2n/3)+1, calculated without overflowing usize.
Three validators require three signatures; six require five. Four and
ten remain unchanged at three and seven. Round-skip (>1/3) is unchanged.

Signed regression coverage rejects exactly two thirds and accepts the
next vote for 3 and 6 validators. Equal-weight fallback and certified
snapshot tests check the stricter rule. WAL/reproposal and future epoch
snapshot fixtures retain genuine quorum certificates.

The consensus config hash binds the policy, so mixed-policy peers reject
one another. Old count certificates at exactly two thirds are not
accepted by upgraded code. This is a coordinated pre-testnet protocol
change, not a live upgrade. Do not delete state or keys. No chain ID or
economic parameter changes.

This does not fix incomplete/invalid weight fallback itself, prove
dynamic validator-set liveness, or replace an independent security audit.
