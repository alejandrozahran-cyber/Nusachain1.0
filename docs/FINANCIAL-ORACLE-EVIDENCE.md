# Scratch financial oracle evidence

The existing four-validator financial runtime audit verifies the complete
read-only ZRAX oracle observation before using the lending and stablecoin
fixture paths. All four validators must agree on the RPC response, and
the response must match the independently prepared synthetic fixture:

- The canonical ZRAX asset, three distinct configured fixture identities
  in sorted order, and exact submitted prices.
- Explicit median provenance, three fresh observations, the configured
  scratch quorum of three and freshness window of 300 seconds.
- Typed, finite, bounded prices, exact median, no pending deviations for
  this fixture, and integer timestamps bounded by the wall-clock interval
  covering the sequential read on the same scratch host.

The fixture pins its own test-only configuration. This assertion does not
alter the node's pricing, economic policy, consensus, or protocol formats.
It does not sign additional transactions. A failed assertion aborts the
scratch audit instead of treating incomplete evidence as a pass.

This is evidence of honest synthetic observation agreement, not proof
that every observer is independently administered, that a reported price
reflects actual market conditions, or that a heterogeneous real-world
network shares a reliable clock. Real-asset release still requires reviewed
market data source identity, freshness/clock policy, multi-host testing,
collateral and settlement invariant review, and independent external audit.
