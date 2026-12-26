pub mod bft;
mod local_timings;
pub mod miner;
pub mod p2p;
pub mod producer;

pub use producer::BlockProducer;
// Batch 71: Miner is no longer re-exported as a live
// component; `miner` module remains for the fail-closed
// guards + documented history.
pub use p2p::{BlockPayload, ConsensusConfig, P2pNode};

#[cfg(test)]
mod gate_tests;
