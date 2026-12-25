//! Governance tally logic (batch 7 wiring).
//!
//! The live governance surface is `src/rpc/governance.rs`
//! (Postgres-backed proposals, escrow, cancel). This module used to
//! be a duplicate in-memory `Governance`/`Proposal` implementation
//! that nothing called. It now holds the single pure tally rule the
//! RPC layer uses to decide execution, so there is exactly one
//! governance decision rule in the codebase:
//!
//! a proposal passes iff `votes_for > votes_against` (strict
//! majority of cast weight) AND total cast weight reaches quorum.
//! Vote weight is 1 per account today (see rpc/governance docs);
//! if stake weighting lands, weights feed this same function.

/// Outcome of tallying a proposal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TallyOutcome {
    Passed,
    /// Total cast weight below quorum.
    QuorumNotMet {
        total: i64,
        required: i64,
    },
    /// Quorum met but no strict majority for.
    MajorityNotMet {
        votes_for: i64,
        votes_against: i64,
    },
}

impl TallyOutcome {
    pub fn passed(&self) -> bool {
        matches!(self, TallyOutcome::Passed)
    }

    /// Human-readable failure reason (same wording the RPC layer
    /// has always returned).
    pub fn failure_reason(&self) -> Option<String> {
        match self {
            TallyOutcome::Passed => None,
            TallyOutcome::QuorumNotMet { total, required } => {
                Some(format!("quorum not met ({total} votes, need {required})"))
            }
            TallyOutcome::MajorityNotMet {
                votes_for,
                votes_against,
            } => Some(format!(
                "votes_for ({votes_for}) <= votes_against ({votes_against})"
            )),
        }
    }
}

/// The one governance tally rule (see module docs).
pub fn tally(votes_for: i64, votes_against: i64, quorum: i64) -> TallyOutcome {
    let total = votes_for + votes_against;
    if total < quorum {
        return TallyOutcome::QuorumNotMet {
            total,
            required: quorum,
        };
    }
    if votes_for > votes_against {
        TallyOutcome::Passed
    } else {
        TallyOutcome::MajorityNotMet {
            votes_for,
            votes_against,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tally_majority_and_quorum() {
        assert_eq!(tally(2, 1, 1), TallyOutcome::Passed);
        assert_eq!(tally(1, 0, 1), TallyOutcome::Passed);
        assert_eq!(
            tally(1, 1, 1),
            TallyOutcome::MajorityNotMet {
                votes_for: 1,
                votes_against: 1
            }
        );
        assert_eq!(
            tally(0, 1, 1),
            TallyOutcome::MajorityNotMet {
                votes_for: 0,
                votes_against: 1
            }
        );
        assert_eq!(
            tally(2, 0, 5),
            TallyOutcome::QuorumNotMet {
                total: 2,
                required: 5
            }
        );
        assert_eq!(
            tally(0, 0, 1),
            TallyOutcome::QuorumNotMet {
                total: 0,
                required: 1
            }
        );
        // Weighted votes use the same rule.
        assert_eq!(tally(1_000, 999, 100), TallyOutcome::Passed);
        assert!(tally(3, 1, 2).passed());
        assert_eq!(
            tally(0, 0, 1).failure_reason().unwrap(),
            "quorum not met (0 votes, need 1)"
        );
    }
}
