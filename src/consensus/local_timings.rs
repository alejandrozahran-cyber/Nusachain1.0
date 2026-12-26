//! Opt-in, loopback dev-node diagnostics. Never read by consensus or RPC.
//!
//! Timers count attempts (including rejects and dropped futures), not successes.
//! Stages overlap: totals include nested calls and must not be summed. A
//! background reporter emits bounded cumulative snapshots of fixed-size
//! counters; sample contention is counted rather than blocking protocol work.
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc, Mutex, OnceLock,
};
use std::time::{Duration, Instant};

const PREFIX: &str = "ZARAX_LOCAL_CONSENSUS_TIMINGS_V1";
const STAGE_NAMES: [&str; 14] = [
    "incoming_total",
    "incoming_prev_guard_wait",
    "incoming_signatures",
    "incoming_spec_guard_wait",
    "incoming_spec_exec",
    "fresh_proposal_total",
    "proposal_guard_wait",
    "proposal_spec_exec",
    "apply_total",
    "apply_lock_wait",
    "apply_signatures",
    "apply_exec_guard_wait",
    "apply_txn",
    "local_finalize_apply",
];

#[derive(Clone, Copy)]
pub(super) enum Stage {
    IncomingTotal,
    IncomingPrevGuardWait,
    IncomingSignatures,
    IncomingSpecGuardWait,
    IncomingSpecExec,
    FreshProposalTotal,
    ProposalGuardWait,
    ProposalSpecExec,
    ApplyTotal,
    ApplyLockWait,
    ApplySignatures,
    ApplyExecGuardWait,
    ApplyTxn,
    LocalFinalizeApply,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Count {
    attempts: u64,
    sum_us: u64,
    max_us: u64,
}

impl Count {
    fn add(&mut self, us: u64) {
        self.attempts = self.attempts.saturating_add(1);
        self.sum_us = self.sum_us.saturating_add(us);
        self.max_us = self.max_us.max(us);
    }
}

#[derive(Default)]
struct Metrics {
    counts: Mutex<[Count; STAGE_NAMES.len()]>,
    missed: AtomicU64,
}

impl Metrics {
    fn record(&self, stage: Stage, elapsed: Duration) {
        if let Ok(mut counts) = self.counts.try_lock() {
            let us = elapsed.as_micros().min(u64::MAX as u128) as u64;
            counts[stage as usize].add(us);
        } else {
            // Diagnostics must never block waiting for another timer or a
            // reporter. Count missed observations and saturate on overflow.
            // Keep the oldest stable API for this saturating atomic update.
            #[allow(deprecated)]
            let _ = self
                .missed
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                    Some(n.saturating_add(1))
                });
        }
    }

    fn snapshot(&self) -> Option<String> {
        // Copy counters before formatting/output; never hold the lock for I/O.
        let counts = *self.counts.try_lock().ok()?;
        let missed = self.missed.load(Ordering::Relaxed);
        let mut line = format!("{PREFIX} missed={missed}");
        use std::fmt::Write as _;
        for (name, count) in STAGE_NAMES.iter().zip(&counts) {
            let _ = write!(
                line,
                " {name}={},{},{}",
                count.attempts, count.sum_us, count.max_us
            );
        }
        Some(line)
    }
}

fn opted_in(get: &impl Fn(&str) -> Option<String>) -> bool {
    get("ZARAX_LOCAL_CONSENSUS_TIMINGS").as_deref() == Some("1")
        && get("NUSA_NETWORK").as_deref() == Some("dev")
        && get("NUSA_PRODUCTION").as_deref() == Some("false")
        && get("RPC_BIND")
            .and_then(|s| s.parse::<IpAddr>().ok())
            .is_some_and(|ip| ip.is_loopback())
        && get("P2P_LISTEN")
            .and_then(|s| s.parse::<SocketAddr>().ok())
            .is_some_and(|addr| addr.ip().is_loopback())
}

fn metrics() -> Option<&'static Metrics> {
    static METRICS: OnceLock<Option<Arc<Metrics>>> = OnceLock::new();
    METRICS
        .get_or_init(|| {
            if !opted_in(&|name| std::env::var(name).ok()) {
                return None;
            }
            let metrics = Arc::new(Metrics::default());
            let reporter = Arc::clone(&metrics);
            // No inline consensus I/O. At most 720 fixed-format snapshots
            // per process (one opportunity per 5s, for up to an hour); no
            // raw user input, hashes, identities, addresses or block data.
            std::thread::Builder::new()
                .name("local-consensus-timings".into())
                .spawn(move || {
                    let mut previous = None;
                    for _ in 0..720 {
                        std::thread::sleep(Duration::from_secs(5));
                        if let Some(line) = reporter.snapshot() {
                            if previous.as_ref() != Some(&line) {
                                if writeln!(std::io::stderr().lock(), "{line}").is_err() {
                                    break;
                                }
                                previous = Some(line);
                            }
                        }
                    }
                })
                .ok()?;
            Some(metrics)
        })
        .as_deref()
}

pub(super) struct Timer {
    // Disabled by default: no clock sampling or allocations if not opted in.
    sample: Option<(&'static Metrics, Stage, Instant)>,
}

pub(super) fn measure(stage: Stage) -> Timer {
    Timer {
        sample: metrics().map(|m| (m, stage, Instant::now())),
    }
}

impl Drop for Timer {
    fn drop(&mut self) {
        if let Some((metrics, stage, started)) = self.sample {
            metrics.record(stage, started.elapsed());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn opt_in_requires_explicit_dev_and_loopback() {
        let env = HashMap::from([
            ("ZARAX_LOCAL_CONSENSUS_TIMINGS", "1"),
            ("NUSA_NETWORK", "dev"),
            ("NUSA_PRODUCTION", "false"),
            ("RPC_BIND", "127.0.0.1"),
            ("P2P_LISTEN", "[::1]:30303"),
        ]);
        assert!(opted_in(&|k| env.get(k).map(|v| v.to_string())));
        for (key, bad) in [
            ("ZARAX_LOCAL_CONSENSUS_TIMINGS", "true"),
            ("NUSA_NETWORK", "mainnet"),
            ("NUSA_NETWORK", "testnet"),
            ("NUSA_PRODUCTION", "true"),
            ("RPC_BIND", "0.0.0.0"),
            ("P2P_LISTEN", "0.0.0.0:30303"),
        ] {
            let mut wrong = env.clone();
            wrong.insert(key, bad);
            assert!(!opted_in(&|k| wrong.get(k).map(|v| v.to_string())));
        }
        for key in env.keys() {
            let mut missing = env.clone();
            missing.remove(key);
            assert!(!opted_in(&|k| missing.get(k).map(|v| v.to_string())));
        }
    }

    #[test]
    fn durations_aggregate_and_contention_is_nonblocking() {
        let m = Metrics::default();
        m.record(Stage::IncomingTotal, Duration::from_micros(10));
        m.record(Stage::IncomingTotal, Duration::from_micros(40));
        let lock = m.counts.lock().unwrap();
        m.record(Stage::IncomingTotal, Duration::from_micros(80));
        assert!(m.snapshot().is_none());
        assert_eq!(
            lock[Stage::IncomingTotal as usize],
            Count {
                attempts: 2,
                sum_us: 50,
                max_us: 40
            }
        );
        drop(lock);
        let line = m.snapshot().unwrap();
        assert!(line.starts_with(&format!("{PREFIX} missed=1 incoming_total=2,50,40 ")));
        assert_eq!(line.split_whitespace().count(), STAGE_NAMES.len() + 2);
        assert!(line.len() < 4096);
        assert_eq!(Stage::LocalFinalizeApply as usize + 1, STAGE_NAMES.len());
    }

    #[test]
    fn count_saturates_without_overflow() {
        let mut c = Count {
            attempts: u64::MAX,
            sum_us: u64::MAX - 1,
            max_us: 5,
        };
        c.add(20);
        assert_eq!(
            c,
            Count {
                attempts: u64::MAX,
                sum_us: u64::MAX,
                max_us: 20
            }
        );
    }
}
