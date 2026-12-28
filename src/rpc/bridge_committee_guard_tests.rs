//! Disposable regression tests for unique committee identities.
use super::*;
use crate::core::NusaTxV1;
use ed25519_dalek::SigningKey;

fn fixture() -> (ExternalCheckpoint, LightClientProof) {
    let keys: Vec<_> = (1..=2).map(|i| SigningKey::from_bytes(&[i; 32])).collect();
    let event = ExternalLockEvent {
        event_id: "disposable-event".into(),
        recipient: NusaTxV1::address_from_pubkey(&keys[0].verifying_key().to_bytes()),
        amount: "100".into(),
        source_chain: "Ethereum".into(),
        asset: Some("USDC".into()),
    };
    let (cp, headers) = build_test_evm_chain(
        "scratch-external",
        10,
        &sha256_hex("scratch-anchor"),
        &keys,
        2,
        &[vec![event.clone()]],
        1_700_000_000,
    );
    (
        cp,
        LightClientProof {
            headers,
            event,
            merkle_proof: vec![],
            event_height: Some(11),
        },
    )
}

fn parse_fixture(cp: &ExternalCheckpoint) -> Result<Option<ExternalCheckpoint>, String> {
    ExternalCheckpoint::from_lookup(|key| match key {
        "BRIDGE_REQUIRE_LIGHT_CLIENT" => Some("1".into()),
        "BRIDGE_EXTERNAL_CHAIN_ID" => Some(cp.chain_id.clone()),
        "BRIDGE_EXTERNAL_CHECKPOINT_HEIGHT" => Some(cp.height.to_string()),
        "BRIDGE_EXTERNAL_CHECKPOINT_HASH" => Some(cp.hash.clone()),
        "BRIDGE_EXTERNAL_VALIDATORS" => Some(cp.validators.join(",")),
        "BRIDGE_EXTERNAL_THRESHOLD" => Some(cp.threshold.to_string()),
        "BRIDGE_EXTERNAL_EVM" => Some("1".into()),
        _ => None,
    })
}

#[test]
fn committee_guard_rejects_duplicate_key_aliases_at_config_and_proof() {
    let (cp, proof) = fixture();
    assert_eq!(cp.verify_proof(&proof).unwrap(), 11);
    assert_eq!(
        parse_fixture(&cp)
            .unwrap()
            .unwrap()
            .verify_proof(&proof)
            .unwrap(),
        11
    );
    for alias in [
        cp.validators[0].clone(),
        cp.validators[0].trim_start_matches("0x").to_string(),
        format!(
            "0x{}",
            cp.validators[0]
                .trim_start_matches("0x")
                .to_ascii_uppercase()
        ),
        cp.validators[0]
            .trim_start_matches("0x")
            .to_ascii_uppercase(),
    ] {
        let mut invalid = cp.clone();
        invalid.validators[1] = alias.clone();
        let mut replay = proof.clone();
        replay.headers[0].signatures[1] = replay.headers[0].signatures[0].clone();
        replay.headers[0].signatures[1].pubkey = alias;
        assert!(parse_fixture(&invalid)
            .unwrap_err()
            .contains("duplicate external validator"));
        assert!(invalid
            .verify_proof(&replay)
            .unwrap_err()
            .contains("duplicate external validator"));
    }
}

#[test]
fn committee_guard_preserves_distinct_legacy_text_keys_and_threshold() {
    let (mut cp, mut proof) = fixture();
    let alias = cp.validators[0]
        .trim_start_matches("0x")
        .to_ascii_uppercase();
    cp.validators[0] = alias.clone();
    proof.headers[0].signatures[0].pubkey = alias;
    assert_eq!(
        parse_fixture(&cp)
            .unwrap()
            .unwrap()
            .verify_proof(&proof)
            .unwrap(),
        11
    );
    let mut insufficient = proof.clone();
    insufficient.headers[0].signatures[1] = insufficient.headers[0].signatures[0].clone();
    assert!(cp.verify_proof(&insufficient).is_err());
    cp.threshold = 3;
    assert!(parse_fixture(&cp).is_err());
    assert!(cp.verify_proof(&proof).is_err());
    cp.threshold = 2;
    cp.validators[0] = "0xdeadbeef".into();
    assert!(parse_fixture(&cp).is_err());
    assert!(cp.verify_proof(&proof).is_err());
}

#[test]
fn committee_guard_rejects_weak_and_noncanonical_edwards_keys() {
    let (mut cp, proof) = fixture();
    let mut weak = [0u8; 32];
    weak[0] = 1; // canonical compressed identity, never a valid signing key.
    cp.validators[1] = format!("0x{}", hex::encode(weak));
    assert!(parse_fixture(&cp)
        .unwrap_err()
        .contains("weak external validator"));
    assert!(cp.verify_proof(&proof).is_err());
    // The field element p+1 encodes the same Edwards y as 1, but is not
    // canonical. Decompression support does not imply committee eligibility.
    let mut alias = [0xffu8; 32];
    alias[0] = 0xee;
    alias[31] = 0x7f;
    assert_ne!(alias, weak);
    cp.validators[1] = format!("0x{}", hex::encode(alias));
    assert!(parse_fixture(&cp).is_err());
    assert!(cp.verify_proof(&proof).is_err());
}
