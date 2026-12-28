//! Strict checkpoint policy parsing; no real validator keys or network.
use super::*;
use ed25519_dalek::SigningKey;

fn fixture() -> HashMap<String, String> {
    let keys = [
        SigningKey::from_bytes(&[71; 32]),
        SigningKey::from_bytes(&[72; 32]),
    ];
    HashMap::from([
        ("BRIDGE_EXTERNAL_CHAIN_ID".into(), "fixture-chain".into()),
        ("BRIDGE_EXTERNAL_CHECKPOINT_HEIGHT".into(), "10".into()),
        (
            "BRIDGE_EXTERNAL_CHECKPOINT_HASH".into(),
            sha256_hex("fixture-checkpoint"),
        ),
        (
            "BRIDGE_EXTERNAL_VALIDATORS".into(),
            keys.iter()
                .map(|k| format!("0x{}", hex::encode(k.verifying_key().to_bytes())))
                .collect::<Vec<_>>()
                .join(","),
        ),
    ])
}
fn parse(values: &HashMap<String, String>) -> Result<Option<ExternalCheckpoint>, String> {
    ExternalCheckpoint::from_lookup(|name| values.get(name).cloned())
}

#[test]
fn checkpoint_config_preserves_valid_explicit_and_default_semantics() {
    assert!(parse(&HashMap::new()).unwrap().is_none());
    let mut good = fixture();
    let default = parse(&good).unwrap().unwrap();
    assert_eq!(default.threshold, 2);
    assert_eq!(default.max_age_blocks, MAX_CHECKPOINT_AGE_BLOCKS);
    assert!(!default.require_evm_roots);
    for flag in ["0", "false", "FALSE", " "] {
        good.insert("BRIDGE_REQUIRE_LIGHT_CLIENT".into(), flag.into());
        good.insert("BRIDGE_EXTERNAL_EVM".into(), flag.into());
        assert!(!parse(&good).unwrap().unwrap().require_evm_roots);
    }
    good.insert("BRIDGE_REQUIRE_LIGHT_CLIENT".into(), "1".into());
    good.insert("BRIDGE_EXTERNAL_EVM".into(), "1".into());
    good.insert("BRIDGE_EXTERNAL_THRESHOLD".into(), "2".into());
    good.insert("BRIDGE_MAX_CHECKPOINT_AGE_BLOCKS".into(), "0".into());
    let explicit = parse(&good).unwrap().unwrap();
    assert!(explicit.require_evm_roots);
    assert_eq!(explicit.max_age_blocks, MAX_CHECKPOINT_AGE_BLOCKS);
    good.insert("BRIDGE_MAX_CHECKPOINT_AGE_BLOCKS".into(), "16".into());
    assert_eq!(parse(&good).unwrap().unwrap().max_age_blocks, 16);
}

#[test]
fn checkpoint_config_never_downgrades_malformed_explicit_policy() {
    for (name, invalid) in [
        ("BRIDGE_REQUIRE_LIGHT_CLIENT", &["true", "typo", "2"][..]),
        ("BRIDGE_EXTERNAL_EVM", &["true", "yes", "2"][..]),
        ("BRIDGE_EXTERNAL_THRESHOLD", &["0", "-1", "129", "typo"][..]),
        (
            "BRIDGE_MAX_CHECKPOINT_AGE_BLOCKS",
            &["-1", "1025", "typo"][..],
        ),
        (
            "BRIDGE_EXTERNAL_CHECKPOINT_HASH",
            &["0x0", "not-a-hash"][..],
        ),
    ] {
        for raw in invalid {
            let mut config = fixture();
            config.insert(name.into(), (*raw).into());
            assert!(parse(&config).unwrap_err().contains(name), "{name}={raw}");
        }
    }
    for name in ["BRIDGE_REQUIRE_LIGHT_CLIENT", "BRIDGE_EXTERNAL_EVM"] {
        let config = HashMap::from([(name.into(), "1".into())]);
        assert!(parse(&config).unwrap_err().contains(name));
    }
    let config = HashMap::from([("BRIDGE_EXTERNAL_THRESHOLD".into(), "typo".into())]);
    assert!(parse(&config).is_err());
}
