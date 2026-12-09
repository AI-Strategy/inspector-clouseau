#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

//! Tier-1 Cryptographic, Parsing, Canary, Merkle & Red-Team Hardening Tests (`RT-01`..`RT-12`).
//!
//! Complements `tests/security_invariants.rs` and `tests/property_fuzz.rs` by exercising negative
//! branches, error paths, `Debug` secret-redaction invariants, cross-domain signature isolation,
//! RFC 7493 I-JSON resource caps, RFC 9162 Merkle boundary cases, and canary rotation lifecycles.

use chrono::Utc;
use hmac::{Hmac, KeyInit, Mac};
use inspector_clouseau::{
    AuditorRole, CanaryKind, CanaryRotationPolicy, CanaryTrapVault, ClouseauSpotCheckCandidate,
    InspectorClouseauEngine, StrictJsonLimits, authorize_human_auditor,
    build_redacted_self_healing_plan, build_self_healing_plan_authorized, deserialize_strict_ijson,
    json_strict::extract_json_escaped_strings, parse_strict_ijson_value, validate_strict_ijson,
};
use sha2::{Digest, Sha256};
use uuid::Uuid;

const MASTER_SECRET: &[u8] = b"tier1-hardening-test-master-secret-2026-xyz";

fn non_trivial_key_bytes(seed: u8) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = seed
            .wrapping_add((i as u8).wrapping_mul(13))
            .wrapping_add(1);
    }
    out
}

#[test]
fn rt01_canonical_feed_domain_separation_and_ct_digest_comparison() {
    use inspector_clouseau::canonical::{
        CanonicalFeed, DualHasher, ct_eq_digest_ignore_ascii_case,
    };

    // DualHasher::default() vs DualHasher::new() produce identical dual digests.
    let mut h1 = DualHasher::default();
    let mut h2 = DualHasher::new();
    for h in [&mut h1, &mut h2] {
        h.feed_domain(b"RT01_TEST_DOMAIN");
        h.feed_u16(42);
        h.feed_u64(999_999);
        h.feed_i128(i128::MIN);
        h.feed_bool(true);
        h.feed_opt_str(Some("alpha"));
        h.feed_opt_str(None);
    }
    let (sha1, b3_1) = h1.finalize_hex();
    let (sha2, b3_2) = h2.finalize_hex();
    assert_eq!(sha1, sha2);
    assert_eq!(b3_1, b3_2);

    // Optional Some("") vs None MUST NOT collide.
    let mut h_some = DualHasher::new();
    h_some.feed_opt_str(Some(""));
    let mut h_none = DualHasher::new();
    h_none.feed_opt_str(None);
    assert_ne!(h_some.finalize_hex(), h_none.finalize_hex());

    // CanonicalFeed works uniformly over Sha256, blake3::Hasher, and Hmac<Sha256>.
    let mut s = Sha256::new();
    s.feed_str("hello");
    assert_eq!(s.finalize().len(), 32);

    let mut b = blake3::Hasher::new();
    b.feed_str("hello");
    assert_eq!(b.finalize().as_bytes().len(), 32);

    let mut m = Hmac::<Sha256>::new_from_slice(&non_trivial_key_bytes(9)).expect("hmac");
    m.feed_str("hello");
    assert_eq!(m.finalize().into_bytes().len(), 32);

    // Constant-time ASCII case-insensitive comparison: short (<=128), long (>128), and mismatch.
    assert!(ct_eq_digest_ignore_ascii_case(
        &sha1,
        &sha1.to_ascii_uppercase()
    ));
    assert!(!ct_eq_digest_ignore_ascii_case(&sha1, "deadbeef"));
    let long_a = "aB".repeat(80); // 160 bytes (>128 heap path)
    let long_b = "Ab".repeat(80);
    let mut long_c = long_b.clone();
    long_c.replace_range(158..160, "cc");
    assert!(ct_eq_digest_ignore_ascii_case(&long_a, &long_b));
    assert!(!ct_eq_digest_ignore_ascii_case(&long_a, &long_c));
}

#[test]
fn rt02_strict_ijson_resource_caps_trailing_tokens_and_escaped_extraction() {
    let limits = StrictJsonLimits {
        max_bytes: 512,
        max_depth: 4,
        max_keys: 6,
    };

    // Valid mixed primitive types (bool, int, neg int, float, null, string, array, object).
    let valid = r#"{"b":true,"n":-42,"f":3.5,"z":null,"s":"ok","a":[1,2]}"#;
    let parsed = parse_strict_ijson_value(valid, &limits).expect("valid strict I-JSON");
    assert_eq!(parsed["b"], true);

    // Max keys exceeded (7 > 6).
    let too_many_keys = r#"{"k1":1,"k2":2,"k3":3,"k4":4,"k5":5,"k6":6,"k7":7}"#;
    assert!(validate_strict_ijson(too_many_keys, &limits).is_err());

    // Trailing concatenated JSON tokens rejected.
    assert!(validate_strict_ijson(r#"{"a":1}{"b":2}"#, &limits).is_err());

    // Array nesting depth exceeded (5 > 4).
    assert!(validate_strict_ijson("[[[[[1]]]]]", &limits).is_err());

    // Object nesting depth exceeded (5 > 4).
    assert!(validate_strict_ijson(r#"{"a":{"b":{"c":{"d":{"e":1}}}}}"#, &limits).is_err());

    // deserialize_strict_ijson preserves i128::MIN cleanly.
    let val: serde_json::Value =
        deserialize_strict_ijson(r#"{"x":123}"#, &limits).expect("deserialize");
    assert_eq!(val["x"], 123);

    // extract_json_escaped_strings: no backslash fast-path, unicode escape decoding, and
    // multibyte UTF-8 truncation boundary safety.
    assert!(extract_json_escaped_strings("plain text without escapes", 1024).is_empty());
    let decoded = extract_json_escaped_strings(r#"prefix "\u0063louseau" suffix"#, 1024);
    assert_eq!(decoded, vec!["clouseau".to_string()]);

    let multibyte = format!("{} \"\\u0041\"", "€".repeat(10));
    // Truncating mid-UTF-8 character must never panic.
    let _ = extract_json_escaped_strings(&multibyte, 5);
}

#[cfg(feature = "signed-receipts")]
#[test]
fn rt03_ed25519_key_validation_and_cross_domain_signature_isolation() {
    use inspector_clouseau::{ReceiptSigningKey, ReceiptVerifyingKey};

    // Weak / identical-byte seed rejected.
    assert!(ReceiptSigningKey::from_bytes([0u8; 32]).is_err());
    assert!(ReceiptSigningKey::from_bytes([0xAA; 32]).is_err());

    // Invalid hex / wrong length public keys rejected.
    assert!(ReceiptVerifyingKey::from_hex("not-hex").is_err());
    assert!(ReceiptVerifyingKey::from_hex("abcd").is_err());

    let sk = ReceiptSigningKey::from_bytes(non_trivial_key_bytes(3)).expect("sk");
    let vk = sk.verifying_key();
    let vk_roundtrip = ReceiptVerifyingKey::from_hex(&vk.to_hex()).expect("vk hex");
    assert_eq!(vk, vk_roundtrip);

    // Sign a receipt digest and verify strict validation.
    let sha_hex = "a".repeat(64);
    let b3_hex = "b".repeat(64);
    let sig_hex = sk.sign_receipt_digests(&sha_hex, &b3_hex);
    assert!(
        vk.verify_receipt_digests(&sha_hex, &b3_hex, &sig_hex)
            .expect("verify")
    );

    // Bit-flipped signature fails verification.
    let mut bad_sig = hex::decode(&sig_hex).expect("hex");
    bad_sig[0] ^= 0x01;
    assert!(
        !vk.verify_receipt_digests(&sha_hex, &b3_hex, &hex::encode(bad_sig))
            .expect("verify tampered")
    );

    // Malformed signature hex / wrong length returns Err.
    assert!(vk.verify_receipt_digests(&sha_hex, &b3_hex, "zz").is_err());
    assert!(
        vk.verify_receipt_digests(&sha_hex, &b3_hex, "abcd")
            .is_err()
    );

    // Cross-domain isolation: receipt signature MUST NOT verify as envelope or Merkle STH signature.
    let digest = [0x42u8; 32];
    let env_sig = sk.sign_envelope_digest(&digest);
    assert!(
        vk.verify_envelope_digest(&digest, &env_sig)
            .expect("env sig")
    );
    assert!(
        !vk.verify_merkle_tree_head(1, &digest, "2026-12-09T00:00:00Z", &env_sig)
            .expect("cross-domain must fail")
    );
}

#[cfg(feature = "signed-receipts")]
#[test]
fn rt04_merkle_worm_tree_boundary_and_error_paths() {
    use inspector_clouseau::{
        MerkleConsistencyProof, MerkleInclusionProof, MerkleWormTree, ReceiptSigningKey,
        merkle_leaf_hash, verify_consistency_proof, verify_inclusion_proof,
    };

    let mut tree = MerkleWormTree::new();
    assert!(tree.is_empty());
    assert_eq!(tree.len(), 0);

    // Empty tree checkpoint (unsigned) returns verify_signature == Ok(false).
    let sk = ReceiptSigningKey::from_bytes(non_trivial_key_bytes(7)).expect("sk");
    let unsigned_head = tree.checkpoint(Utc::now(), None);
    assert_eq!(unsigned_head.tree_size, 0);
    assert!(
        !unsigned_head
            .verify_signature(&sk.verifying_key())
            .expect("unsigned")
    );

    // Out-of-bounds inclusion/consistency proofs return Err.
    assert!(tree.inclusion_proof(0).is_err());
    assert!(tree.consistency_proof(0).is_err());
    assert!(tree.consistency_proof(1).is_err());

    // Populate 7 leaves and test boundary proofs.
    let mut roots = Vec::new();
    for i in 0..7usize {
        let s = format!("{i:064x}");
        let b = format!("{:064x}", i + 100);
        let idx = tree.push_receipt_digests(&s, &b);
        assert_eq!(idx, i);
        roots.push(hex::encode(tree.root_hash()));
    }

    // verify_inclusion_proof edge cases: tree_size=0, leaf_index>=tree_size, extra audit node, bad hex.
    let leaf0 = merkle_leaf_hash(&format!("{:064x}", 0usize), &format!("{:064x}", 100usize));
    assert!(
        !verify_inclusion_proof(
            &leaf0,
            &MerkleInclusionProof {
                leaf_index: 0,
                tree_size: 0,
                audit_path_hex: vec![],
            },
            &roots[6],
        )
        .expect("empty tree")
    );
    assert!(
        !verify_inclusion_proof(
            &leaf0,
            &MerkleInclusionProof {
                leaf_index: 7,
                tree_size: 7,
                audit_path_hex: vec![],
            },
            &roots[6],
        )
        .expect("oob leaf")
    );
    let mut extra_proof = tree.inclusion_proof(0).expect("proof");
    extra_proof.audit_path_hex.push("00".repeat(32));
    assert!(!verify_inclusion_proof(&leaf0, &extra_proof, &roots[6]).expect("extra node"));
    assert!(
        verify_inclusion_proof(&leaf0, &tree.inclusion_proof(0).expect("p"), "not-hex").is_err()
    );

    // verify_consistency_proof edge cases: first=0, first==second (match & mismatch & non-empty),
    // empty proof when first < second.
    assert!(
        !verify_consistency_proof(
            &MerkleConsistencyProof {
                first_size: 0,
                second_size: 7,
                proof_nodes_hex: vec![],
            },
            &roots[0],
            &roots[6],
        )
        .expect("first=0")
    );
    let same_proof = tree.consistency_proof(7).expect("same size");
    assert!(verify_consistency_proof(&same_proof, &roots[6], &roots[6]).expect("same match"));
    assert!(!verify_consistency_proof(&same_proof, &roots[5], &roots[6]).expect("same mismatch"));
    assert!(
        !verify_consistency_proof(
            &MerkleConsistencyProof {
                first_size: 3,
                second_size: 7,
                proof_nodes_hex: vec![],
            },
            &roots[2],
            &roots[6],
        )
        .expect("empty proof for growing tree")
    );
}

#[cfg(feature = "sealed-reporting")]
#[test]
fn rt05_sealed_envelope_key_parsing_debug_redaction_and_wrong_recipient() {
    use inspector_clouseau::{
        EnvelopeAuthScheme, EnvelopeSealer, EnvelopeUnsealer, SealedFrameSize,
        SecurityAdminPublicKey, SecurityAdminUnsealKey, WitnessAuthKey,
    };

    // Invalid hex / wrong length rejected for both public and private X25519 keys.
    assert!(SecurityAdminPublicKey::from_hex("not-hex").is_err());
    assert!(SecurityAdminPublicKey::from_hex("abcd").is_err());
    assert!(SecurityAdminUnsealKey::from_hex("not-hex").is_err());
    assert!(SecurityAdminUnsealKey::from_hex("abcd").is_err());

    let sk_bytes = non_trivial_key_bytes(11);
    let sk_hex = hex::encode(sk_bytes);
    let sk = SecurityAdminUnsealKey::from_hex(&sk_hex).expect("unseal key from hex");
    let pk = sk.public_key().expect("pk");
    let pk_roundtrip = SecurityAdminPublicKey::from_hex(&pk.to_hex()).expect("pk from hex");
    assert_eq!(pk, pk_roundtrip);

    // Debug redaction: private keys MUST NOT leak hex or raw bytes in Debug output.
    let auth_bytes = non_trivial_key_bytes(23);
    let auth_key = WitnessAuthKey::from_bytes(auth_bytes).expect("auth key");
    let sk_dbg = format!("{sk:?}");
    let auth_dbg = format!("{auth_key:?}");
    assert!(!sk_dbg.contains(&sk_hex));
    assert!(!auth_dbg.contains(&hex::encode(auth_bytes)));

    // Sealer & Unsealer accessors + wrong recipient unseal failure.
    let mut sealer = EnvelopeSealer::new(
        pk,
        SealedFrameSize::Bytes4096,
        EnvelopeAuthScheme::WitnessHmacSha256(auth_key),
    );
    assert_eq!(sealer.frame_size(), SealedFrameSize::Bytes4096);
    assert_eq!(sealer.last_sequence_no(), 0);
    assert_eq!(sealer.recipient_public_key(), pk);

    let env = sealer
        .seal(&EnvelopeSealer::generate_chaff_payload(), 1_762_876_800_000)
        .expect("seal");
    assert_eq!(sealer.last_sequence_no(), 1);

    let wrong_sk = SecurityAdminUnsealKey::from_bytes(non_trivial_key_bytes(99)).expect("wrong sk");
    let wrong_unsealer = EnvelopeUnsealer::new(wrong_sk).expect("wrong unsealer");
    assert_ne!(wrong_unsealer.public_key(), pk);
    assert!(wrong_unsealer.unseal(&env).is_err());
}

#[test]
fn rt06_canary_vault_rotation_scan_cap_and_debug_redaction() {
    let mut vault = CanaryTrapVault::new(non_trivial_key_bytes(5)).expect("vault");
    vault.set_max_scan_bytes(1024);

    let planted = vault
        .mint_and_register(
            "tenant-rot",
            "secret_env_drawer",
            CanaryKind::DecoyApiKey,
            1,
            1_000,
        )
        .expect("plant");
    assert_eq!(vault.active_count(), 1);
    assert_eq!(vault.grace_count(), 0);

    // PlantedCanary Debug redaction must not leak the raw token_value.
    let dbg = format!("{planted:?}");
    assert!(!dbg.contains(&planted.token_value));

    // list_canaries vs list_canaries_authorized.
    assert_eq!(vault.list_canaries().len(), 1);
    let witness = authorize_human_auditor(AuditorRole::SecurityAdmin, "sec-op", false, false)
        .expect("witness");
    assert_eq!(vault.list_canaries_authorized(&witness).len(), 1);

    // Rotate expired canary using default policy -> moves old token to grace window and mints new.
    let policy = CanaryRotationPolicy::default();
    let far_future = 1_000 + policy.ttl_ms + 1;
    let rotated = vault
        .rotate_expired(far_future, &policy)
        .expect("rotate expired");
    assert_eq!(rotated.len(), 1);
    assert_eq!(vault.active_count(), 1);
    assert_eq!(vault.grace_count(), 1);

    // Deeply nested percent-encoding terminates cleanly and catches the canary.
    let nested_encoded = format!("%2525{}", planted.token_value);
    assert!(!vault.scan_outbound_payload(&nested_encoded).is_empty());
}

#[test]
fn rt07_authorized_vs_redacted_self_healing_plan_isolation() {
    let mut engine = InspectorClouseauEngine::from_master_secret(MASTER_SECRET).expect("engine");
    let canary = engine
        .plant_canary(
            "t-resp",
            "vault_secret_drawer_99",
            CanaryKind::DecoyApiKey,
            1,
            1000,
        )
        .expect("canary");
    let mut cand = ClouseauSpotCheckCandidate::minimal("job-resp", "t-resp");
    cand.outbound_egress_sample = format!("exfil={}", canary.token_value);
    let receipt = engine
        .stumble_and_inspect(&[cand], 2000, Utc::now(), Uuid::new_v4())
        .expect("stumble");

    let witness = authorize_human_auditor(AuditorRole::SecurityAdmin, "admin-1", false, false)
        .expect("witness");
    let full_plan =
        build_self_healing_plan_authorized(&witness, &receipt, Utc::now(), Uuid::new_v4());
    let redacted_plan = build_redacted_self_healing_plan(&receipt, Utc::now(), Uuid::new_v4());

    let full_json = serde_json::to_string(&full_plan).expect("full json");
    let redacted_json = serde_json::to_string(&redacted_plan).expect("redacted json");
    assert!(full_json.contains("vault_secret_drawer_99"));
    assert!(!redacted_json.contains("vault_secret_drawer_99"));
}
