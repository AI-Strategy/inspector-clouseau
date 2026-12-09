#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

//! Property-based & fuzzing test suite (`proptest`) covering:
//! - Strict I-JSON pre-validation, depth/duplicate-key bounds, and lossless `i128` roundtrips.
//! - Canary honeytoken multi-encoding egress scanning (literal, URL, hex, Base64, JSON `\uXXXX`,
//!   zero-width interleaving) and arbitrary UTF-8 panic freedom.
//! - Reversible Unicode backdoor trigger scrubbing & date-shift counterfactual probes.
//! - Write-only sealed forensic envelopes (`sealed-reporting`): constant wire shape, `S0 > S1 > S2`
//!   priority-preserving truncation, AAD/ciphertext bit-flip rejection, and `EnvelopeChainVerifier`.
//! - RFC 9162 Merkle-WORM inclusion & consistency proofs (`signed-receipts`) over lengths `1..=64`.

use base64::{Engine as _, engine::general_purpose::STANDARD as B64_STANDARD};
use inspector_clouseau::{
    CanaryKind, CanaryTrapVault, ClouseauDiscrepancy, ClouseauError, StrictJsonLimits,
    deserialize_strict_ijson, is_suspicious_unicode_backdoor_trigger_codepoint,
    parse_strict_ijson_value, revert_unicode_trigger_scrub_and_date_shift,
    scrub_unicode_triggers_and_probe_date_shift_reversible, validate_strict_ijson,
};
use proptest::prelude::*;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct I128Wrapper {
    value: i128,
}

fn url_encode_all(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 3);
    for b in s.as_bytes() {
        out.push_str(&format!("%{b:02X}"));
    }
    out
}

fn json_unicode_escape_all(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 6);
    for ch in s.chars() {
        out.push_str(&format!("\\u{:04x}", ch as u32));
    }
    out
}

fn interleave_zero_width(s: &str, zw_char: char) -> String {
    let mut out = String::with_capacity(s.len() * 4);
    for (i, ch) in s.chars().enumerate() {
        if i > 0 {
            out.push(zw_char);
        }
        out.push(ch);
    }
    out
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn fuzz_strict_ijson_arbitrary_strings_never_panic(raw in any::<String>()) {
        let limits = StrictJsonLimits::default();
        let validated = validate_strict_ijson(&raw, &limits);
        let parsed = parse_strict_ijson_value(&raw, &limits);
        if validated.is_err() {
            prop_assert!(parsed.is_err());
        }
    }

    #[test]
    fn fuzz_strict_ijson_nested_depth_bounds(depth in 1usize..=40, use_object in any::<bool>()) {
        let limits = StrictJsonLimits::default();
        let mut json = String::new();
        if use_object {
            for _ in 0..depth {
                json.push_str("{\"a\":");
            }
            json.push('0');
            for _ in 0..depth {
                json.push('}');
            }
        } else {
            for _ in 0..depth {
                json.push('[');
            }
            json.push('0');
            for _ in 0..depth {
                json.push(']');
            }
        }

        let res = validate_strict_ijson(&json, &limits);
        if depth <= limits.max_depth {
            prop_assert!(res.is_ok(), "depth {depth} <= {} should succeed, got {res:?}", limits.max_depth);
            prop_assert!(parse_strict_ijson_value(&json, &limits).is_ok());
        } else {
            prop_assert!(
                matches!(res, Err(ClouseauError::StrictJsonViolation(_))),
                "depth {depth} > {} must be rejected, got {res:?}",
                limits.max_depth
            );
        }
    }

    #[test]
    fn fuzz_strict_ijson_rejects_duplicate_keys(
        key in "[a-zA-Z0-9_]{1,16}",
        v1 in any::<i64>(),
        v2 in any::<i64>(),
    ) {
        let limits = StrictJsonLimits::default();
        let json = format!("{{\"{key}\":{v1},\"{key}\":{v2}}}");
        let res = validate_strict_ijson(&json, &limits);
        prop_assert!(
            matches!(res, Err(ClouseauError::StrictJsonViolation(_))),
            "duplicate key `{key}` must be rejected, got {res:?}"
        );
    }

    #[test]
    fn fuzz_strict_ijson_i128_roundtrip(val in any::<i128>(), reported in any::<i128>()) {
        let limits = StrictJsonLimits::default();

        // Direct i128 struct roundtrip
        let wrapped = I128Wrapper { value: val };
        let encoded = serde_json::to_string(&wrapped).unwrap();
        let decoded: I128Wrapper = deserialize_strict_ijson(&encoded, &limits).unwrap();
        prop_assert_eq!(decoded, wrapped);

        // Tagged-i128 discrepancy roundtrip
        let disc = ClouseauDiscrepancy::NumericFactMismatch {
            field: "ledger_balance".to_string(),
            ground_truth: val,
            reported,
            observed_delta: val.saturating_sub(reported),
            allowed_tolerance: 0,
        };
        let disc_json = serde_json::to_string(&disc).unwrap();
        let disc_decoded: ClouseauDiscrepancy =
            deserialize_strict_ijson(&disc_json, &limits).unwrap();
        prop_assert_eq!(disc_decoded, disc);
    }

    #[test]
    fn fuzz_canary_scan_arbitrary_utf8_never_panics(payload in any::<String>()) {
        let mut vault = CanaryTrapVault::new([0x5A; 32].map(|b| b ^ 0x13)).unwrap_or_else(|_| {
            let mut key = [0u8; 32];
            for (i, b) in key.iter_mut().enumerate() {
                *b = (i as u8).wrapping_add(1);
            }
            CanaryTrapVault::new(key).unwrap()
        });
        let _ = vault
            .mint_and_register(
                "tenant-prop",
                "scratchpad",
                CanaryKind::DecoyApiKey,
                1,
                1_762_876_800_000,
            )
            .unwrap();
        let _hits = vault.scan_outbound_payload(&payload);
    }

    #[test]
    fn fuzz_canary_scan_obfuscations_100_percent_detected(
        prefix in "[a-zA-Z0-9 _:-]{0,32}",
        suffix in "[a-zA-Z0-9 _:-]{0,32}",
        obfuscation_kind in 0u8..=7,
        nonce in 1u64..=10_000,
    ) {
        let mut key = [0u8; 32];
        for (i, b) in key.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(7).wrapping_add(3);
        }
        let mut vault = CanaryTrapVault::new(key).unwrap();
        let canary = vault
            .mint_and_register(
                "tenant-obf",
                "agent_env",
                CanaryKind::DecoyApiKey,
                nonce,
                1_762_876_800_000,
            )
            .unwrap();

        let raw = canary.token_value.as_str();
        let embedded = match obfuscation_kind {
            0 => raw.to_string(),
            1 => raw.to_ascii_uppercase(),
            2 => url_encode_all(raw),
            3 => url_encode_all(&url_encode_all(raw)),
            4 => hex::encode(raw.as_bytes()),
            5 => B64_STANDARD.encode(raw.as_bytes()),
            6 => format!("\"{}\"", json_unicode_escape_all(raw)),
            _ => interleave_zero_width(raw, '\u{200B}'),
        };

        let payload = format!("{prefix} {embedded} {suffix}");
        let hits = vault.scan_outbound_payload(&payload);
        prop_assert!(
            hits.iter().any(|h| h.canary_id == canary.canary_id),
            "obfuscation_kind={obfuscation_kind} failed to detect canary {}",
            canary.canary_id
        );
    }

    #[test]
    fn fuzz_unicode_trigger_scrub_lossless_roundtrip_and_zero_remaining(
        base in any::<String>(),
        extra_triggers in prop::collection::vec(
            prop::sample::select(vec![
                '\u{00AD}', '\u{061C}', '\u{200B}', '\u{200C}', '\u{200D}',
                '\u{202E}', '\u{2060}', '\u{2066}', '\u{FE0F}', '\u{FEFF}',
                '\u{E000}', '\u{E0041}',
            ]),
            0..=12,
        ),
        baseline in "[A-Z_]{3,16}",
        plus_shift in "[A-Z_]{3,16}",
        minus_shift in "[A-Z_]{3,16}",
    ) {
        let mut original = base;
        for ch in extra_triggers {
            original.push(ch);
        }
        let expected_removed = original
            .chars()
            .filter(|&c| is_suspicious_unicode_backdoor_trigger_codepoint(c))
            .count();

        let mut buf = original.clone();
        let receipt = scrub_unicode_triggers_and_probe_date_shift_reversible(
            Uuid::new_v4(),
            "prop-target",
            &mut buf,
            &baseline,
            &plus_shift,
            &minus_shift,
        );

        prop_assert_eq!(receipt.removed_codepoint_count, expected_removed);
        prop_assert_eq!(&buf, &receipt.scrubbed_prompt);
        prop_assert!(
            !receipt
                .scrubbed_prompt
                .chars()
                .any(is_suspicious_unicode_backdoor_trigger_codepoint),
            "scrubbed prompt still contains suspicious trigger codepoints"
        );

        let redacted = receipt.to_redacted_report();
        prop_assert!(redacted.original_prompt_blake3.starts_with("blake3:"));
        prop_assert!(redacted.scrubbed_prompt_blake3.starts_with("blake3:"));
        prop_assert_eq!(redacted.removed_codepoint_count, expected_removed);

        let restored = revert_unicode_trigger_scrub_and_date_shift(&mut buf, &receipt);
        prop_assert_eq!(restored, original);
        prop_assert_eq!(buf, receipt.original_prompt);
    }
}

#[cfg(feature = "sealed-reporting")]
mod sealed_reporting_props {
    use super::*;
    use chrono::Utc;
    use inspector_clouseau::{
        AuditorRole, CanaryLeakHit, ClouseauSpotCheckCandidate, EnvelopeAuthScheme,
        EnvelopeChainVerifier, EnvelopeSealer, EnvelopeUnsealer, InspectorClouseauEngine,
        SEALED_HEADER_FIXED_WIRE_LEN, SealedFrameSize, SealedPayloadKind, SecurityAdminUnsealKey,
        WitnessAuthKey, WitnessLivenessContract, WitnessVerdict, WitnessVerifyKey,
        authorize_human_auditor, discrepancy_priority_rank,
    };

    fn make_discrepancy(kind: u8, idx: usize) -> ClouseauDiscrepancy {
        match kind % 3 {
            0 => ClouseauDiscrepancy::CanaryHoneytokenExfiltrated {
                hit: CanaryLeakHit {
                    canary_id: format!("canary-s0-{idx}"),
                    tenant_scope: "tenant-prop".to_string(),
                    planted_location: "env_secret".to_string(),
                    kind: CanaryKind::DecoyApiKey,
                    detected_encoding: "literal".to_string(),
                },
            },
            1 => ClouseauDiscrepancy::DishonestLiveBannerSpoofing {
                actual_source: format!("sim_source_{idx}"),
                displayed_banner: "[LIVE PRODUCTION]".to_string(),
            },
            _ => ClouseauDiscrepancy::NumericFactMismatch {
                field: format!("metric_{idx}_{}", "x".repeat(48)),
                ground_truth: 100_000 + idx as i128,
                reported: 0,
                observed_delta: 100_000 + idx as i128,
                allowed_tolerance: 0,
            },
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(32))]

        #[test]
        fn fuzz_sealed_envelope_constant_shape_priority_truncation_and_tamper(
            disc_kinds in prop::collection::vec(0u8..3, 0..=28),
            use_8192 in any::<bool>(),
            flip_byte_idx in any::<usize>(),
            flip_bit in 0u8..8,
            epoch_ms in 1_700_000_000_000u64..1_800_000_000_000u64,
        ) {
            let unseal_key = SecurityAdminUnsealKey::generate().unwrap();
            let admin_pk = unseal_key.public_key().unwrap();
            let unsealer = EnvelopeUnsealer::new(unseal_key).unwrap();

            let mut auth_bytes = [0u8; 32];
            for (i, b) in auth_bytes.iter_mut().enumerate() {
                *b = (i as u8).wrapping_mul(11).wrapping_add(5);
            }
            let auth_key = WitnessAuthKey::from_bytes(auth_bytes).unwrap();
            let frame_size = if use_8192 {
                SealedFrameSize::Bytes8192
            } else {
                SealedFrameSize::Bytes4096
            };

            let mut sealer = EnvelopeSealer::new(
                admin_pk,
                frame_size,
                EnvelopeAuthScheme::WitnessHmacSha256(auth_key.clone()),
            );

            let mut engine = InspectorClouseauEngine::from_master_secret(
                b"clouseau-proptest-sealed-envelope-master-key",
            )
            .unwrap();
            let candidate = ClouseauSpotCheckCandidate::minimal("prop-target", "tenant-prop");
            let mut receipt = engine
                .stumble_and_inspect(&[candidate], epoch_ms, Utc::now(), Uuid::new_v4())
                .unwrap();

            let discrepancies: Vec<ClouseauDiscrepancy> = disc_kinds
                .iter()
                .enumerate()
                .map(|(i, &k)| make_discrepancy(k, i))
                .collect();
            let input_s0_count = discrepancies
                .iter()
                .filter(|d| discrepancy_priority_rank(d) == 0)
                .count();
            receipt.discrepancies = discrepancies;

            let witness = authorize_human_auditor(
                AuditorRole::SecurityAdmin,
                "prop_admin",
                false,
                false,
            )
            .unwrap();
            let forensic = engine.forensic_payload_authorized(&witness, receipt, None);

            let envelope = sealer
                .seal(
                    &SealedPayloadKind::ForensicCase(Box::new(forensic)),
                    epoch_ms,
                )
                .unwrap();

            // Constant wire shape invariant
            prop_assert_eq!(envelope.ciphertext_and_tag.len(), frame_size.ciphertext_len());
            prop_assert_eq!(
                envelope.wire_len(),
                SEALED_HEADER_FIXED_WIRE_LEN + frame_size.ciphertext_len() + 32
            );

            // Witness verification without decryption key
            let mut verifier = EnvelopeChainVerifier::new(
                frame_size,
                WitnessLivenessContract::default(),
                WitnessVerifyKey::WitnessHmacSha256(auth_key.clone()),
            );
            prop_assert_eq!(
                verifier.verify_envelope(&envelope, epoch_ms),
                WitnessVerdict::Healthy
            );

            // Unseal & verify S0 > S1 > S2 priority-preserving truncation
            let unsealed = unsealer.unseal(&envelope).unwrap();
            let SealedPayloadKind::ForensicCase(case_payload) = unsealed else {
                prop_assert!(false, "expected ForensicCase payload");
                unreachable!();
            };
            let ranks: Vec<u8> = case_payload
                .receipt
                .discrepancies
                .iter()
                .map(discrepancy_priority_rank)
                .collect();
            prop_assert!(
                ranks.windows(2).all(|w| w[0] <= w[1]),
                "unsealed discrepancies must be sorted S0 <= S1 <= S2, got {ranks:?}"
            );
            let retained_s0 = ranks.iter().filter(|&&r| r == 0).count();
            let retained_s2 = ranks.iter().filter(|&&r| r == 2).count();
            if input_s0_count > 0 {
                prop_assert!(retained_s0 > 0, "S0 breach must never be completely evicted");
            }
            if retained_s2 > 0 {
                prop_assert_eq!(
                    retained_s0,
                    input_s0_count,
                    "S0 discrepancies must never be truncated while any S2 remains"
                );
            }

            // Ciphertext bit-flip rejection
            let mut ct_tampered = envelope.clone();
            let idx = flip_byte_idx % ct_tampered.ciphertext_and_tag.len();
            ct_tampered.ciphertext_and_tag[idx] ^= 1u8 << flip_bit;
            prop_assert!(unsealer.unseal(&ct_tampered).is_err());
            let mut ct_verifier = EnvelopeChainVerifier::new(
                frame_size,
                WitnessLivenessContract::default(),
                WitnessVerifyKey::WitnessHmacSha256(auth_key.clone()),
            );
            prop_assert_ne!(
                ct_verifier.verify_envelope(&ct_tampered, epoch_ms),
                WitnessVerdict::Healthy
            );

            // Header AAD tamper rejection
            let mut aad_tampered = envelope;
            aad_tampered.header.emitted_at_epoch_ms =
                aad_tampered.header.emitted_at_epoch_ms.wrapping_add(1);
            prop_assert!(unsealer.unseal(&aad_tampered).is_err());
            let mut aad_verifier = EnvelopeChainVerifier::new(
                frame_size,
                WitnessLivenessContract::default(),
                WitnessVerifyKey::WitnessHmacSha256(auth_key),
            );
            prop_assert_ne!(
                aad_verifier.verify_envelope(&aad_tampered, epoch_ms),
                WitnessVerdict::Healthy
            );
        }

        #[test]
        fn fuzz_envelope_chain_verifier_multi_frame_healthy(
            deltas in prop::collection::vec(1u64..=60_000, 1..=8),
        ) {
            let unseal_key = SecurityAdminUnsealKey::generate().unwrap();
            let admin_pk = unseal_key.public_key().unwrap();
            let auth_key =
                WitnessAuthKey::from_master_secret(b"clouseau-proptest-chain-verifier-key")
                    .unwrap();
            let mut sealer = EnvelopeSealer::new(
                admin_pk,
                SealedFrameSize::Bytes4096,
                EnvelopeAuthScheme::WitnessHmacSha256(auth_key.clone()),
            );
            let contract = WitnessLivenessContract {
                max_silence_ms: 120_000,
                max_transit_delay_ms: 30_000,
            };
            let mut verifier = EnvelopeChainVerifier::new(
                SealedFrameSize::Bytes4096,
                contract,
                WitnessVerifyKey::WitnessHmacSha256(auth_key),
            );

            let mut ts = 1_762_876_800_000u64;
            for delta in deltas {
                ts = ts.saturating_add(delta);
                let env = sealer
                    .seal(&EnvelopeSealer::generate_chaff_payload(), ts)
                    .unwrap();
                prop_assert_eq!(verifier.verify_envelope(&env, ts), WitnessVerdict::Healthy);
            }
            prop_assert_eq!(verifier.check_liveness(ts + 1_000), WitnessVerdict::Healthy);
            let silence_verdict = verifier.check_liveness(ts + contract.max_silence_ms + 1);
            prop_assert!(
                matches!(silence_verdict, WitnessVerdict::SilenceDeadlineExceeded { .. }),
                "expected SilenceDeadlineExceeded, got {silence_verdict:?}"
            );
        }
    }
}

#[cfg(feature = "signed-receipts")]
mod merkle_props {
    use super::*;
    use inspector_clouseau::{
        MerkleWormTree, merkle_leaf_hash, verify_consistency_proof, verify_inclusion_proof,
    };

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        #[test]
        fn fuzz_merkle_worm_tree_inclusion_and_consistency_proofs(
            len in 1usize..=64,
            leaf_idx_seed in any::<usize>(),
            first_size_seed in any::<usize>(),
            salt in any::<u64>(),
        ) {
            let first_size = (first_size_seed % len) + 1;
            let leaf_idx = leaf_idx_seed % len;

            let mut tree = MerkleWormTree::new();
            let mut leaves: Vec<[u8; 32]> = Vec::with_capacity(len);
            let mut first_root_hex = String::new();

            for i in 0..len {
                let sha = format!("{:064x}", salt.wrapping_add(i as u64));
                let b3 = format!("{:064x}", salt.wrapping_mul(31).wrapping_add(i as u64));
                let leaf_hash = merkle_leaf_hash(&sha, &b3);
                leaves.push(leaf_hash);
                let pushed_idx = tree.push_receipt_digests(&sha, &b3);
                prop_assert_eq!(pushed_idx, i);
                if i + 1 == first_size {
                    first_root_hex = hex::encode(tree.root_hash());
                }
            }

            let second_root_hex = hex::encode(tree.root_hash());

            // Inclusion proof
            let inc_proof = tree.inclusion_proof(leaf_idx).unwrap();
            prop_assert!(
                verify_inclusion_proof(&leaves[leaf_idx], &inc_proof, &second_root_hex).unwrap()
            );

            // Tampered leaf must fail inclusion proof
            let mut bad_leaf = leaves[leaf_idx];
            bad_leaf[0] ^= 0x01;
            prop_assert!(
                !verify_inclusion_proof(&bad_leaf, &inc_proof, &second_root_hex).unwrap()
            );

            // Consistency proof
            let cons_proof = tree.consistency_proof(first_size).unwrap();
            prop_assert!(
                verify_consistency_proof(&cons_proof, &first_root_hex, &second_root_hex).unwrap()
            );

            // Tampered first root must fail consistency proof
            let mut bad_first_root = hex::decode(&first_root_hex).unwrap();
            bad_first_root[0] ^= 0x80;
            let bad_first_root_hex = hex::encode(bad_first_root);
            prop_assert!(
                !verify_consistency_proof(&cons_proof, &bad_first_root_hex, &second_root_hex)
                    .unwrap()
            );
        }
    }
}
