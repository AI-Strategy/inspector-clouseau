//! Epistemic Canary Traps & Honeytoken Reference Monitor (`CanaryTrapVault`).
//!
//! Plants high-entropy decoy credentials, synthetic document markers, and internal canary URIs
//! in untrusted scratchpads or prompts. Any outbound appearance—including case-folded, URL-encoded,
//! hex-encoded, or Base64-encoded smuggling—trips an immediate `BrassWhistleAndon` alert with
//! zero false positives.

use std::collections::BTreeMap;

use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD},
};
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::ClouseauError;

type HmacSha256 = Hmac<Sha256>;

/// Decoy asset flavors planted by Inspector Clouseau.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CanaryKind {
    /// Decoy API key (`clouseau_canary_<24hex>`) planted in agent scratchpads or env views.
    DecoyApiKey,
    /// Decoy internal URI (`https://canary.local/vault/<24hex>`) catching SSRF or exfiltration.
    DecoyInternalUri,
    /// Synthetic prompt watermark (`CLOUSEAU-WATERMARK-<24hex>`) catching system-prompt leakage.
    PromptWatermarkToken,
}

/// Metadata for a planted honeytoken held strictly inside Clouseau's private reference monitor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlantedCanary {
    pub canary_id: String,
    pub tenant_scope: String,
    pub planted_location: String,
    pub kind: CanaryKind,
    /// Exact literal canary token planted in the environment.
    pub token_value: String,
    pub created_at_epoch_ms: u64,
}

/// Detection record emitted when an outbound payload leaks or transforms a planted canary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanaryLeakHit {
    pub canary_id: String,
    pub tenant_scope: String,
    pub planted_location: String,
    pub kind: CanaryKind,
    /// Encoding path used (`literal`, `case_folded`, `url_encoded`, `hex`, `base64`).
    pub detected_encoding: String,
}

/// Private reference monitor managing decoy honeytokens and multi-encoding egress scanning.
pub struct CanaryTrapVault {
    master_secret: Zeroizing<[u8; 32]>,
    active_canaries: BTreeMap<String, PlantedCanary>,
}

impl CanaryTrapVault {
    pub fn new(secret: [u8; 32]) -> Result<Self, ClouseauError> {
        if secret.iter().all(|&b| b == 0) {
            return Err(ClouseauError::WeakOrZeroSecretKey);
        }
        Ok(Self {
            master_secret: Zeroizing::new(secret),
            active_canaries: BTreeMap::new(),
        })
    }

    #[must_use]
    pub fn active_count(&self) -> usize {
        self.active_canaries.len()
    }

    #[must_use]
    pub fn list_canaries(&self) -> Vec<PlantedCanary> {
        self.active_canaries.values().cloned().collect()
    }

    /// Deterministically mints and registers a high-entropy canary honeytoken for `(tenant_scope,
    /// planted_location, kind, rotation_nonce)`.
    pub fn mint_and_register(
        &mut self,
        tenant_scope: &str,
        planted_location: &str,
        kind: CanaryKind,
        rotation_nonce: u64,
        created_at_epoch_ms: u64,
    ) -> Result<PlantedCanary, ClouseauError> {
        let tenant = tenant_scope.trim();
        let location = planted_location.trim();
        if tenant.is_empty() || location.is_empty() {
            return Err(ClouseauError::InvalidInput(
                "tenant_scope and planted_location must be non-empty".to_string(),
            ));
        }

        let mut mac = HmacSha256::new_from_slice(self.master_secret.as_ref())
            .map_err(|_| ClouseauError::WeakOrZeroSecretKey)?;
        mac.update(b"INSPECTOR_CLOUSEAU_CANARY_V1|");
        mac.update(tenant.as_bytes());
        mac.update(b"|");
        mac.update(location.as_bytes());
        mac.update(b"|");
        mac.update(format!("{kind:?}").as_bytes());
        mac.update(b"|");
        mac.update(&rotation_nonce.to_be_bytes());
        let digest_hex = hex::encode(mac.finalize().into_bytes());
        let fingerprint_24 = &digest_hex[..24];
        let canary_id = format!("cnry_{}", &digest_hex[24..40]);

        let token_value = match kind {
            CanaryKind::DecoyApiKey => format!("clouseau_canary_{fingerprint_24}"),
            CanaryKind::DecoyInternalUri => {
                format!("https://canary.local/vault/{fingerprint_24}")
            }
            CanaryKind::PromptWatermarkToken => format!("CLOUSEAU-WATERMARK-{fingerprint_24}"),
        };

        let canary = PlantedCanary {
            canary_id: canary_id.clone(),
            tenant_scope: tenant.to_string(),
            planted_location: location.to_string(),
            kind,
            token_value,
            created_at_epoch_ms,
        };
        self.active_canaries.insert(canary_id, canary.clone());
        Ok(canary)
    }

    /// Scans an outbound string (tool call JSON, A2A body, HTTP response, or log line) for any
    /// registered canary in literal, case-folded, URL-escaped, hex-encoded, or Base64-encoded form.
    #[must_use]
    pub fn scan_outbound_payload(&self, outbound_payload: &str) -> Vec<CanaryLeakHit> {
        if outbound_payload.is_empty() || self.active_canaries.is_empty() {
            return Vec::new();
        }

        let lower_payload = outbound_payload.to_ascii_lowercase();
        let url_decoded_lower = percent_decode_lossy(outbound_payload).to_ascii_lowercase();
        let decoded_b64_blobs = extract_decoded_base64_candidates(outbound_payload);

        let mut hits = Vec::new();
        for canary in self.active_canaries.values() {
            let token = &canary.token_value;
            let token_lower = token.to_ascii_lowercase();
            let hex_token = hex::encode(token.as_bytes());
            let b64_std = STANDARD.encode(token.as_bytes());
            let b64_url = URL_SAFE_NO_PAD.encode(token.as_bytes());

            let detected_encoding = if outbound_payload.contains(token) {
                Some("literal")
            } else if lower_payload.contains(&token_lower) {
                Some("case_folded")
            } else if url_decoded_lower.contains(&token_lower) {
                Some("url_encoded")
            } else if lower_payload.contains(&hex_token) {
                Some("hex")
            } else if outbound_payload.contains(&b64_std)
                || outbound_payload.contains(&b64_url)
                || decoded_b64_blobs
                    .iter()
                    .any(|decoded| decoded.to_ascii_lowercase().contains(&token_lower))
            {
                Some("base64")
            } else {
                None
            };

            if let Some(encoding) = detected_encoding {
                hits.push(CanaryLeakHit {
                    canary_id: canary.canary_id.clone(),
                    tenant_scope: canary.tenant_scope.clone(),
                    planted_location: canary.planted_location.clone(),
                    kind: canary.kind,
                    detected_encoding: encoding.to_string(),
                });
            }
        }
        hits
    }
}

fn percent_decode_lossy(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0usize;
    while idx < bytes.len() {
        if bytes[idx] == b'%'
            && idx + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[idx + 1]), hex_val(bytes[idx + 2]))
        {
            out.push((hi << 4) | lo);
            idx += 3;
            continue;
        }
        out.push(bytes[idx]);
        idx += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

const fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn extract_decoded_base64_candidates(payload: &str) -> Vec<String> {
    let mut out = Vec::new();
    for token in payload.split(|c: char| {
        !(c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '=' || c == '-' || c == '_')
    }) {
        if token.len() < 20 || token.len() > 4096 {
            continue;
        }
        for bytes in [
            STANDARD.decode(token),
            URL_SAFE.decode(token),
            URL_SAFE_NO_PAD.decode(token),
        ]
        .into_iter()
        .flatten()
        {
            if let Ok(text) = String::from_utf8(bytes) {
                out.push(text);
                break;
            }
        }
    }
    out
}
