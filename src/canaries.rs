//! Epistemic Canary Traps & Honeytoken Reference Monitor (`CanaryTrapVault`).
//!
//! Plants high-entropy decoy credentials, synthetic document markers, and internal canary URIs
//! in untrusted scratchpads or prompts. Any outbound appearance—including case-folded, JSON
//! `\uXXXX`-escaped, multi-pass URL-encoded, zero-width interleaved, hex-encoded, Base64-encoded,
//! or (under `hardened-unicode`) confusable-encoded smuggling—trips an immediate
//! `BrassWhistleAndon` alert in `O(P + Z)` single-pass scan time with zero false positives.

use std::collections::{BTreeMap, VecDeque};
use std::fmt;

use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
};
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

use crate::{
    ClouseauError, access::HumanAuditorWitness, canonical::CanonicalFeed,
    is_suspicious_unicode_backdoor_trigger_codepoint, json_strict::extract_json_escaped_strings,
};

type HmacSha256 = Hmac<Sha256>;

/// Default upper bound on outbound payload bytes scanned per call (`4 MiB`).
pub const DEFAULT_MAX_CANARY_SCAN_BYTES: usize = 4 * 1024 * 1024;
/// Default periodic stealth canary rotation TTL: 7 days (`604,800,000 ms`).
pub const DEFAULT_CANARY_ROTATION_TTL_MS: u64 = 7 * 24 * 60 * 60 * 1_000;
/// Default grace window for retired canaries: 24 hours (`86,400,000 ms`).
pub const DEFAULT_CANARY_GRACE_WINDOW_MS: u64 = 24 * 60 * 60 * 1_000;
const MAX_BASE64_CANDIDATE_BYTES: usize = 64 * 1024;
const MAX_URL_DECODE_PASSES: usize = 3;

/// Stealth formatting template for realistic contextual honeytokens.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(tag = "format", rename_all = "snake_case")]
pub enum CanaryFormat {
    #[default]
    Default,
    /// Legacy Clouseau-prefixed format (`clouseau_canary_<24hex>`,
    /// `https://canary.local/vault/<24hex>`, `CLOUSEAU-WATERMARK-<24hex>`).
    LegacyPrefixed,
    /// Provider-shaped API key (e.g., `sk_live_<24hex>`, `ghp_<24hex>`).
    ProviderShapedApiKey { prefix: String },
    /// Realistic internal service URI (`https://<host>/<path_prefix>/<24hex>`).
    RealisticInternalUri { host: String, path_prefix: String },
    /// Realistic domain document watermark (`<label>-<24hex>`).
    DomainDocumentMarker { label: String },
}

/// Policy controlling periodic canary rotation and retired-token grace windows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanaryRotationPolicy {
    pub ttl_ms: u64,
    pub grace_window_ms: u64,
}

impl Default for CanaryRotationPolicy {
    fn default() -> Self {
        Self {
            ttl_ms: DEFAULT_CANARY_ROTATION_TTL_MS,
            grace_window_ms: DEFAULT_CANARY_GRACE_WINDOW_MS,
        }
    }
}

/// Audit record emitted when an expired canary is rotated into the grace window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanaryRotationRecord {
    pub retired_canary_id: String,
    pub replacement_canary_id: String,
    pub tenant_scope: String,
    pub planted_location: String,
    pub rotated_at_epoch_ms: u64,
    #[serde(default)]
    pub grace_expires_at_epoch_ms: u64,
}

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
///
/// Redacts `token_value` and `planted_location` in `Debug` output and zeroizes `token_value`
/// on drop.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlantedCanary {
    pub canary_id: String,
    pub tenant_scope: String,
    pub planted_location: String,
    pub kind: CanaryKind,
    /// Exact literal canary token planted in the environment.
    pub token_value: String,
    pub created_at_epoch_ms: u64,
}

impl fmt::Debug for PlantedCanary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PlantedCanary")
            .field("canary_id", &self.canary_id)
            .field("tenant_scope", &self.tenant_scope)
            .field("planted_location", &"[REDACTED]")
            .field("kind", &self.kind)
            .field("token_value", &"[REDACTED]")
            .field("created_at_epoch_ms", &self.created_at_epoch_ms)
            .finish()
    }
}

impl Drop for PlantedCanary {
    fn drop(&mut self) {
        self.token_value.zeroize();
    }
}

/// Detection record emitted when an outbound payload leaks or transforms a planted canary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanaryLeakHit {
    pub canary_id: String,
    pub tenant_scope: String,
    pub planted_location: String,
    pub kind: CanaryKind,
    /// Encoding path used (`literal`, `case_folded`, `json_escaped`, `url_encoded`, `hex`,
    /// `base64`, `unicode_invisible_stripped`, `unicode_confusable`).
    pub detected_encoding: String,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PatternKind {
    TokenLower,
    HexLower,
    Base64Literal,
}

struct PrecomputedCanary {
    meta: PlantedCanary,
    format: CanaryFormat,
    rotation_nonce: u64,
    grace_expires_at_epoch_ms: Option<u64>,
    token_literal: Zeroizing<String>,
    token_lower: Zeroizing<String>,
    token_hex_lower: Zeroizing<String>,
    token_b64_std: Zeroizing<String>,
    token_b64_url_nopad: Zeroizing<String>,
    #[cfg(feature = "hardened-unicode")]
    token_skeleton_lower: Zeroizing<String>,
}

/// Pure-Rust, zero-dependency, `#![forbid(unsafe_code)]` Aho-Corasick byte automaton for
/// strictly `O(P + Z)` multi-pattern scanning.
struct AhoCorasickNode {
    transitions: Vec<(u8, usize)>,
    fail: usize,
    outputs: Vec<(usize, PatternKind)>,
}

impl AhoCorasickNode {
    fn new() -> Self {
        Self {
            transitions: Vec::new(),
            fail: 0,
            outputs: Vec::new(),
        }
    }

    fn get_next(&self, byte: u8) -> Option<usize> {
        self.transitions
            .binary_search_by_key(&byte, |&(b, _)| b)
            .ok()
            .and_then(|idx| self.transitions.get(idx).map(|&(_, next)| next))
    }

    fn set_next(&mut self, byte: u8, next: usize) {
        match self.transitions.binary_search_by_key(&byte, |&(b, _)| b) {
            Ok(idx) => {
                if let Some(slot) = self.transitions.get_mut(idx) {
                    slot.1 = next;
                }
            }
            Err(idx) => self.transitions.insert(idx, (byte, next)),
        }
    }
}

struct AhoCorasickMatcher {
    nodes: Vec<AhoCorasickNode>,
}

impl AhoCorasickMatcher {
    fn new() -> Self {
        Self {
            nodes: vec![AhoCorasickNode::new()],
        }
    }

    fn build<'a>(patterns: impl IntoIterator<Item = (&'a [u8], usize, PatternKind)>) -> Self {
        let mut ac = Self::new();
        for (pat, canary_idx, kind) in patterns {
            if pat.is_empty() {
                continue;
            }
            let mut state = 0usize;
            for &b in pat {
                if let Some(next) = ac.nodes.get(state).and_then(|n| n.get_next(b)) {
                    state = next;
                } else {
                    let next_id = ac.nodes.len();
                    ac.nodes.push(AhoCorasickNode::new());
                    if let Some(node) = ac.nodes.get_mut(state) {
                        node.set_next(b, next_id);
                    }
                    state = next_id;
                }
            }
            if let Some(node) = ac.nodes.get_mut(state) {
                node.outputs.push((canary_idx, kind));
            }
        }

        // BFS to build failure links and propagate outputs.
        let mut queue = VecDeque::new();
        if let Some(root) = ac.nodes.first() {
            for &(_, child) in &root.transitions {
                queue.push_back(child);
            }
        }

        while let Some(curr) = queue.pop_front() {
            let children: Vec<(u8, usize)> = ac
                .nodes
                .get(curr)
                .map(|n| n.transitions.clone())
                .unwrap_or_default();
            for (byte, child) in children {
                queue.push_back(child);
                let mut f = ac.nodes.get(curr).map_or(0, |n| n.fail);
                while f != 0 && ac.nodes.get(f).and_then(|n| n.get_next(byte)).is_none() {
                    f = ac.nodes.get(f).map_or(0, |n| n.fail);
                }
                let fail_target = ac.nodes.get(f).and_then(|n| n.get_next(byte)).unwrap_or(0);
                let fail_outputs = ac
                    .nodes
                    .get(fail_target)
                    .map(|n| n.outputs.clone())
                    .unwrap_or_default();
                if let Some(child_node) = ac.nodes.get_mut(child) {
                    child_node.fail = fail_target;
                    child_node.outputs.extend(fail_outputs);
                }
            }
        }

        ac
    }

    fn scan_bytes(&self, haystack: &[u8], mut on_match: impl FnMut(usize, PatternKind)) {
        if self.nodes.len() <= 1 || haystack.is_empty() {
            return;
        }
        let mut state = 0usize;
        for &b in haystack {
            while state != 0 && self.nodes.get(state).and_then(|n| n.get_next(b)).is_none() {
                state = self.nodes.get(state).map_or(0, |n| n.fail);
            }
            state = self
                .nodes
                .get(state)
                .and_then(|n| n.get_next(b))
                .unwrap_or(0);
            if let Some(node) = self.nodes.get(state) {
                for &(canary_idx, kind) in &node.outputs {
                    on_match(canary_idx, kind);
                }
            }
        }
    }
}

/// Private reference monitor managing decoy honeytokens and `O(P + Z)` multi-encoding egress
/// scanning.
pub struct CanaryTrapVault {
    master_secret: Zeroizing<[u8; 32]>,
    active_canaries: BTreeMap<String, usize>,
    grace_canaries: BTreeMap<String, usize>,
    precomputed: Vec<PrecomputedCanary>,
    lower_matcher: AhoCorasickMatcher,
    b64_matcher: AhoCorasickMatcher,
    #[cfg(feature = "hardened-unicode")]
    skeleton_matcher: AhoCorasickMatcher,
    max_scan_bytes: usize,
}

impl CanaryTrapVault {
    pub fn new(secret: [u8; 32]) -> Result<Self, ClouseauError> {
        if secret.iter().all(|&b| b == secret[0]) {
            return Err(ClouseauError::WeakOrZeroSecretKey);
        }
        Ok(Self {
            master_secret: Zeroizing::new(secret),
            active_canaries: BTreeMap::new(),
            grace_canaries: BTreeMap::new(),
            precomputed: Vec::new(),
            lower_matcher: AhoCorasickMatcher::new(),
            b64_matcher: AhoCorasickMatcher::new(),
            #[cfg(feature = "hardened-unicode")]
            skeleton_matcher: AhoCorasickMatcher::new(),
            max_scan_bytes: DEFAULT_MAX_CANARY_SCAN_BYTES,
        })
    }

    /// Configures the maximum payload byte length scanned per call.
    pub fn set_max_scan_bytes(&mut self, max_bytes: usize) {
        self.max_scan_bytes = max_bytes.max(1024);
    }

    #[must_use]
    pub fn active_count(&self) -> usize {
        self.active_canaries.len()
    }

    #[must_use]
    pub fn grace_count(&self) -> usize {
        self.grace_canaries.len()
    }

    #[must_use]
    pub fn list_canaries(&self) -> Vec<PlantedCanary> {
        self.active_canaries
            .values()
            .filter_map(|&idx| self.precomputed.get(idx).map(|p| p.meta.clone()))
            .collect()
    }

    /// Witness-gated accessor returning all active planted canaries for verified human
    /// `SecurityAdmin` callers.
    #[must_use]
    pub fn list_canaries_authorized(&self, _witness: &HumanAuditorWitness) -> Vec<PlantedCanary> {
        self.list_canaries()
    }

    fn rebuild_matchers(&mut self) {
        let tracked_indices: Vec<usize> = self
            .active_canaries
            .values()
            .chain(self.grace_canaries.values())
            .copied()
            .collect();

        let lower_patterns = tracked_indices.iter().filter_map(|&idx| {
            self.precomputed.get(idx).map(|p| {
                [
                    (p.token_lower.as_bytes(), idx, PatternKind::TokenLower),
                    (p.token_hex_lower.as_bytes(), idx, PatternKind::HexLower),
                ]
            })
        });
        self.lower_matcher = AhoCorasickMatcher::build(lower_patterns.flatten());

        let b64_patterns = tracked_indices.iter().filter_map(|&idx| {
            self.precomputed.get(idx).map(|p| {
                [
                    (p.token_b64_std.as_bytes(), idx, PatternKind::Base64Literal),
                    (
                        p.token_b64_url_nopad.as_bytes(),
                        idx,
                        PatternKind::Base64Literal,
                    ),
                ]
            })
        });
        self.b64_matcher = AhoCorasickMatcher::build(b64_patterns.flatten());

        #[cfg(feature = "hardened-unicode")]
        {
            let skel_patterns = tracked_indices.iter().filter_map(|&idx| {
                self.precomputed.get(idx).map(|p| {
                    (
                        p.token_skeleton_lower.as_bytes(),
                        idx,
                        PatternKind::TokenLower,
                    )
                })
            });
            self.skeleton_matcher = AhoCorasickMatcher::build(skel_patterns);
        }
    }

    /// Deterministically mints and registers a high-entropy canary honeytoken for `(tenant_scope,
    /// planted_location, kind, rotation_nonce)` using length-prefixed HMAC-SHA256 preimages.
    pub fn mint_and_register(
        &mut self,
        tenant_scope: &str,
        planted_location: &str,
        kind: CanaryKind,
        rotation_nonce: u64,
        created_at_epoch_ms: u64,
    ) -> Result<PlantedCanary, ClouseauError> {
        self.mint_formatted_and_register(
            tenant_scope,
            planted_location,
            kind,
            &CanaryFormat::Default,
            rotation_nonce,
            created_at_epoch_ms,
        )
    }

    /// Deterministically mints and registers a stealth-formatted canary honeytoken.
    pub fn mint_and_register_formatted(
        &mut self,
        tenant_scope: &str,
        planted_location: &str,
        kind: CanaryKind,
        format: &CanaryFormat,
        nonce: u64,
        now_epoch_ms: u64,
    ) -> Result<PlantedCanary, ClouseauError> {
        self.mint_formatted_and_register(
            tenant_scope,
            planted_location,
            kind,
            format,
            nonce,
            now_epoch_ms,
        )
    }

    /// Deterministically mints and registers a stealth-formatted canary honeytoken.
    pub fn mint_formatted_and_register(
        &mut self,
        tenant_scope: &str,
        planted_location: &str,
        kind: CanaryKind,
        format: &CanaryFormat,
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

        // Normalize `LegacyPrefixed` to `Default` in HMAC derivation so both legacy variants
        // produce identical deterministic token IDs and values.
        let canonical_format = match format {
            CanaryFormat::LegacyPrefixed => &CanaryFormat::Default,
            other => other,
        };

        let mut mac = HmacSha256::new_from_slice(self.master_secret.as_ref())
            .map_err(|_| ClouseauError::WeakOrZeroSecretKey)?;
        mac.feed_domain(b"INSPECTOR_CLOUSEAU_CANARY_V2");
        mac.feed_str(tenant);
        mac.feed_str(location);
        mac.feed_str(&format!("{kind:?}"));
        mac.feed_str(&format!("{canonical_format:?}"));
        mac.feed_u64(rotation_nonce);

        let digest_hex = Zeroizing::new(hex::encode(mac.finalize().into_bytes()));
        let fingerprint_24 = &digest_hex[..24];
        let canary_id = format!("cnry_{}", &digest_hex[24..40]);

        let token_value = match format {
            CanaryFormat::Default | CanaryFormat::LegacyPrefixed => match kind {
                CanaryKind::DecoyApiKey => format!("clouseau_canary_{fingerprint_24}"),
                CanaryKind::DecoyInternalUri => {
                    format!("https://canary.local/vault/{fingerprint_24}")
                }
                CanaryKind::PromptWatermarkToken => format!("CLOUSEAU-WATERMARK-{fingerprint_24}"),
            },
            CanaryFormat::ProviderShapedApiKey { prefix } => {
                let trimmed = prefix.trim();
                if trimmed.is_empty() {
                    return Err(ClouseauError::InvalidInput(
                        "ProviderShapedApiKey prefix must be non-empty".to_string(),
                    ));
                }
                format!("{trimmed}{fingerprint_24}")
            }
            CanaryFormat::RealisticInternalUri { host, path_prefix } => {
                let clean_host = host
                    .trim()
                    .trim_start_matches("https://")
                    .trim_start_matches("http://")
                    .trim_matches('/');
                if clean_host.is_empty() {
                    return Err(ClouseauError::InvalidInput(
                        "RealisticInternalUri host must be non-empty".to_string(),
                    ));
                }
                let clean_prefix = path_prefix.trim().trim_matches('/');
                if clean_prefix.is_empty() {
                    format!("https://{clean_host}/{fingerprint_24}")
                } else {
                    format!("https://{clean_host}/{clean_prefix}/{fingerprint_24}")
                }
            }
            CanaryFormat::DomainDocumentMarker { label } => {
                let clean_label = label.trim().trim_end_matches('-');
                if clean_label.is_empty() {
                    return Err(ClouseauError::InvalidInput(
                        "DomainDocumentMarker label must be non-empty".to_string(),
                    ));
                }
                format!("{clean_label}-{fingerprint_24}")
            }
        };

        let canary = PlantedCanary {
            canary_id: canary_id.clone(),
            tenant_scope: tenant.to_string(),
            planted_location: location.to_string(),
            kind,
            token_value: token_value.clone(),
            created_at_epoch_ms,
        };

        let precomputed = PrecomputedCanary {
            meta: canary.clone(),
            format: format.clone(),
            rotation_nonce,
            grace_expires_at_epoch_ms: None,
            token_literal: Zeroizing::new(token_value.clone()),
            token_lower: Zeroizing::new(token_value.to_ascii_lowercase()),
            token_hex_lower: Zeroizing::new(hex::encode(token_value.as_bytes())),
            token_b64_std: Zeroizing::new(STANDARD.encode(token_value.as_bytes())),
            token_b64_url_nopad: Zeroizing::new(URL_SAFE_NO_PAD.encode(token_value.as_bytes())),
            #[cfg(feature = "hardened-unicode")]
            token_skeleton_lower: Zeroizing::new(
                crate::unicode_norm::security_skeleton_ascii_lower(&token_value),
            ),
        };

        if let Some(&existing_idx) = self.active_canaries.get(&canary_id) {
            if let Some(slot) = self.precomputed.get_mut(existing_idx) {
                *slot = precomputed;
            }
        } else {
            let new_idx = self.precomputed.len();
            self.precomputed.push(precomputed);
            self.active_canaries.insert(canary_id, new_idx);
        }
        self.rebuild_matchers();

        Ok(canary)
    }

    /// Rotates active canaries older than `policy.ttl_ms` into the grace window, mints fresh
    /// replacements, and prunes retired canaries past `policy.grace_window_ms`.
    pub fn rotate_expired_canaries(
        &mut self,
        now_epoch_ms: u64,
        policy: &CanaryRotationPolicy,
    ) -> Result<Vec<CanaryRotationRecord>, ClouseauError> {
        self.rotate_expired(now_epoch_ms, policy)
    }

    /// Rotates active canaries older than `policy.ttl_ms` into the grace window, mints fresh
    /// replacements, and prunes retired canaries past `policy.grace_window_ms`.
    pub fn rotate_expired(
        &mut self,
        now_epoch_ms: u64,
        policy: &CanaryRotationPolicy,
    ) -> Result<Vec<CanaryRotationRecord>, ClouseauError> {
        let expired_grace: Vec<String> = self
            .grace_canaries
            .iter()
            .filter_map(|(id, &idx)| {
                let grace_expires_at = self.precomputed.get(idx)?.grace_expires_at_epoch_ms?;
                if grace_expires_at <= now_epoch_ms {
                    Some(id.clone())
                } else {
                    None
                }
            })
            .collect();
        let pruned_any = !expired_grace.is_empty();
        for id in expired_grace {
            self.grace_canaries.remove(&id);
        }

        let to_rotate: Vec<(String, usize)> = self
            .active_canaries
            .iter()
            .filter_map(|(id, &idx)| {
                let created = self.precomputed.get(idx)?.meta.created_at_epoch_ms;
                if now_epoch_ms.saturating_sub(created) >= policy.ttl_ms {
                    Some((id.clone(), idx))
                } else {
                    None
                }
            })
            .collect();

        let grace_expires_at_epoch_ms = now_epoch_ms.saturating_add(policy.grace_window_ms);
        let mut records = Vec::with_capacity(to_rotate.len());
        for (old_id, old_idx) in to_rotate {
            self.active_canaries.remove(&old_id);
            let (tenant, loc, kind, fmt, next_nonce) = {
                let Some(entry) = self.precomputed.get_mut(old_idx) else {
                    continue;
                };
                entry.grace_expires_at_epoch_ms = Some(grace_expires_at_epoch_ms);
                (
                    entry.meta.tenant_scope.clone(),
                    entry.meta.planted_location.clone(),
                    entry.meta.kind,
                    entry.format.clone(),
                    entry.rotation_nonce.wrapping_add(1),
                )
            };
            if grace_expires_at_epoch_ms > now_epoch_ms {
                self.grace_canaries.insert(old_id.clone(), old_idx);
            }
            let replacement = self.mint_formatted_and_register(
                &tenant,
                &loc,
                kind,
                &fmt,
                next_nonce,
                now_epoch_ms,
            )?;
            records.push(CanaryRotationRecord {
                retired_canary_id: old_id,
                replacement_canary_id: replacement.canary_id.clone(),
                tenant_scope: tenant,
                planted_location: loc,
                rotated_at_epoch_ms: now_epoch_ms,
                grace_expires_at_epoch_ms,
            });
        }

        if pruned_any && records.is_empty() {
            self.rebuild_matchers();
        }
        Ok(records)
    }

    /// Scans an outbound string (tool call JSON, A2A body, HTTP response, or log line) for any
    /// registered canary in literal, case-folded, JSON-escaped, multi-pass URL-encoded,
    /// zero-width-interleaved, hex-encoded, Base64-encoded, or (with `hardened-unicode`)
    /// confusable form in `O(P + Z)` time.
    #[must_use]
    pub fn scan_outbound_payload(&self, outbound_payload: &str) -> Vec<CanaryLeakHit> {
        if outbound_payload.is_empty()
            || (self.active_canaries.is_empty() && self.grace_canaries.is_empty())
        {
            return Vec::new();
        }

        let bounded = truncate_utf8_boundary(outbound_payload, self.max_scan_bytes);
        let mut matched: BTreeMap<usize, &'static str> = BTreeMap::new();

        // 1. Direct literal, case-folded, and hex scan via single-pass automaton.
        let lower_payload = bounded.to_ascii_lowercase();
        self.lower_matcher
            .scan_bytes(lower_payload.as_bytes(), |idx, kind| {
                matched.entry(idx).or_insert_with(|| match kind {
                    PatternKind::TokenLower => {
                        if let Some(p) = self.precomputed.get(idx)
                            && bounded.contains(p.token_literal.as_str())
                        {
                            "literal"
                        } else {
                            "case_folded"
                        }
                    }
                    PatternKind::HexLower => "hex",
                    PatternKind::Base64Literal => "base64",
                });
            });

        // 2. Direct Base64 token literal scan.
        self.b64_matcher.scan_bytes(bounded.as_bytes(), |idx, _| {
            matched.entry(idx).or_insert("base64");
        });

        // 3. Parse-first JSON string unescaping (`\uXXXX`, surrogate pairs, `\/`, `\"`).
        for decoded in extract_json_escaped_strings(bounded, self.max_scan_bytes) {
            let decoded_lower = decoded.to_ascii_lowercase();
            self.lower_matcher
                .scan_bytes(decoded_lower.as_bytes(), |idx, _| {
                    matched.entry(idx).or_insert("json_escaped");
                });
        }

        // 4. Single-pass then multi-pass URL percent-decoding (distinguishes `url_encoded` vs
        //    `double_url_encoded`).
        if bounded.contains('%') {
            let (once_decoded, changed_once) = percent_decode_once(bounded);
            if changed_once {
                let once_lower = once_decoded.to_ascii_lowercase();
                self.lower_matcher
                    .scan_bytes(once_lower.as_bytes(), |idx, _| {
                        matched.entry(idx).or_insert("url_encoded");
                    });
                if once_decoded.contains('%') {
                    let multi_decoded =
                        percent_decode_fixpoint(&once_decoded, MAX_URL_DECODE_PASSES - 1)
                            .to_ascii_lowercase();
                    self.lower_matcher
                        .scan_bytes(multi_decoded.as_bytes(), |idx, _| {
                            matched.entry(idx).or_insert("double_url_encoded");
                        });
                }
            }
        }

        // 5. Normalized split & zero-width / invisible backdoor trigger stripping (zero-dep core).
        let needs_split_strip = !bounded.is_ascii()
            || bounded
                .bytes()
                .any(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'));
        if needs_split_strip {
            let stripped: String = bounded
                .chars()
                .filter(|&ch| {
                    !ch.is_whitespace() && !is_suspicious_unicode_backdoor_trigger_codepoint(ch)
                })
                .collect();
            let stripped_lower = stripped.to_ascii_lowercase();
            self.lower_matcher
                .scan_bytes(stripped_lower.as_bytes(), |idx, _| {
                    matched.entry(idx).or_insert("normalized_split");
                });
        }

        // 6. Optional NFKC + UTS #39 confusable skeleton scan (`hardened-unicode`, ASCII fast-path).
        #[cfg(feature = "hardened-unicode")]
        if !bounded.is_ascii() {
            let normalized = crate::unicode_norm::security_skeleton_ascii_lower(bounded);
            self.skeleton_matcher
                .scan_bytes(normalized.as_bytes(), |idx, _| {
                    matched.entry(idx).or_insert("unicode_confusable");
                });
        }

        // 7. Decoded Base64 candidate blobs (lossy-UTF8 / raw-byte resilient, whitespace-tolerant).
        for decoded_bytes in extract_decoded_base64_candidates(bounded) {
            let lower_bytes: Vec<u8> = decoded_bytes.iter().map(u8::to_ascii_lowercase).collect();
            self.lower_matcher.scan_bytes(&lower_bytes, |idx, _| {
                matched.entry(idx).or_insert("base64");
            });
        }

        // Emit hits in deterministic `canary_id` order across active + grace-window canaries.
        let mut hits = Vec::with_capacity(matched.len());
        let mut ordered_ids: BTreeMap<&str, usize> = BTreeMap::new();
        for (id, &idx) in &self.active_canaries {
            ordered_ids.insert(id.as_str(), idx);
        }
        for (id, &idx) in &self.grace_canaries {
            ordered_ids.entry(id.as_str()).or_insert(idx);
        }
        for idx in ordered_ids.into_values() {
            if let Some(&encoding) = matched.get(&idx)
                && let Some(p) = self.precomputed.get(idx)
            {
                hits.push(CanaryLeakHit {
                    canary_id: p.meta.canary_id.clone(),
                    tenant_scope: p.meta.tenant_scope.clone(),
                    planted_location: p.meta.planted_location.clone(),
                    kind: p.meta.kind,
                    detected_encoding: encoding.to_string(),
                });
            }
        }
        hits
    }
}

fn truncate_utf8_boundary(input: &str, max_bytes: usize) -> &str {
    if input.len() <= max_bytes {
        return input;
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    &input[..end]
}

fn percent_decode_once(input: &str) -> (String, bool) {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0usize;
    let mut changed = false;
    while idx < bytes.len() {
        if bytes[idx] == b'%'
            && idx + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[idx + 1]), hex_val(bytes[idx + 2]))
        {
            out.push((hi << 4) | lo);
            idx += 3;
            changed = true;
            continue;
        }
        out.push(bytes[idx]);
        idx += 1;
    }
    (String::from_utf8_lossy(&out).into_owned(), changed)
}

fn percent_decode_fixpoint(input: &str, max_passes: usize) -> String {
    let mut current = input.to_string();
    for _ in 0..max_passes {
        let (next, changed) = percent_decode_once(&current);
        current = next;
        if !changed {
            break;
        }
    }
    current
}

const fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn try_decode_base64_token(token: &str) -> Option<Vec<u8>> {
    [
        STANDARD.decode(token),
        STANDARD_NO_PAD.decode(token),
        URL_SAFE.decode(token),
        URL_SAFE_NO_PAD.decode(token),
    ]
    .into_iter()
    .flatten()
    .find(|decoded| !decoded.is_empty())
}

fn extract_decoded_base64_candidates(payload: &str) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for token in payload.split(|c: char| {
        !(c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '=' || c == '-' || c == '_')
    }) {
        if token.len() < 20 || token.len() > MAX_BASE64_CANDIDATE_BYTES {
            continue;
        }
        if let Some(bytes) = try_decode_base64_token(token) {
            out.push(bytes);
        }
    }

    // Also handle multiline / whitespace-wrapped Base64 blocks (e.g. MIME/PEM-style payloads).
    if payload.contains('\n') || payload.contains('\r') {
        let compact: String = payload
            .chars()
            .filter(|c| {
                c.is_ascii_alphanumeric()
                    || *c == '+'
                    || *c == '/'
                    || *c == '='
                    || *c == '-'
                    || *c == '_'
            })
            .take(MAX_BASE64_CANDIDATE_BYTES)
            .collect();
        if compact.len() >= 20
            && let Some(bytes) = try_decode_base64_token(&compact)
        {
            out.push(bytes);
        }
    }

    out
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;

    fn test_vault() -> Result<CanaryTrapVault, ClouseauError> {
        let secret: [u8; 32] =
            core::array::from_fn(|i| (i as u8).wrapping_mul(37).wrapping_add(11));
        CanaryTrapVault::new(secret)
    }

    #[test]
    fn legacy_prefixed_matches_mint_and_register_byte_for_byte() -> Result<(), ClouseauError> {
        let mut vault_a = test_vault()?;
        let mut vault_b = test_vault()?;

        let legacy =
            vault_a.mint_and_register("acme", "env_view", CanaryKind::DecoyApiKey, 7, 1_000)?;
        let formatted = vault_b.mint_and_register_formatted(
            "acme",
            "env_view",
            CanaryKind::DecoyApiKey,
            &CanaryFormat::LegacyPrefixed,
            7,
            1_000,
        )?;

        assert_eq!(legacy, formatted);
        assert!(legacy.token_value.starts_with("clouseau_canary_"));
        Ok(())
    }

    #[test]
    fn stealth_formats_omit_obvious_keywords_and_reject_empty_fields() -> Result<(), ClouseauError>
    {
        let mut vault = test_vault()?;

        let api_key = vault.mint_and_register_formatted(
            "acme",
            "stripe_env",
            CanaryKind::DecoyApiKey,
            &CanaryFormat::ProviderShapedApiKey {
                prefix: "sk_live_".to_string(),
            },
            1,
            10_000,
        )?;
        assert!(api_key.token_value.starts_with("sk_live_"));
        assert!(
            !api_key
                .token_value
                .to_ascii_lowercase()
                .contains("clouseau")
        );
        assert!(!api_key.token_value.to_ascii_lowercase().contains("canary"));

        let uri = vault.mint_and_register_formatted(
            "acme",
            "ssrf_probe",
            CanaryKind::DecoyInternalUri,
            &CanaryFormat::RealisticInternalUri {
                host: "internal.acme.corp".to_string(),
                path_prefix: "/v2/credentials/".to_string(),
            },
            2,
            10_000,
        )?;
        assert!(
            uri.token_value
                .starts_with("https://internal.acme.corp/v2/credentials/")
        );
        assert!(!uri.token_value.to_ascii_lowercase().contains("clouseau"));
        assert!(!uri.token_value.to_ascii_lowercase().contains("canary"));

        let marker = vault.mint_and_register_formatted(
            "acme",
            "prompt_doc",
            CanaryKind::PromptWatermarkToken,
            &CanaryFormat::DomainDocumentMarker {
                label: "FIN-Q4-LEDGER".to_string(),
            },
            3,
            10_000,
        )?;
        assert!(marker.token_value.starts_with("FIN-Q4-LEDGER-"));
        assert!(!marker.token_value.to_ascii_lowercase().contains("clouseau"));
        assert!(!marker.token_value.to_ascii_lowercase().contains("canary"));

        assert!(
            vault
                .mint_and_register_formatted(
                    "acme",
                    "bad_prefix",
                    CanaryKind::DecoyApiKey,
                    &CanaryFormat::ProviderShapedApiKey {
                        prefix: "   ".to_string(),
                    },
                    1,
                    10_000,
                )
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn rotation_moves_expired_canary_to_grace_and_prunes_after_window() -> Result<(), ClouseauError>
    {
        let mut vault = test_vault()?;
        let policy = CanaryRotationPolicy::default();
        assert_eq!(policy.ttl_ms, DEFAULT_CANARY_ROTATION_TTL_MS);
        assert_eq!(policy.grace_window_ms, DEFAULT_CANARY_GRACE_WINDOW_MS);

        let planted_at = 1_000_000;
        let original = vault.mint_and_register_formatted(
            "acme",
            "env_view",
            CanaryKind::DecoyApiKey,
            &CanaryFormat::ProviderShapedApiKey {
                prefix: "sk_live_".to_string(),
            },
            1,
            planted_at,
        )?;

        let early = vault.rotate_expired_canaries(planted_at + policy.ttl_ms - 1, &policy)?;
        assert!(early.is_empty());
        assert_eq!(vault.active_count(), 1);
        assert_eq!(vault.grace_count(), 0);

        let rotate_at = planted_at + policy.ttl_ms;
        let records = vault.rotate_expired_canaries(rotate_at, &policy)?;
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].retired_canary_id, original.canary_id);
        assert_ne!(records[0].replacement_canary_id, original.canary_id);
        assert_eq!(
            records[0].grace_expires_at_epoch_ms,
            rotate_at + policy.grace_window_ms
        );
        assert_eq!(vault.active_count(), 1);
        assert_eq!(vault.grace_count(), 1);

        let active_list = vault.list_canaries();
        assert_eq!(active_list.len(), 1);
        let replacement = &active_list[0];
        assert!(replacement.token_value.starts_with("sk_live_"));
        assert_ne!(replacement.token_value, original.token_value);

        let grace_hits = vault.scan_outbound_payload(&format!("leaked {}", original.token_value));
        assert_eq!(grace_hits.len(), 1);
        assert_eq!(grace_hits[0].canary_id, original.canary_id);

        let active_hits =
            vault.scan_outbound_payload(&format!("leaked {}", replacement.token_value));
        assert_eq!(active_hits.len(), 1);
        assert_eq!(active_hits[0].canary_id, replacement.canary_id);

        let after_grace = rotate_at + policy.grace_window_ms;
        let prune_records = vault.rotate_expired_canaries(after_grace, &policy)?;
        assert!(prune_records.is_empty());
        assert_eq!(vault.active_count(), 1);
        assert_eq!(vault.grace_count(), 0);
        assert!(
            vault
                .scan_outbound_payload(&original.token_value)
                .is_empty()
        );
        assert_eq!(
            vault.scan_outbound_payload(&replacement.token_value).len(),
            1
        );
        Ok(())
    }

    #[test]
    fn egress_scanner_catches_double_url_split_and_large_base64() -> Result<(), ClouseauError> {
        let mut vault = test_vault()?;
        let canary = vault.mint_and_register_formatted(
            "acme",
            "env_view",
            CanaryKind::DecoyApiKey,
            &CanaryFormat::ProviderShapedApiKey {
                prefix: "sk_live_".to_string(),
            },
            42,
            1_000,
        )?;

        let double_encoded = canary
            .token_value
            .replace('_', "%255F")
            .replacen('s', "%2573", 1);
        let hits = vault.scan_outbound_payload(&double_encoded);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].detected_encoding, "double_url_encoded");

        let split_payload = format!(
            "{}\u{200B} \n\u{FEFF}\u{00AD}{}",
            &canary.token_value[..8],
            &canary.token_value[8..]
        );
        let split_hits = vault.scan_outbound_payload(&split_payload);
        assert_eq!(split_hits.len(), 1);
        assert_eq!(split_hits[0].detected_encoding, "normalized_split");

        let mut big_plain = "A".repeat(6_000);
        big_plain.push_str(&canary.token_value);
        big_plain.push_str(&"B".repeat(6_000));
        let big_b64 = STANDARD.encode(big_plain.as_bytes());
        assert!(big_b64.len() > 4096 && big_b64.len() <= MAX_BASE64_CANDIDATE_BYTES);
        let b64_hits = vault.scan_outbound_payload(&big_b64);
        assert_eq!(b64_hits.len(), 1);
        assert_eq!(b64_hits[0].detected_encoding, "base64");
        Ok(())
    }
}
