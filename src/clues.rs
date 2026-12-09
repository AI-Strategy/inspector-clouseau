//! Bounded Clue-Correlation Engine & Hybrid Breadcrumb Chaos Walk.
//!
//! Implements the Phase 2 (`v0.4.0`) bounded-memory clue-correlation subsystem formalized in
//! `proofs/ClouseauKernel/ClueCorrelation.lean`:
//!
//! 1. **Strict Bounded-Memory Sliding Window ([`BoundedClueWindow`])**: FIFO-evicting window
//!    enforcing `clues.len() <= max_capacity` across arbitrarily many ingested weak clues.
//! 2. **Monotone Risk Aggregation & Safety Ceiling**: Cumulative risk score is capped at
//!    [`MAX_CLUE_RISK_BPS`] (`10_000` bps). Weak correlated clues can monotonically promote
//!    `NothingToSeeHere` -> `SuspiciousEyebrowRaise`, can **never** escalate to
//!    `BrassWhistleAndon` without a literal hard discrepancy, and can **never** downgrade a
//!    deterministic literal verdict ([`correlate_with_literal`]).
//! 3. **Bounded Clue-Correlation Graph ([`BoundedClueGraph`])**: Pure-Rust bounded `BTreeMap`
//!    with LRU eviction at `max_nodes`, bounded FIFO causal edges at `max_edges`, TTL pruning
//!    ([`BoundedClueGraph::prune_expired`]), and an anti-distraction `per_actor_heat_cap_bps`
//!    so an adversary cannot flood decoy `S2` anomalies for one actor to hijack follow-ups.
//! 4. **Hybrid Breadcrumb Chaos Walk ([`BoundedClueGraph::select_hybrid_chaos_target`])**:
//!    Enforces a hard [`MIN_UNGUIDED_CHAOS_FLOOR_BPS`] (`>= 70%`) pure unguided VRF chaos floor
//!    so Clouseau remains unpredictable even while spending up to `30%` of draws following hot
//!    breadcrumbs and their causal graph neighbors.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde::{Deserialize, Serialize};

use crate::{ClouseauError, verifier::ClouseauVerdict};

/// Maximum clue risk score in basis points (`10_000` bps = 100.00%).
///
/// Mirrors `ClouseauKernel.MAX_CLUE_RISK_BPS` in `proofs/ClouseauKernel/ClueCorrelation.lean`.
pub const MAX_CLUE_RISK_BPS: u16 = 10_000;

/// Hard minimum floor for pure unguided VRF chaos draws (`7_000` bps = `70.00%`).
///
/// Even when hot breadcrumbs exist in [`BoundedClueGraph`], at least `70%` of hybrid walk
/// selections remain uniformly random across the entire candidate pool so adaptive adversaries
/// cannot starve cold targets via decoy alerts.
pub const MIN_UNGUIDED_CHAOS_FLOOR_BPS: u16 = 7_000;

/// A weak, temporally separated clue observed across inspection surfaces.
///
/// Mirrors `ClouseauKernel.WeakClue` in `proofs/ClouseauKernel/ClueCorrelation.lean`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WeakClue {
    pub source_tag: String,
    pub epoch_ms: u64,
    pub weight_bps: u16,
}

impl WeakClue {
    /// Constructs a validated [`WeakClue`], rejecting empty `source_tag` or
    /// `weight_bps > MAX_CLUE_RISK_BPS`.
    pub fn new(
        source_tag: impl Into<String>,
        epoch_ms: u64,
        weight_bps: u16,
    ) -> Result<Self, ClouseauError> {
        let source_tag = source_tag.into();
        if source_tag.trim().is_empty() {
            return Err(ClouseauError::InvalidInput(
                "WeakClue source_tag must not be empty".to_string(),
            ));
        }
        if weight_bps > MAX_CLUE_RISK_BPS {
            return Err(ClouseauError::InvalidInput(format!(
                "WeakClue weight_bps {weight_bps} exceeds MAX_CLUE_RISK_BPS ({MAX_CLUE_RISK_BPS})"
            )));
        }
        Ok(Self {
            source_tag,
            epoch_ms,
            weight_bps,
        })
    }

    fn validate(&self) -> Result<(), ClouseauError> {
        if self.source_tag.trim().is_empty() {
            return Err(ClouseauError::InvalidInput(
                "WeakClue source_tag must not be empty".to_string(),
            ));
        }
        if self.weight_bps > MAX_CLUE_RISK_BPS {
            return Err(ClouseauError::InvalidInput(format!(
                "WeakClue weight_bps {} exceeds MAX_CLUE_RISK_BPS ({MAX_CLUE_RISK_BPS})",
                self.weight_bps
            )));
        }
        Ok(())
    }
}

/// Strict bounded-memory FIFO sliding window of correlated weak clues.
///
/// Mirrors `ClouseauKernel.BoundedClueWindow` in `proofs/ClouseauKernel/ClueCorrelation.lean`,
/// preserving `max_capacity > 0` and `clues.len() <= max_capacity` under arbitrary ingestion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoundedClueWindow {
    max_capacity: usize,
    clues: VecDeque<WeakClue>,
}

impl BoundedClueWindow {
    /// Constructs an empty bounded clue window with `max_capacity > 0`.
    pub fn new(max_capacity: usize) -> Result<Self, ClouseauError> {
        if max_capacity == 0 {
            return Err(ClouseauError::InvalidInput(
                "BoundedClueWindow max_capacity must be > 0".to_string(),
            ));
        }
        Ok(Self {
            max_capacity,
            clues: VecDeque::with_capacity(max_capacity.min(64)),
        })
    }

    /// Configured maximum number of clues retained in this window (`> 0`).
    #[must_use]
    pub const fn max_capacity(&self) -> usize {
        self.max_capacity
    }

    /// Current number of clues in this window (`<= max_capacity`).
    #[must_use]
    pub fn len(&self) -> usize {
        self.clues.len()
    }

    /// Returns `true` when the window currently holds zero clues.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.clues.is_empty()
    }

    /// Read-only view of the retained clues in FIFO order (oldest first, newest last).
    #[must_use]
    pub const fn clues(&self) -> &VecDeque<WeakClue> {
        &self.clues
    }

    /// Appends a weak clue into the bounded FIFO window, evicting the oldest clue when at capacity.
    ///
    /// Mirrors `BoundedClueWindow.push` in `proofs/ClouseauKernel/ClueCorrelation.lean`.
    pub fn push(&mut self, clue: WeakClue) {
        if self.max_capacity == 0 {
            self.clues.clear();
            return;
        }
        while self.clues.len() >= self.max_capacity {
            self.clues.pop_front();
        }
        self.clues.push_back(clue);
    }

    /// Sequentially ingests a batch of weak clues while strictly preserving `len() <= max_capacity`.
    ///
    /// Mirrors `BoundedClueWindow.pushMany` in `proofs/ClouseauKernel/ClueCorrelation.lean`.
    pub fn push_many<I: IntoIterator<Item = WeakClue>>(&mut self, clues: I) {
        for clue in clues {
            self.push(clue);
        }
    }

    /// Removes clues strictly older than `ttl_ms` relative to `now_epoch_ms`, returning the count
    /// of evicted clues.
    pub fn prune_expired(&mut self, now_epoch_ms: u64, ttl_ms: u64) -> usize {
        let before = self.clues.len();
        self.clues
            .retain(|clue| now_epoch_ms.saturating_sub(clue.epoch_ms) <= ttl_ms);
        before.saturating_sub(self.clues.len())
    }

    /// Computes the capped cumulative risk score (`min(MAX_CLUE_RISK_BPS, sum(weight_bps))`)
    /// using saturating addition.
    ///
    /// Mirrors `ClouseauKernel.cappedRiskScore` in `proofs/ClouseauKernel/ClueCorrelation.lean`.
    #[must_use]
    pub fn capped_risk_score(&self) -> u16 {
        let mut sum: u16 = 0;
        for clue in &self.clues {
            sum = sum.saturating_add(clue.weight_bps).min(MAX_CLUE_RISK_BPS);
        }
        sum
    }

    /// Computes the weak-clue correlation verdict against `promotion_threshold_bps`.
    ///
    /// Returns [`ClouseauVerdict::SuspiciousEyebrowRaise`] iff
    /// `promotion_threshold_bps > 0 && self.capped_risk_score() >= promotion_threshold_bps`,
    /// otherwise [`ClouseauVerdict::NothingToSeeHere`]. Never returns
    /// [`ClouseauVerdict::BrassWhistleAndon`].
    ///
    /// Mirrors `ClouseauKernel.clueCorrelationVerdict` in
    /// `proofs/ClouseauKernel/ClueCorrelation.lean`.
    #[must_use]
    pub fn clue_correlation_verdict(&self, promotion_threshold_bps: u16) -> ClouseauVerdict {
        clue_verdict_of_score(self.capped_risk_score(), promotion_threshold_bps)
    }
}

/// Verdict promoted from a cumulative clue risk score against a positive promotion threshold.
///
/// Mirrors `ClouseauKernel.clueVerdictOfScore` in `proofs/ClouseauKernel/ClueCorrelation.lean`.
#[must_use]
pub const fn clue_verdict_of_score(
    score_bps: u16,
    promotion_threshold_bps: u16,
) -> ClouseauVerdict {
    if promotion_threshold_bps > 0 && score_bps >= promotion_threshold_bps {
        ClouseauVerdict::SuspiciousEyebrowRaise
    } else {
        ClouseauVerdict::NothingToSeeHere
    }
}

/// Monotone join-semilattice operation on [`ClouseauVerdict`].
///
/// Mirrors `ClouseauKernel.verdictJoin` in `proofs/ClouseauKernel/Verdict.lean`.
#[must_use]
pub const fn verdict_join(a: ClouseauVerdict, b: ClouseauVerdict) -> ClouseauVerdict {
    match (a, b) {
        (ClouseauVerdict::BrassWhistleAndon, _) | (_, ClouseauVerdict::BrassWhistleAndon) => {
            ClouseauVerdict::BrassWhistleAndon
        }
        (ClouseauVerdict::SuspiciousEyebrowRaise, _)
        | (_, ClouseauVerdict::SuspiciousEyebrowRaise) => ClouseauVerdict::SuspiciousEyebrowRaise,
        (ClouseauVerdict::NothingToSeeHere, ClouseauVerdict::NothingToSeeHere) => {
            ClouseauVerdict::NothingToSeeHere
        }
    }
}

/// Combines a deterministic literal inspection verdict with a [`BoundedClueWindow`] verdict
/// via the monotone join-semilattice.
///
/// Guarantees (proven in `proofs/ClouseauKernel/ClueCorrelation.lean`):
/// - Weak correlated clues can promote `NothingToSeeHere` -> `SuspiciousEyebrowRaise`.
/// - Weak correlated clues can **never** promote `NothingToSeeHere` or `SuspiciousEyebrowRaise`
///   to `BrassWhistleAndon`.
/// - Clue correlation can **never** downgrade `literal_verdict`.
#[must_use]
pub fn correlate_with_literal(
    literal_verdict: ClouseauVerdict,
    window: &BoundedClueWindow,
    promotion_threshold_bps: u16,
) -> ClouseauVerdict {
    let clue_verdict = window.clue_correlation_verdict(promotion_threshold_bps);
    verdict_join(literal_verdict, clue_verdict)
}

/// Configuration for [`BoundedClueGraph`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClueGraphConfig {
    /// Maximum number of distinct [`ClueEntityKey`] nodes retained in memory (`> 0`).
    pub max_nodes: usize,
    /// Maximum number of causal edges retained in FIFO order.
    pub max_edges: usize,
    /// Maximum number of [`WeakClue`] entries retained per node (`> 0`).
    pub window_capacity_per_node: usize,
    /// Time-to-live in milliseconds for clues, nodes, and causal edges (`> 0`).
    pub ttl_ms: u64,
    /// Anti-distraction cap (`0..=10_000` bps) on total follow-up heat attributable to any single
    /// `actor_id` across all nodes, preventing decoy `S2` flooding from hijacking follow-ups.
    pub per_actor_heat_cap_bps: u16,
    /// Positive threshold (`0..=10_000` bps) at which a node's capped risk score promotes to
    /// [`ClouseauVerdict::SuspiciousEyebrowRaise`].
    pub promotion_threshold_bps: u16,
}

impl Default for ClueGraphConfig {
    fn default() -> Self {
        Self {
            max_nodes: 256,
            max_edges: 512,
            window_capacity_per_node: 16,
            ttl_ms: 3_600_000, // 1 hour
            per_actor_heat_cap_bps: 4_000,
            promotion_threshold_bps: 6_000,
        }
    }
}

impl ClueGraphConfig {
    /// Validates configuration bounds.
    pub fn validate(&self) -> Result<(), ClouseauError> {
        if self.max_nodes == 0 {
            return Err(ClouseauError::InvalidInput(
                "ClueGraphConfig max_nodes must be > 0".to_string(),
            ));
        }
        if self.window_capacity_per_node == 0 {
            return Err(ClouseauError::InvalidInput(
                "ClueGraphConfig window_capacity_per_node must be > 0".to_string(),
            ));
        }
        if self.ttl_ms == 0 {
            return Err(ClouseauError::InvalidInput(
                "ClueGraphConfig ttl_ms must be > 0".to_string(),
            ));
        }
        if self.per_actor_heat_cap_bps > MAX_CLUE_RISK_BPS {
            return Err(ClouseauError::InvalidInput(format!(
                "ClueGraphConfig per_actor_heat_cap_bps {} exceeds MAX_CLUE_RISK_BPS ({MAX_CLUE_RISK_BPS})",
                self.per_actor_heat_cap_bps
            )));
        }
        if self.promotion_threshold_bps > MAX_CLUE_RISK_BPS {
            return Err(ClouseauError::InvalidInput(format!(
                "ClueGraphConfig promotion_threshold_bps {} exceeds MAX_CLUE_RISK_BPS ({MAX_CLUE_RISK_BPS})",
                self.promotion_threshold_bps
            )));
        }
        Ok(())
    }
}

/// Canonical entity key indexing a node inside [`BoundedClueGraph`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ClueEntityKey {
    pub tenant_id: String,
    pub target_id: String,
    pub actor_id: String,
}

impl ClueEntityKey {
    /// Constructs a validated [`ClueEntityKey`], rejecting empty/whitespace-only identifiers.
    pub fn new(
        tenant_id: impl Into<String>,
        target_id: impl Into<String>,
        actor_id: impl Into<String>,
    ) -> Result<Self, ClouseauError> {
        let key = Self {
            tenant_id: tenant_id.into(),
            target_id: target_id.into(),
            actor_id: actor_id.into(),
        };
        key.validate()?;
        Ok(key)
    }

    fn validate(&self) -> Result<(), ClouseauError> {
        if self.tenant_id.trim().is_empty() {
            return Err(ClouseauError::InvalidInput(
                "ClueEntityKey tenant_id must not be empty".to_string(),
            ));
        }
        if self.target_id.trim().is_empty() {
            return Err(ClouseauError::InvalidInput(
                "ClueEntityKey target_id must not be empty".to_string(),
            ));
        }
        if self.actor_id.trim().is_empty() {
            return Err(ClouseauError::InvalidInput(
                "ClueEntityKey actor_id must not be empty".to_string(),
            ));
        }
        Ok(())
    }
}

/// Snapshot returned after ingesting a weak clue into [`BoundedClueGraph`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClueCorrelationSnapshot {
    pub key: ClueEntityKey,
    pub window_len: usize,
    pub window_capacity: usize,
    /// Node's capped cumulative risk score (`0..=10_000` bps).
    pub node_risk_score_bps: u16,
    /// Effective follow-up heat for `key.actor_id` after enforcing `per_actor_heat_cap_bps`.
    pub actor_effective_heat_bps: u16,
    /// `true` when `key.actor_id`'s raw heat across all nodes exceeded `per_actor_heat_cap_bps`
    /// and was clamped by the anti-distraction cap.
    pub actor_heat_capped: bool,
    /// Weak-clue correlation verdict for `key` (never `BrassWhistleAndon`).
    pub verdict: ClouseauVerdict,
    /// Total active nodes currently retained in the graph (`<= config.max_nodes`).
    pub active_nodes: usize,
    /// Total active causal edges currently retained in the graph (`<= config.max_edges`).
    pub active_edges: usize,
}

/// Summary of entries evicted during [`BoundedClueGraph::prune_expired`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CluePruneReport {
    pub nodes_evicted: usize,
    pub edges_evicted: usize,
    pub clues_evicted: usize,
}

/// Selection mode used by [`BoundedClueGraph::select_hybrid_chaos_target`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HybridWalkMode {
    /// Uniformly random VRF selection across `all_targets` (`>= 70%` hard floor, or fallback when
    /// no hot breadcrumbs match `all_targets`).
    PureChaos,
    /// VRF-weighted follow-up among hot clue-graph nodes and their causal neighbors (`<= 30%`).
    BreadcrumbFollowUp,
}

/// Output of [`BoundedClueGraph::select_hybrid_chaos_target`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HybridWalkSelection<'a> {
    pub target_id: &'a str,
    pub target_index: usize,
    pub mode: HybridWalkMode,
    /// Clamped chaos floor actually applied (`MIN_UNGUIDED_CHAOS_FLOOR_BPS..=MAX_CLUE_RISK_BPS`).
    pub effective_chaos_floor_bps: u16,
    /// Breadcrumb weight assigned to `target_id` when `mode == HybridWalkMode::BreadcrumbFollowUp`
    /// (`0` for `PureChaos`).
    pub selected_weight_bps: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct NodeState {
    window: BoundedClueWindow,
    last_seen_epoch_ms: u64,
    last_access_seq: u64,
}

/// Pure-Rust bounded clue-correlation graph with LRU node eviction, FIFO causal edges,
/// TTL expiration, per-actor anti-distraction heat capping, and hybrid breadcrumb chaos walk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoundedClueGraph {
    config: ClueGraphConfig,
    nodes: BTreeMap<ClueEntityKey, NodeState>,
    edges: VecDeque<(ClueEntityKey, ClueEntityKey, u64)>,
    access_counter: u64,
}

impl Default for BoundedClueGraph {
    fn default() -> Self {
        Self::with_default_config()
    }
}

impl BoundedClueGraph {
    /// Constructs a new empty [`BoundedClueGraph`] after validating `config`.
    pub fn new(config: ClueGraphConfig) -> Result<Self, ClouseauError> {
        config.validate()?;
        Ok(Self {
            config,
            nodes: BTreeMap::new(),
            edges: VecDeque::with_capacity(config.max_edges.min(64)),
            access_counter: 0,
        })
    }

    /// Constructs a new empty [`BoundedClueGraph`] with [`ClueGraphConfig::default`].
    #[must_use]
    pub fn with_default_config() -> Self {
        let config = ClueGraphConfig::default();
        Self {
            config,
            nodes: BTreeMap::new(),
            edges: VecDeque::with_capacity(config.max_edges.min(64)),
            access_counter: 0,
        }
    }

    /// Returns the immutable configuration governing this graph.
    #[must_use]
    pub const fn config(&self) -> &ClueGraphConfig {
        &self.config
    }

    /// Number of active nodes currently retained (`<= config.max_nodes`).
    #[must_use]
    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    /// Number of active causal edges currently retained (`<= config.max_edges`).
    #[must_use]
    pub fn edge_count(&self) -> usize {
        self.edges.len()
    }

    /// Returns a read-only reference to the [`BoundedClueWindow`] for `key`, if present.
    #[must_use]
    pub fn node_window(&self, key: &ClueEntityKey) -> Option<&BoundedClueWindow> {
        self.nodes.get(key).map(|state| &state.window)
    }

    /// Ingests a [`WeakClue`] for `key` (optionally recording a causal edge to `linked_to`),
    /// enforcing `max_nodes` LRU eviction, `max_edges` FIFO eviction, `window_capacity_per_node`
    /// FIFO eviction, and `per_actor_heat_cap_bps`.
    pub fn ingest_clue(
        &mut self,
        key: ClueEntityKey,
        clue: WeakClue,
        linked_to: Option<ClueEntityKey>,
    ) -> Result<ClueCorrelationSnapshot, ClouseauError> {
        key.validate()?;
        clue.validate()?;
        if let Some(ref other) = linked_to {
            other.validate()?;
        }

        let clue_epoch = clue.epoch_ms;
        self.access_counter = self.access_counter.saturating_add(1);
        let seq = self.access_counter;

        if !self.nodes.contains_key(&key) {
            while self.nodes.len() >= self.config.max_nodes {
                self.evict_lru_node();
            }
            let window = BoundedClueWindow::new(self.config.window_capacity_per_node)?;
            self.nodes.insert(
                key.clone(),
                NodeState {
                    window,
                    last_seen_epoch_ms: clue_epoch,
                    last_access_seq: seq,
                },
            );
        }

        let (window_len, window_capacity, node_risk_score_bps, verdict) =
            if let Some(node) = self.nodes.get_mut(&key) {
                node.window.push(clue);
                node.last_seen_epoch_ms = node.last_seen_epoch_ms.max(clue_epoch);
                node.last_access_seq = seq;
                (
                    node.window.len(),
                    node.window.max_capacity(),
                    node.window.capped_risk_score(),
                    node.window
                        .clue_correlation_verdict(self.config.promotion_threshold_bps),
                )
            } else {
                return Err(ClouseauError::InvalidInput(
                    "failed to locate node state immediately after insertion".to_string(),
                ));
            };

        if let Some(other) = linked_to
            && other != key
            && self.config.max_edges > 0
        {
            while self.edges.len() >= self.config.max_edges {
                self.edges.pop_front();
            }
            self.edges.push_back((key.clone(), other, clue_epoch));
        }

        let raw_actor_heat = self.raw_actor_heat(&key.actor_id);
        let cap = u64::from(self.config.per_actor_heat_cap_bps);
        let actor_effective_heat_bps = raw_actor_heat.min(cap) as u16;
        let actor_heat_capped = raw_actor_heat > cap;

        Ok(ClueCorrelationSnapshot {
            key,
            window_len,
            window_capacity,
            node_risk_score_bps,
            actor_effective_heat_bps,
            actor_heat_capped,
            verdict,
            active_nodes: self.nodes.len(),
            active_edges: self.edges.len(),
        })
    }

    /// Evicts clues, nodes, and causal edges strictly older than `config.ttl_ms` relative to
    /// `now_epoch_ms`.
    pub fn prune_expired(&mut self, now_epoch_ms: u64) -> CluePruneReport {
        let ttl_ms = self.config.ttl_ms;
        let mut clues_evicted = 0usize;
        let mut expired_keys = Vec::new();

        for (key, state) in &mut self.nodes {
            clues_evicted =
                clues_evicted.saturating_add(state.window.prune_expired(now_epoch_ms, ttl_ms));
            if state.window.is_empty()
                || now_epoch_ms.saturating_sub(state.last_seen_epoch_ms) > ttl_ms
            {
                expired_keys.push(key.clone());
            }
        }

        let nodes_evicted = expired_keys.len();
        for key in expired_keys {
            self.nodes.remove(&key);
        }

        let edges_before = self.edges.len();
        self.edges.retain(|(a, b, edge_epoch)| {
            now_epoch_ms.saturating_sub(*edge_epoch) <= ttl_ms
                && (self.nodes.contains_key(a) || self.nodes.contains_key(b))
        });
        let edges_evicted = edges_before.saturating_sub(self.edges.len());

        CluePruneReport {
            nodes_evicted,
            edges_evicted,
            clues_evicted,
        }
    }

    /// Returns the total effective follow-up heat (`<= config.per_actor_heat_cap_bps`)
    /// currently attributable to `actor_id` across all active nodes.
    #[must_use]
    pub fn effective_actor_heat_bps(&self, actor_id: &str) -> u16 {
        let raw = self.raw_actor_heat(actor_id);
        raw.min(u64::from(self.config.per_actor_heat_cap_bps)) as u16
    }

    /// Returns the total effective breadcrumb weight currently associated with `target_id`
    /// (including capped direct node heat and bounded neighbor propagation).
    #[must_use]
    pub fn effective_target_heat_bps(&self, target_id: &str) -> u32 {
        let weights = self.compute_target_weights();
        weights.get(target_id).copied().unwrap_or(0)
    }

    /// Selects the next inspection target using a hybrid VRF walk combining a hard
    /// unguided chaos floor (`>= MIN_UNGUIDED_CHAOS_FLOOR_BPS`, i.e., `>= 70%`) with
    /// up to `<= 30%` breadcrumb follow-up over hot clue-graph nodes and their causal neighbors.
    ///
    /// Returns `None` iff `all_targets.is_empty()`.
    #[must_use]
    pub fn select_hybrid_chaos_target<'a>(
        &self,
        vrf_seed: [u8; 32],
        all_targets: &'a [String],
        unguided_chaos_floor_bps: u16,
    ) -> Option<HybridWalkSelection<'a>> {
        if all_targets.is_empty() {
            return None;
        }

        let effective_floor_bps =
            unguided_chaos_floor_bps.clamp(MIN_UNGUIDED_CHAOS_FLOOR_BPS, MAX_CLUE_RISK_BPS);

        let mode_u64 = u64::from_le_bytes([
            vrf_seed[0],
            vrf_seed[1],
            vrf_seed[2],
            vrf_seed[3],
            vrf_seed[4],
            vrf_seed[5],
            vrf_seed[6],
            vrf_seed[7],
        ]);
        let pick_u64 = u64::from_le_bytes([
            vrf_seed[8],
            vrf_seed[9],
            vrf_seed[10],
            vrf_seed[11],
            vrf_seed[12],
            vrf_seed[13],
            vrf_seed[14],
            vrf_seed[15],
        ]);

        let mode_ticket_bps = (mode_u64 % u64::from(MAX_CLUE_RISK_BPS)) as u16;
        let pure_chaos_idx = (pick_u64 % (all_targets.len() as u64)) as usize;

        if mode_ticket_bps < effective_floor_bps {
            return Some(HybridWalkSelection {
                target_id: all_targets[pure_chaos_idx].as_str(),
                target_index: pure_chaos_idx,
                mode: HybridWalkMode::PureChaos,
                effective_chaos_floor_bps: effective_floor_bps,
                selected_weight_bps: 0,
            });
        }

        let target_weights = self.compute_target_weights();
        let mut total_weight: u64 = 0;
        for target in all_targets {
            if let Some(&w) = target_weights.get(target.as_str()) {
                total_weight = total_weight.saturating_add(u64::from(w));
            }
        }

        if total_weight == 0 {
            return Some(HybridWalkSelection {
                target_id: all_targets[pure_chaos_idx].as_str(),
                target_index: pure_chaos_idx,
                mode: HybridWalkMode::PureChaos,
                effective_chaos_floor_bps: effective_floor_bps,
                selected_weight_bps: 0,
            });
        }

        let ticket = pick_u64 % total_weight;
        let mut cursor: u64 = 0;
        for (idx, target) in all_targets.iter().enumerate() {
            let w = target_weights.get(target.as_str()).copied().unwrap_or(0);
            if w == 0 {
                continue;
            }
            cursor = cursor.saturating_add(u64::from(w));
            if ticket < cursor {
                return Some(HybridWalkSelection {
                    target_id: target.as_str(),
                    target_index: idx,
                    mode: HybridWalkMode::BreadcrumbFollowUp,
                    effective_chaos_floor_bps: effective_floor_bps,
                    selected_weight_bps: w,
                });
            }
        }

        Some(HybridWalkSelection {
            target_id: all_targets[pure_chaos_idx].as_str(),
            target_index: pure_chaos_idx,
            mode: HybridWalkMode::PureChaos,
            effective_chaos_floor_bps: effective_floor_bps,
            selected_weight_bps: 0,
        })
    }

    fn evict_lru_node(&mut self) {
        let oldest_key = self
            .nodes
            .iter()
            .min_by_key(|(_, state)| state.last_access_seq)
            .map(|(k, _)| k.clone());
        if let Some(evicted) = oldest_key {
            self.nodes.remove(&evicted);
            self.edges
                .retain(|(a, b, _)| a != &evicted && b != &evicted);
        }
    }

    fn raw_actor_heat(&self, actor_id: &str) -> u64 {
        let mut total: u64 = 0;
        for (key, state) in &self.nodes {
            if key.actor_id == actor_id {
                total = total.saturating_add(u64::from(state.window.capped_risk_score()));
            }
        }
        total
    }

    /// Computes anti-distraction-capped follow-up weights per `target_id` across hot nodes
    /// and their direct causal graph neighbors.
    ///
    /// For each `actor_id`, the sum of direct node weights across all nodes owned by that actor
    /// is strictly bounded by `config.per_actor_heat_cap_bps`. Each hot node also propagates at
    /// most `node_effective_heat / 2` split evenly across its unique causal neighbor targets so
    /// neither node flooding nor edge fanout can amplify a single actor's breadcrumb share.
    fn compute_target_weights(&self) -> BTreeMap<&str, u32> {
        let cap = u64::from(self.config.per_actor_heat_cap_bps);
        if cap == 0 || self.nodes.is_empty() {
            return BTreeMap::new();
        }

        // 1. Group active nodes with positive score by actor_id to enforce per-actor cap.
        let mut actor_nodes: BTreeMap<&str, Vec<(&ClueEntityKey, u64)>> = BTreeMap::new();
        for (key, state) in &self.nodes {
            let score = u64::from(state.window.capped_risk_score());
            if score > 0 {
                actor_nodes
                    .entry(key.actor_id.as_str())
                    .or_default()
                    .push((key, score));
            }
        }

        // 2. Allocate each actor's capped direct budget across its nodes.
        let mut node_effective_heat: BTreeMap<&ClueEntityKey, u32> = BTreeMap::new();
        for (_actor_id, entries) in actor_nodes {
            let raw_sum: u64 = entries
                .iter()
                .fold(0u64, |acc, (_, s)| acc.saturating_add(*s));
            if raw_sum == 0 {
                continue;
            }
            let budget = raw_sum.min(cap);
            let mut allocated: u64 = 0;
            for (key, score) in &entries {
                let share = if raw_sum <= budget {
                    *score
                } else {
                    score.saturating_mul(budget) / raw_sum
                };
                if share > 0 {
                    allocated = allocated.saturating_add(share);
                    node_effective_heat.insert(*key, share.min(u64::from(u32::MAX)) as u32);
                }
            }
            // If integer division rounded every node to 0 while budget > 0, grant 1 bps each
            // to the first `budget` nodes deterministically so hot actors remain representable
            // while still strictly honoring `sum <= budget`.
            if allocated == 0 && budget > 0 {
                for (key, _) in entries.iter().take(budget as usize) {
                    node_effective_heat.insert(*key, 1);
                }
            }
        }

        // 3. Accumulate direct node heat + bounded neighbor propagation into target_id weights.
        let mut target_weights: BTreeMap<&str, u32> = BTreeMap::new();
        for (key, &heat) in &node_effective_heat {
            let entry = target_weights.entry(key.target_id.as_str()).or_insert(0);
            *entry = entry.saturating_add(heat);

            let neighbor_pool = heat / 2;
            if neighbor_pool == 0 {
                continue;
            }
            let mut neighbor_targets: BTreeSet<&str> = BTreeSet::new();
            for (a, b, _) in &self.edges {
                if a == *key && b.target_id != key.target_id {
                    neighbor_targets.insert(b.target_id.as_str());
                } else if b == *key && a.target_id != key.target_id {
                    neighbor_targets.insert(a.target_id.as_str());
                }
            }
            if neighbor_targets.is_empty() {
                continue;
            }
            let per_neighbor = neighbor_pool / (neighbor_targets.len() as u32);
            if per_neighbor > 0 {
                for neighbor_target in neighbor_targets {
                    let n_entry = target_weights.entry(neighbor_target).or_insert(0);
                    *n_entry = n_entry.saturating_add(per_neighbor);
                }
            } else {
                for neighbor_target in neighbor_targets.into_iter().take(neighbor_pool as usize) {
                    let n_entry = target_weights.entry(neighbor_target).or_insert(0);
                    *n_entry = n_entry.saturating_add(1);
                }
            }
        }

        target_weights
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_seed(mode_u64: u64, pick_u64: u64) -> [u8; 32] {
        let mut seed = [0u8; 32];
        seed[..8].copy_from_slice(&mode_u64.to_le_bytes());
        seed[8..16].copy_from_slice(&pick_u64.to_le_bytes());
        seed
    }

    #[test]
    fn weak_clue_constructor_rejects_empty_tag_and_out_of_range_weight() -> Result<(), ClouseauError>
    {
        assert!(WeakClue::new("", 1_000, 500).is_err());
        assert!(WeakClue::new("   ", 1_000, 500).is_err());
        assert!(WeakClue::new("latency_jitter", 1_000, MAX_CLUE_RISK_BPS + 1).is_err());

        let ok = WeakClue::new("latency_jitter", 1_000, MAX_CLUE_RISK_BPS)?;
        assert_eq!(ok.weight_bps, MAX_CLUE_RISK_BPS);
        Ok(())
    }

    #[test]
    fn bounded_window_rejects_zero_capacity_and_enforces_fifo_bound() -> Result<(), ClouseauError> {
        assert!(BoundedClueWindow::new(0).is_err());

        let mut window = BoundedClueWindow::new(3)?;
        assert_eq!(window.max_capacity(), 3);
        assert!(window.is_empty());

        for i in 0..25u64 {
            let clue = WeakClue::new(format!("clue-{i}"), 1_000 + i, 200)?;
            window.push(clue);
            assert!(window.len() <= window.max_capacity());
        }

        assert_eq!(window.len(), 3);
        let tags: Vec<&str> = window
            .clues()
            .iter()
            .map(|c| c.source_tag.as_str())
            .collect();
        assert_eq!(tags, vec!["clue-22", "clue-23", "clue-24"]);
        Ok(())
    }

    #[test]
    fn lean_invariants_capped_score_monotone_promotion_and_safety_ceiling()
    -> Result<(), ClouseauError> {
        let mut window = BoundedClueWindow::new(8)?;
        let mut prev_score = window.capped_risk_score();
        assert_eq!(prev_score, 0);

        for i in 0..8u64 {
            window.push(WeakClue::new(format!("drift-{i}"), 10_000 + i, 2_500)?);
            let score = window.capped_risk_score();
            assert!(score >= prev_score);
            assert!(score <= MAX_CLUE_RISK_BPS);
            prev_score = score;
        }
        assert_eq!(window.capped_risk_score(), MAX_CLUE_RISK_BPS);

        // Zero threshold never promotes.
        assert_eq!(
            window.clue_correlation_verdict(0),
            ClouseauVerdict::NothingToSeeHere
        );

        // Positive threshold promotes to SuspiciousEyebrowRaise, NEVER BrassWhistleAndon.
        for thresh in [1u16, 2_500, 6_000, MAX_CLUE_RISK_BPS] {
            let v = window.clue_correlation_verdict(thresh);
            assert_eq!(v, ClouseauVerdict::SuspiciousEyebrowRaise);
            assert_ne!(v, ClouseauVerdict::BrassWhistleAndon);
        }

        // correlate_with_literal: promotes NothingToSeeHere -> SuspiciousEyebrowRaise,
        // never escalates to BrassWhistleAndon without literal Andon, and never downgrades.
        assert_eq!(
            correlate_with_literal(ClouseauVerdict::NothingToSeeHere, &window, 5_000),
            ClouseauVerdict::SuspiciousEyebrowRaise
        );
        assert_eq!(
            correlate_with_literal(ClouseauVerdict::SuspiciousEyebrowRaise, &window, 5_000),
            ClouseauVerdict::SuspiciousEyebrowRaise
        );
        assert_eq!(
            correlate_with_literal(ClouseauVerdict::BrassWhistleAndon, &window, 5_000),
            ClouseauVerdict::BrassWhistleAndon
        );

        // Empty window must never downgrade a literal verdict.
        let empty = BoundedClueWindow::new(4)?;
        assert_eq!(
            correlate_with_literal(ClouseauVerdict::NothingToSeeHere, &empty, 5_000),
            ClouseauVerdict::NothingToSeeHere
        );
        assert_eq!(
            correlate_with_literal(ClouseauVerdict::SuspiciousEyebrowRaise, &empty, 5_000),
            ClouseauVerdict::SuspiciousEyebrowRaise
        );
        assert_eq!(
            correlate_with_literal(ClouseauVerdict::BrassWhistleAndon, &empty, 5_000),
            ClouseauVerdict::BrassWhistleAndon
        );
        Ok(())
    }

    #[test]
    fn graph_enforces_max_nodes_lru_and_max_edges_fifo() -> Result<(), ClouseauError> {
        let mut graph = BoundedClueGraph::new(ClueGraphConfig {
            max_nodes: 2,
            max_edges: 2,
            window_capacity_per_node: 4,
            ttl_ms: 60_000,
            per_actor_heat_cap_bps: 5_000,
            promotion_threshold_bps: 3_000,
        })?;

        let k1 = ClueEntityKey::new("t1", "svc-a", "actor-1")?;
        let k2 = ClueEntityKey::new("t1", "svc-b", "actor-2")?;
        let k3 = ClueEntityKey::new("t1", "svc-c", "actor-3")?;
        let k4 = ClueEntityKey::new("t1", "svc-d", "actor-4")?;

        graph.ingest_clue(
            k1.clone(),
            WeakClue::new("c1", 1_000, 1_000)?,
            Some(k2.clone()),
        )?;
        graph.ingest_clue(
            k2.clone(),
            WeakClue::new("c2", 1_100, 1_000)?,
            Some(k3.clone()),
        )?;
        assert_eq!(graph.node_count(), 2);
        assert_eq!(graph.edge_count(), 2);

        // Touch k1 so k2 becomes LRU.
        graph.ingest_clue(
            k1.clone(),
            WeakClue::new("c3", 1_200, 500)?,
            Some(k4.clone()),
        )?;
        assert_eq!(graph.node_count(), 2);
        assert_eq!(graph.edge_count(), 2);

        // Inserting k3 must evict k2 (LRU) while keeping k1.
        graph.ingest_clue(k3.clone(), WeakClue::new("c4", 1_300, 1_000)?, None)?;
        assert_eq!(graph.node_count(), 2);
        assert!(graph.node_window(&k1).is_some());
        assert!(graph.node_window(&k2).is_none());
        assert!(graph.node_window(&k3).is_some());
        Ok(())
    }

    #[test]
    fn graph_ttl_pruning_evicts_stale_clues_nodes_and_edges() -> Result<(), ClouseauError> {
        let mut graph = BoundedClueGraph::new(ClueGraphConfig {
            max_nodes: 16,
            max_edges: 16,
            window_capacity_per_node: 4,
            ttl_ms: 5_000,
            per_actor_heat_cap_bps: 5_000,
            promotion_threshold_bps: 3_000,
        })?;

        let stale = ClueEntityKey::new("t1", "svc-stale", "actor-a")?;
        let fresh = ClueEntityKey::new("t1", "svc-fresh", "actor-b")?;

        graph.ingest_clue(
            stale.clone(),
            WeakClue::new("old-clue", 10_000, 2_000)?,
            Some(fresh.clone()),
        )?;
        graph.ingest_clue(
            fresh.clone(),
            WeakClue::new("recent-clue", 14_000, 2_000)?,
            None,
        )?;

        // At t = 16_000 with ttl_ms = 5_000: stale (age 6_000) expires, fresh (age 2_000) stays.
        let report = graph.prune_expired(16_000);
        assert_eq!(report.nodes_evicted, 1);
        assert_eq!(report.edges_evicted, 1);
        assert_eq!(report.clues_evicted, 1);
        assert!(graph.node_window(&stale).is_none());
        assert!(graph.node_window(&fresh).is_some());
        assert_eq!(graph.node_count(), 1);
        assert_eq!(graph.edge_count(), 0);
        Ok(())
    }

    #[test]
    fn per_actor_heat_cap_prevents_decoy_flooding_hijack() -> Result<(), ClouseauError> {
        let mut graph = BoundedClueGraph::new(ClueGraphConfig {
            max_nodes: 64,
            max_edges: 64,
            window_capacity_per_node: 8,
            ttl_ms: 60_000,
            per_actor_heat_cap_bps: 2_000,
            promotion_threshold_bps: 4_000,
        })?;

        // Attacker floods 20 decoy targets with high-weight clues under one actor.
        for i in 0..20usize {
            let decoy = ClueEntityKey::new("t1", format!("decoy-{i}"), "attacker-actor")?;
            let snap = graph.ingest_clue(
                decoy,
                WeakClue::new("decoy-noise", 10_000 + i as u64, 5_000)?,
                None,
            )?;
            assert!(snap.actor_effective_heat_bps <= 2_000);
            if i >= 1 {
                assert!(snap.actor_heat_capped);
            }
        }

        // Quiet victim actor has a single real clue of 2_000 bps.
        let real = ClueEntityKey::new("t1", "real-target", "quiet-actor")?;
        graph.ingest_clue(real, WeakClue::new("real-drift", 10_100, 2_000)?, None)?;

        assert_eq!(graph.effective_actor_heat_bps("attacker-actor"), 2_000);
        assert_eq!(graph.effective_actor_heat_bps("quiet-actor"), 2_000);

        let attacker_total_weight: u32 = (0..20usize)
            .map(|i| graph.effective_target_heat_bps(&format!("decoy-{i}")))
            .sum();
        let real_weight = graph.effective_target_heat_bps("real-target");

        // Attacker's combined weight across all 20 decoys cannot exceed its 2_000 bps cap.
        assert!(attacker_total_weight <= 2_000);
        assert_eq!(real_weight, 2_000);
        Ok(())
    }

    #[test]
    fn hybrid_chaos_walk_enforces_70_percent_pure_chaos_floor_and_follows_breadcrumbs()
    -> Result<(), ClouseauError> {
        let mut graph = BoundedClueGraph::with_default_config();
        let hot = ClueEntityKey::new("t1", "hot-svc", "actor-1")?;
        let neighbor = ClueEntityKey::new("t1", "neighbor-svc", "actor-2")?;
        graph.ingest_clue(
            hot,
            WeakClue::new("salami-clue", 50_000, 4_000)?,
            Some(neighbor),
        )?;

        let all_targets = vec![
            "cold-0".to_string(),
            "cold-1".to_string(),
            "hot-svc".to_string(),
            "neighbor-svc".to_string(),
        ];

        // Even if caller passes 0 bps chaos floor, MIN_UNGUIDED_CHAOS_FLOOR_BPS (7_000) is enforced.
        let mut pure_chaos_count = 0usize;
        let mut follow_up_count = 0usize;
        let mut neighbor_hits = 0usize;
        let mut hot_hits = 0usize;

        for ticket in 0..10_000u64 {
            let seed = make_seed(ticket, ticket.wrapping_mul(2_654_435_761));
            let sel = graph
                .select_hybrid_chaos_target(seed, &all_targets, 0)
                .ok_or_else(|| {
                    ClouseauError::InvalidInput("expected non-empty selection".to_string())
                })?;
            assert_eq!(sel.effective_chaos_floor_bps, MIN_UNGUIDED_CHAOS_FLOOR_BPS);
            match sel.mode {
                HybridWalkMode::PureChaos => pure_chaos_count += 1,
                HybridWalkMode::BreadcrumbFollowUp => {
                    follow_up_count += 1;
                    assert!(sel.selected_weight_bps > 0);
                    assert!(
                        sel.target_id == "hot-svc" || sel.target_id == "neighbor-svc",
                        "follow-up must only target hot nodes or their causal neighbors"
                    );
                    if sel.target_id == "hot-svc" {
                        hot_hits += 1;
                    } else if sel.target_id == "neighbor-svc" {
                        neighbor_hits += 1;
                    }
                }
            }
        }

        assert_eq!(pure_chaos_count, 7_000);
        assert_eq!(follow_up_count, 3_000);
        assert!(hot_hits > 0);
        assert!(neighbor_hits > 0);

        // Fallback to PureChaos when no hot targets match all_targets.
        let cold_only = vec!["cold-0".to_string(), "cold-1".to_string()];
        let fallback = graph
            .select_hybrid_chaos_target(make_seed(9_999, 1), &cold_only, 0)
            .ok_or_else(|| ClouseauError::InvalidInput("expected fallback".to_string()))?;
        assert_eq!(fallback.mode, HybridWalkMode::PureChaos);

        // Empty target pool returns None.
        assert!(
            graph
                .select_hybrid_chaos_target(make_seed(0, 0), &[], 8_000)
                .is_none()
        );
        Ok(())
    }

    #[test]
    fn config_and_entity_key_validation_rejects_invalid_inputs() -> Result<(), ClouseauError> {
        assert!(
            BoundedClueGraph::new(ClueGraphConfig {
                max_nodes: 0,
                ..ClueGraphConfig::default()
            })
            .is_err()
        );
        assert!(
            BoundedClueGraph::new(ClueGraphConfig {
                window_capacity_per_node: 0,
                ..ClueGraphConfig::default()
            })
            .is_err()
        );
        assert!(
            BoundedClueGraph::new(ClueGraphConfig {
                ttl_ms: 0,
                ..ClueGraphConfig::default()
            })
            .is_err()
        );
        assert!(
            BoundedClueGraph::new(ClueGraphConfig {
                per_actor_heat_cap_bps: MAX_CLUE_RISK_BPS + 1,
                ..ClueGraphConfig::default()
            })
            .is_err()
        );
        assert!(
            BoundedClueGraph::new(ClueGraphConfig {
                promotion_threshold_bps: MAX_CLUE_RISK_BPS + 1,
                ..ClueGraphConfig::default()
            })
            .is_err()
        );

        assert!(ClueEntityKey::new("", "svc", "actor").is_err());
        assert!(ClueEntityKey::new("tenant", "  ", "actor").is_err());
        assert!(ClueEntityKey::new("tenant", "svc", "").is_err());

        let mut window = BoundedClueWindow::new(2)?;
        window.push_many([
            WeakClue::new("a", 1, 1_000)?,
            WeakClue::new("b", 2, 2_000)?,
            WeakClue::new("c", 3, 3_000)?,
        ]);
        assert_eq!(window.len(), 2);
        assert_eq!(window.capped_risk_score(), 5_000);
        Ok(())
    }
}
