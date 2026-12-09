/-
  ClouseauKernel.ClueCorrelation
  ==============================
  Formalizes the Phase 2 Bounded Clue-Correlation Engine (`docs/ROADMAP_v1.0.md`):
  1. Strict bounded-memory sliding window (`clues.length ≤ maxCapacity`) immune to
     unbounded state exhaustion across arbitrarily many ingested weak clues.
  2. Monotone cumulative risk score aggregation (capped at `10_000` bps) and
     monotone promotion from `nothingToSeeHere` to `suspiciousEyebrowRaise`.
  3. Safety ceiling: weak correlated clues alone can NEVER exceed
     `suspiciousEyebrowRaise` (can never trigger an S0/S1 `brassWhistleAndon`)
     without a literal hard discrepancy, and can NEVER downgrade a literal verdict.
-/

import ClouseauKernel.Verdict

namespace ClouseauKernel

/-- Maximum clue risk score in basis points (`10_000` bps = 100.00%). -/
def MAX_CLUE_RISK_BPS : Nat := 10000

/-- A weak, temporally separated clue observed across inspection surfaces. -/
structure WeakClue where
  sourceTag : String
  epochMs : Nat
  weightBps : Nat
  weight_le_max : weightBps ≤ MAX_CLUE_RISK_BPS
  deriving Repr, DecidableEq

/-- Strict bounded-memory sliding window of correlated weak clues. -/
structure BoundedClueWindow where
  maxCapacity : Nat
  cap_pos : 0 < maxCapacity
  clues : List WeakClue
  bounded : clues.length ≤ maxCapacity
  deriving Repr, DecidableEq

/-- Constructs an empty bounded clue window with capacity `maxCapacity > 0`. -/
def BoundedClueWindow.empty (maxCapacity : Nat) (hpos : 0 < maxCapacity) : BoundedClueWindow :=
  { maxCapacity := maxCapacity
    cap_pos := hpos
    clues := []
    bounded := Nat.zero_le maxCapacity }

/-- Appends a weak clue into the bounded FIFO window, evicting the oldest clue when at capacity. -/
def BoundedClueWindow.push (w : BoundedClueWindow) (c : WeakClue) : BoundedClueWindow :=
  if hlt : w.clues.length < w.maxCapacity then
    { maxCapacity := w.maxCapacity
      cap_pos := w.cap_pos
      clues := w.clues ++ [c]
      bounded := by
        simp only [List.length_append, List.length_singleton]
        omega }
  else
    { maxCapacity := w.maxCapacity
      cap_pos := w.cap_pos
      clues := w.clues.tail ++ [c]
      bounded := by
        simp only [List.length_append, List.length_singleton, List.length_tail]
        have hbd := w.bounded
        have hpos := w.cap_pos
        omega }

/-- Ingests a batch of weak clues sequentially into a bounded window. -/
def BoundedClueWindow.pushMany (w : BoundedClueWindow) (batch : List WeakClue) :
    BoundedClueWindow :=
  batch.foldl BoundedClueWindow.push w

/-- Raw cumulative risk sum over a list of weak clues. -/
def rawRiskSum : List WeakClue → Nat
  | [] => 0
  | c :: cs => c.weightBps + rawRiskSum cs

/-- Capped cumulative risk score (`0..=10_000` bps). -/
def cappedRiskScore (clues : List WeakClue) : Nat :=
  min MAX_CLUE_RISK_BPS (rawRiskSum clues)

/-- Verdict promoted from a cumulative clue risk score against a positive threshold. -/
def clueVerdictOfScore (scoreBps promotionThresholdBps : Nat) : ClouseauVerdict :=
  if 0 < promotionThresholdBps ∧ scoreBps ≥ promotionThresholdBps then
    .suspiciousEyebrowRaise
  else
    .nothingToSeeHere

/-- Verdict promoted from a bounded clue window. -/
def clueCorrelationVerdict (w : BoundedClueWindow) (promotionThresholdBps : Nat) :
    ClouseauVerdict :=
  clueVerdictOfScore (cappedRiskScore w.clues) promotionThresholdBps

/-- Combined verdict pairing deterministic literal discrepancies with bounded clue correlation. -/
def correlateWithLiteral (literalDiscrepancies : List DiscrepancyKind)
    (w : BoundedClueWindow) (promotionThresholdBps : Nat) : ClouseauVerdict :=
  verdictJoin (verdictOfDiscrepancies literalDiscrepancies)
    (clueCorrelationVerdict w promotionThresholdBps)

-- ============================================================================
-- 1. Bounded Window Capacity Invariants
-- ============================================================================

theorem window_empty_length (cap : Nat) (hpos : 0 < cap) :
    (BoundedClueWindow.empty cap hpos).clues.length = 0 :=
  rfl

theorem window_push_preserves_capacity (w : BoundedClueWindow) (c : WeakClue) :
    (w.push c).maxCapacity = w.maxCapacity := by
  unfold BoundedClueWindow.push
  split <;> rfl

theorem window_push_preserves_bound (w : BoundedClueWindow) (c : WeakClue) :
    (w.push c).clues.length ≤ w.maxCapacity := by
  rw [← window_push_preserves_capacity w c]
  exact (w.push c).bounded

theorem window_pushMany_preserves_capacity (w : BoundedClueWindow) (batch : List WeakClue) :
    (w.pushMany batch).maxCapacity = w.maxCapacity := by
  unfold BoundedClueWindow.pushMany
  induction batch generalizing w with
  | nil => rfl
  | cons c rest ih =>
    simp only [List.foldl_cons]
    rw [ih (w.push c), window_push_preserves_capacity]

/-- Strict bounded-memory invariant: ingesting arbitrarily many clues never exceeds `maxCapacity`. -/
theorem window_pushMany_preserves_bound (w : BoundedClueWindow) (batch : List WeakClue) :
    (w.pushMany batch).clues.length ≤ w.maxCapacity := by
  rw [← window_pushMany_preserves_capacity w batch]
  exact (w.pushMany batch).bounded

-- ============================================================================
-- 2. Monotone Cumulative Risk Score Promotion
-- ============================================================================

theorem rawRiskSum_append (cs1 cs2 : List WeakClue) :
    rawRiskSum (cs1 ++ cs2) = rawRiskSum cs1 + rawRiskSum cs2 := by
  induction cs1 with
  | nil => simp [rawRiskSum]
  | cons c rest ih =>
    simp only [List.cons_append, rawRiskSum, ih]
    omega

theorem rawRiskSum_monotone_append (cs : List WeakClue) (c : WeakClue) :
    rawRiskSum cs ≤ rawRiskSum (cs ++ [c]) := by
  rw [rawRiskSum_append]
  omega

theorem cappedRiskScore_le_max (clues : List WeakClue) :
    cappedRiskScore clues ≤ MAX_CLUE_RISK_BPS :=
  Nat.min_le_left _ _

theorem cappedRiskScore_monotone_append (cs : List WeakClue) (c : WeakClue) :
    cappedRiskScore cs ≤ cappedRiskScore (cs ++ [c]) := by
  unfold cappedRiskScore
  have hle := rawRiskSum_monotone_append cs c
  omega

/-- Monotone risk promotion: higher cumulative clue risk score never lowers the promoted verdict. -/
theorem clueVerdictOfScore_monotone {s1 s2 thresh : Nat} (hle : s1 ≤ s2) :
    verdictLe (clueVerdictOfScore s1 thresh) (clueVerdictOfScore s2 thresh) := by
  unfold clueVerdictOfScore
  by_cases h1 : 0 < thresh ∧ s1 ≥ thresh
  · have h2 : 0 < thresh ∧ s2 ≥ thresh := ⟨h1.1, by omega⟩
    rw [if_pos h1, if_pos h2]
    exact verdictLe_refl _
  · by_cases h2 : 0 < thresh ∧ s2 ≥ thresh
    · rw [if_neg h1, if_pos h2]
      simp [verdictLe, ClouseauVerdict.rank]
    · rw [if_neg h1, if_neg h2]
      exact verdictLe_refl _

-- ============================================================================
-- 3. Weak-Clue Safety Ceiling & Literal Non-Downgrade
-- ============================================================================

/-- Weak clues alone can NEVER exceed `suspiciousEyebrowRaise`. -/
theorem weak_clues_le_suspicious_eyebrow (w : BoundedClueWindow) (thresh : Nat) :
    verdictLe (clueCorrelationVerdict w thresh) .suspiciousEyebrowRaise := by
  unfold clueCorrelationVerdict clueVerdictOfScore
  split <;> simp [verdictLe, ClouseauVerdict.rank]

/-- Weak clues alone can NEVER trigger a `brassWhistleAndon`. -/
theorem weak_clues_never_brass_whistle (w : BoundedClueWindow) (thresh : Nat) :
    clueCorrelationVerdict w thresh ≠ .brassWhistleAndon := by
  unfold clueCorrelationVerdict clueVerdictOfScore
  split <;> simp

/-- Without a literal hard discrepancy (`literalDiscrepancies = []`), correlated weak clues
    can NEVER escalate to `brassWhistleAndon`. -/
theorem weak_clues_without_literal_never_andon (w : BoundedClueWindow) (thresh : Nat) :
    correlateWithLiteral [] w thresh ≠ .brassWhistleAndon := by
  unfold correlateWithLiteral
  simp only [verdictOfDiscrepancies, List.isEmpty_nil, ↓reduceIte, verdictJoin_bottom_left]
  exact weak_clues_never_brass_whistle w thresh

/-- Clue correlation can NEVER downgrade a deterministic literal verdict. -/
theorem clue_correlation_never_downgrades_literal
    (ds : List DiscrepancyKind) (w : BoundedClueWindow) (thresh : Nat) :
    verdictLe (verdictOfDiscrepancies ds) (correlateWithLiteral ds w thresh) :=
  verdictJoin_le_left _ _

end ClouseauKernel
