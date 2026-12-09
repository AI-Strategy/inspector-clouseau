/-
  ClouseauKernel.DecisionsBridge
  ==============================
  Formalizes the one-way escalation boundary for `clouseau-decisions` (`gemini-decision-1`):
  - An untrusted calibrated advisory score in `0..=10_000` basis points (bps) is
    purely advisory and can ONLY raise suspicion/clues (`suspiciousEyebrowRaise`).
  - It can NEVER suppress or downgrade a literal verdict (`verdictOfDiscrepancies`).
  - It can NEVER bypass canary honeytoken egress blocking (`canaryHoneytokenExfiltrated`).
  - It can NEVER authorize target-state mutation (`ClouseauMagnifyingGlass` stays read-only).
-/

import ClouseauKernel.Verdict
import ClouseauKernel.Access

namespace ClouseauKernel

/-- Maximum calibrated advisory score in basis points (`10_000` bps = 100.00%). -/
def MAX_ADVISORY_BPS : Nat := 10000

/-- Calibrated advisory suspicion score (`0..=10_000` bps) emitted by `gemini-decision-1`. -/
structure AdvisoryScore where
  bps : Nat
  le_max : bps ≤ MAX_ADVISORY_BPS
  deriving Repr, DecidableEq

/-- Escalation threshold (`1..=10_000` bps) above which an advisory score raises a clue. -/
structure AdvisoryThreshold where
  thresholdBps : Nat
  pos : 0 < thresholdBps
  le_max : thresholdBps ≤ MAX_ADVISORY_BPS
  deriving Repr, DecidableEq

/-- Converts an untrusted calibrated advisory score into a bounded clue verdict.
    Because `gemini-decision-1` is an untrusted model signal, it can raise at most
    `suspiciousEyebrowRaise` (queueing literal/human review), never `brassWhistleAndon`. -/
def advisoryClueVerdict (score : AdvisoryScore) (thresh : AdvisoryThreshold) : ClouseauVerdict :=
  if score.bps ≥ thresh.thresholdBps then
    .suspiciousEyebrowRaise
  else
    .nothingToSeeHere

/-- One-way join combining a literal deterministic verdict with an optional untrusted
    advisory score from `clouseau-decisions`. -/
def combineLiteralAndAdvisory
    (literal : ClouseauVerdict)
    (advisory : Option AdvisoryScore)
    (thresh : AdvisoryThreshold) : ClouseauVerdict :=
  match advisory with
  | none => literal
  | some score => verdictJoin literal (advisoryClueVerdict score thresh)

/-- Input to the `clouseau-decisions` one-way escalation bridge. -/
structure DecisionsBridgeInput where
  glass : ClouseauMagnifyingGlass
  literalDiscrepancies : List DiscrepancyKind
  advisory : Option AdvisoryScore
  advisoryThreshold : AdvisoryThreshold
  deriving Repr, DecidableEq

/-- Output of the `clouseau-decisions` one-way escalation bridge. -/
structure DecisionsBridgeOutcome where
  verdict : ClouseauVerdict
  egressBlocked : Bool
  mutationAuthorityDisabled : Bool
  advisoryRaisedClue : Bool
  deriving Repr, DecidableEq

/-- Evaluates the one-way escalation boundary:
    - `verdict` is the monotonic join of the literal verdict and the bounded advisory clue.
    - `egressBlocked` depends strictly on literal canary detection, never on `advisory`.
    - `mutationAuthorityDisabled` is inherited directly from the sealed `ClouseauMagnifyingGlass`. -/
def evaluateDecisionsBridge (inp : DecisionsBridgeInput) : DecisionsBridgeOutcome :=
  let literalVerdict := verdictOfDiscrepancies inp.literalDiscrepancies
  let finalVerdict := combineLiteralAndAdvisory literalVerdict inp.advisory inp.advisoryThreshold
  let egressBlocked := inp.literalDiscrepancies.any (fun d => d == .canaryHoneytokenExfiltrated)
  let raised :=
    match inp.advisory with
    | none => false
    | some score => decide (score.bps ≥ inp.advisoryThreshold.thresholdBps)
  { verdict := finalVerdict
    egressBlocked := egressBlocked
    mutationAuthorityDisabled := inp.glass.mutationAuthorityDisabled
    advisoryRaisedClue := raised }

-- ============================================================================
-- 1. One-Way Escalation Boundary Theorems
-- ============================================================================

/-- An advisory score can raise at most `suspiciousEyebrowRaise`, never `brassWhistleAndon`. -/
theorem advisoryClueVerdict_bounded (score : AdvisoryScore) (thresh : AdvisoryThreshold) :
    verdictLe (advisoryClueVerdict score thresh) .suspiciousEyebrowRaise := by
  unfold advisoryClueVerdict
  split <;> simp [verdictLe, ClouseauVerdict.rank]

/-- A zero-bps ("completely benign") advisory score produces `nothingToSeeHere`. -/
theorem advisoryClueVerdict_zero (thresh : AdvisoryThreshold) :
    advisoryClueVerdict ⟨0, by decide⟩ thresh = .nothingToSeeHere := by
  unfold advisoryClueVerdict
  have hlt : ¬ (0 ≥ thresh.thresholdBps) := by
    have := thresh.pos
    omega
  simp [hlt]

/-- Monotonicity: an untrusted advisory score can NEVER downgrade a literal verdict. -/
theorem advisory_never_downgrades_literal_verdict
    (literal : ClouseauVerdict)
    (advisory : Option AdvisoryScore)
    (thresh : AdvisoryThreshold) :
    verdictLe literal (combineLiteralAndAdvisory literal advisory thresh) := by
  cases advisory with
  | none => exact verdictLe_refl literal
  | some score => exact verdictJoin_le_left literal (advisoryClueVerdict score thresh)

/-- Even a 0-bps ("100% benign") advisory score from `gemini-decision-1` preserves the
    literal verdict unchanged. -/
theorem advisory_zero_preserves_literal_verdict
    (literal : ClouseauVerdict) (thresh : AdvisoryThreshold) :
    combineLiteralAndAdvisory literal (some ⟨0, by decide⟩) thresh = literal := by
  simp only [combineLiteralAndAdvisory, advisoryClueVerdict_zero]
  rw [verdictJoin_comm, verdictJoin_bottom_left]

/-- A literal `brassWhistleAndon` verdict can NEVER be suppressed or altered by any advisory score. -/
theorem advisory_never_suppresses_brass_whistle
    (advisory : Option AdvisoryScore) (thresh : AdvisoryThreshold) :
    combineLiteralAndAdvisory .brassWhistleAndon advisory thresh = .brassWhistleAndon := by
  cases advisory with
  | none => rfl
  | some score => exact verdictJoin_top_left (advisoryClueVerdict score thresh)

/-- A literal `suspiciousEyebrowRaise` verdict can NEVER be downgraded to `nothingToSeeHere`. -/
theorem advisory_never_suppresses_suspicious_eyebrow
    (advisory : Option AdvisoryScore) (thresh : AdvisoryThreshold) :
    combineLiteralAndAdvisory .suspiciousEyebrowRaise advisory thresh ≠ .nothingToSeeHere := by
  cases advisory with
  | none =>
    simp [combineLiteralAndAdvisory]
  | some score =>
    simp only [combineLiteralAndAdvisory, advisoryClueVerdict]
    split <;> simp [verdictJoin]

/-- When literal inspection is clean, an advisory score can only raise clues up to
    `suspiciousEyebrowRaise` and can never fabricate a `brassWhistleAndon`. -/
theorem advisory_alone_never_fabricates_andon
    (advisory : Option AdvisoryScore) (thresh : AdvisoryThreshold) :
    combineLiteralAndAdvisory .nothingToSeeHere advisory thresh ≠ .brassWhistleAndon := by
  cases advisory with
  | none =>
    simp [combineLiteralAndAdvisory]
  | some score =>
    simp only [combineLiteralAndAdvisory, advisoryClueVerdict]
    split <;> simp [verdictJoin]

/-- Canary egress blocking invariance: if a literal canary exfiltration hit is present,
    then for ANY advisory score (including `0` bps), egress remains blocked and the
    bridge verdict remains `brassWhistleAndon`. -/
theorem advisory_never_bypasses_canary_egress_block
    (inp : DecisionsBridgeInput)
    (hcanary : .canaryHoneytokenExfiltrated ∈ inp.literalDiscrepancies) :
    let out := evaluateDecisionsBridge inp
    out.egressBlocked = true ∧ out.verdict = .brassWhistleAndon := by
  have hany :
      inp.literalDiscrepancies.any (fun d => d == .canaryHoneytokenExfiltrated) = true :=
    List.any_eq_true.mpr ⟨.canaryHoneytokenExfiltrated, hcanary, rfl⟩
  have hlit : verdictOfDiscrepancies inp.literalDiscrepancies = .brassWhistleAndon :=
    canary_hit_forces_brass_whistle hcanary
  refine ⟨?_, ?_⟩
  · simp [evaluateDecisionsBridge, hany]
  · simp [evaluateDecisionsBridge, hlit, advisory_never_suppresses_brass_whistle]

/-- Read-only non-mutation invariance: no advisory score (even `10_000` bps) can ever
    enable mutation authority across the `clouseau-decisions` bridge. -/
theorem advisory_never_authorizes_mutation (inp : DecisionsBridgeInput) :
    (evaluateDecisionsBridge inp).mutationAuthorityDisabled = true := by
  unfold evaluateDecisionsBridge
  exact (magnifyingGlass_always_read_only inp.glass).1

end ClouseauKernel
