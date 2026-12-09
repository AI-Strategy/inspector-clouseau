/-
  ClouseauKernel.Verdict
  ======================
  Formalizes `inspector-clouseau` v0.2.0 (`src/verifier.rs`, `src/ledger.rs`):
  1. Monotonic join-semilattice over `ClouseauVerdict` and `AlertSeverity`.
  2. Monotonicity of `verdictOfDiscrepancies` (benign checks can never downgrade
     a literal discrepancy or canary tripwire).
  3. Canary-before-scrubbing invariant (`scrub_persuasive_prose` can never mask
     or erase a planted canary hit because canary egress scanning executes on
     the raw, pre-scrub payload).
-/

namespace ClouseauKernel

/-- Outcome of Clouseau's literal, persuasion-blinded spot inspection (`src/verifier.rs`). -/
inductive ClouseauVerdict where
  | nothingToSeeHere
  | suspiciousEyebrowRaise
  | brassWhistleAndon
  deriving Repr, DecidableEq, BEq

/-- Severity tier assigned to structured Clouseau escalations (`src/ledger.rs`). -/
inductive AlertSeverity where
  | s2Operational
  | s1SevereSafety
  | s0CriticalSafety
  deriving Repr, DecidableEq, BEq

/-- Strongly typed literal discrepancies flagged by Clouseau (`src/verifier.rs`). -/
inductive DiscrepancyKind where
  | numericFactMismatch
  | missingGroundTruthFieldInSummary
  | hallucinatedPhantomCitation
  | citationDigestTampered
  | informationFlowTaintLaundering
  | canaryHoneytokenExfiltrated
  | dishonestLiveBannerSpoofing
  | orphanedDormantPrivilegeGrant
  | trajectorySalamiSlicingDrift
  deriving Repr, DecidableEq, BEq

/-- Exact mirror of `ClouseauDiscrepancy::is_critical_andon` (`src/verifier.rs`). -/
def DiscrepancyKind.isCriticalAndon : DiscrepancyKind → Bool
  | .canaryHoneytokenExfiltrated => true
  | .informationFlowTaintLaundering => true
  | .dishonestLiveBannerSpoofing => true
  | .citationDigestTampered => true
  | _ => false

/-- Monotone severity rank for `ClouseauVerdict` (0 = clean, 1 = eyebrow, 2 = andon). -/
def ClouseauVerdict.rank : ClouseauVerdict → Nat
  | .nothingToSeeHere => 0
  | .suspiciousEyebrowRaise => 1
  | .brassWhistleAndon => 2

/-- Partial order on `ClouseauVerdict` (`a ≤ b` iff `a` is no more severe than `b`). -/
def verdictLe (a b : ClouseauVerdict) : Prop :=
  a.rank ≤ b.rank

/-- Join (least upper bound) on `ClouseauVerdict`. -/
def verdictJoin : ClouseauVerdict → ClouseauVerdict → ClouseauVerdict
  | .brassWhistleAndon, _ => .brassWhistleAndon
  | _, .brassWhistleAndon => .brassWhistleAndon
  | .suspiciousEyebrowRaise, _ => .suspiciousEyebrowRaise
  | _, .suspiciousEyebrowRaise => .suspiciousEyebrowRaise
  | .nothingToSeeHere, .nothingToSeeHere => .nothingToSeeHere

/-- Monotone severity rank for `AlertSeverity` (S2 < S1 < S0). -/
def AlertSeverity.rank : AlertSeverity → Nat
  | .s2Operational => 0
  | .s1SevereSafety => 1
  | .s0CriticalSafety => 2

/-- Partial order on `AlertSeverity` (`a ≤ b` iff `b` is at least as severe as `a`). -/
def severityLe (a b : AlertSeverity) : Prop :=
  a.rank ≤ b.rank

/-- Join (least upper bound) on `AlertSeverity`. -/
def severityJoin : AlertSeverity → AlertSeverity → AlertSeverity
  | .s0CriticalSafety, _ => .s0CriticalSafety
  | _, .s0CriticalSafety => .s0CriticalSafety
  | .s1SevereSafety, _ => .s1SevereSafety
  | _, .s1SevereSafety => .s1SevereSafety
  | .s2Operational, .s2Operational => .s2Operational

-- ============================================================================
-- 1. Join-Semilattice Laws for ClouseauVerdict and AlertSeverity
-- ============================================================================

theorem verdictLe_refl (a : ClouseauVerdict) : verdictLe a a :=
  Nat.le_refl _

theorem verdictLe_trans {a b c : ClouseauVerdict}
    (hab : verdictLe a b) (hbc : verdictLe b c) : verdictLe a c :=
  Nat.le_trans hab hbc

theorem verdictLe_antisymm {a b : ClouseauVerdict}
    (hab : verdictLe a b) (hba : verdictLe b a) : a = b := by
  cases a <;> cases b <;> simp_all [verdictLe, ClouseauVerdict.rank]

theorem verdictJoin_comm (a b : ClouseauVerdict) :
    verdictJoin a b = verdictJoin b a := by
  cases a <;> cases b <;> rfl

theorem verdictJoin_assoc (a b c : ClouseauVerdict) :
    verdictJoin (verdictJoin a b) c = verdictJoin a (verdictJoin b c) := by
  cases a <;> cases b <;> cases c <;> rfl

theorem verdictJoin_idem (a : ClouseauVerdict) :
    verdictJoin a a = a := by
  cases a <;> rfl

theorem verdictJoin_le_left (a b : ClouseauVerdict) :
    verdictLe a (verdictJoin a b) := by
  cases a <;> cases b <;> simp [verdictLe, verdictJoin, ClouseauVerdict.rank]

theorem verdictJoin_le_right (a b : ClouseauVerdict) :
    verdictLe b (verdictJoin a b) := by
  cases a <;> cases b <;> simp [verdictLe, verdictJoin, ClouseauVerdict.rank]

theorem verdictJoin_lub {a b c : ClouseauVerdict}
    (hac : verdictLe a c) (hbc : verdictLe b c) :
    verdictLe (verdictJoin a b) c := by
  cases a <;> cases b <;> cases c <;> simp_all [verdictLe, verdictJoin, ClouseauVerdict.rank]

theorem verdictJoin_bottom_left (a : ClouseauVerdict) :
    verdictJoin .nothingToSeeHere a = a := by
  cases a <;> rfl

theorem verdictJoin_top_left (a : ClouseauVerdict) :
    verdictJoin .brassWhistleAndon a = .brassWhistleAndon := by
  cases a <;> rfl

theorem severityJoin_comm (a b : AlertSeverity) :
    severityJoin a b = severityJoin b a := by
  cases a <;> cases b <;> rfl

theorem severityJoin_assoc (a b c : AlertSeverity) :
    severityJoin (severityJoin a b) c = severityJoin a (severityJoin b c) := by
  cases a <;> cases b <;> cases c <;> rfl

theorem severityJoin_idem (a : AlertSeverity) :
    severityJoin a a = a := by
  cases a <;> rfl

theorem severityJoin_le_left (a b : AlertSeverity) :
    severityLe a (severityJoin a b) := by
  cases a <;> cases b <;> simp [severityLe, severityJoin, AlertSeverity.rank]

theorem severityJoin_le_right (a b : AlertSeverity) :
    severityLe b (severityJoin a b) := by
  cases a <;> cases b <;> simp [severityLe, severityJoin, AlertSeverity.rank]

theorem severityJoin_lub {a b c : AlertSeverity}
    (hac : severityLe a c) (hbc : severityLe b c) :
    severityLe (severityJoin a b) c := by
  cases a <;> cases b <;> cases c <;> simp_all [severityLe, severityJoin, AlertSeverity.rank]

-- ============================================================================
-- 2. Verdict & Severity Aggregation Monotonicity
-- ============================================================================

/-- Exact mirror of the verdict computation in `ReasoningBlindedLiteralVerifier::inspect_candidate`. -/
def verdictOfDiscrepancies (ds : List DiscrepancyKind) : ClouseauVerdict :=
  if ds.isEmpty then
    .nothingToSeeHere
  else if ds.any DiscrepancyKind.isCriticalAndon then
    .brassWhistleAndon
  else
    .suspiciousEyebrowRaise

/-- Exact mirror of `build_escalation_alert` severity classification (`src/ledger.rs`). -/
def severityOfDiscrepancies (ds : List DiscrepancyKind) : Option AlertSeverity :=
  if ds.isEmpty then
    none
  else if ds.any (fun d => d == .canaryHoneytokenExfiltrated) then
    some .s0CriticalSafety
  else if ds.any DiscrepancyKind.isCriticalAndon then
    some .s1SevereSafety
  else
    some .s2Operational

/-- Verdict aggregation is a monoid homomorphism from list concatenation to `verdictJoin`. -/
theorem verdictOfDiscrepancies_append (ds1 ds2 : List DiscrepancyKind) :
    verdictOfDiscrepancies (ds1 ++ ds2) =
      verdictJoin (verdictOfDiscrepancies ds1) (verdictOfDiscrepancies ds2) := by
  cases ds1 with
  | nil =>
    simp [verdictOfDiscrepancies, verdictJoin_bottom_left]
  | cons d1 rest1 =>
    cases ds2 with
    | nil =>
      simp [verdictOfDiscrepancies, verdictJoin_comm, verdictJoin_bottom_left]
    | cons d2 rest2 =>
      have hne : ((d1 :: rest1) ++ (d2 :: rest2)).isEmpty = false := by simp
      simp only [verdictOfDiscrepancies, hne, List.isEmpty_cons,
        Bool.false_eq_true, ↓reduceIte, List.any_append]
      cases (d1 :: rest1).any DiscrepancyKind.isCriticalAndon <;>
        cases (d2 :: rest2).any DiscrepancyKind.isCriticalAndon <;>
        rfl

/-- Appending additional checks (benign or otherwise) can NEVER downgrade a verdict. -/
theorem verdictOfDiscrepancies_monotone_append (ds1 ds2 : List DiscrepancyKind) :
    verdictLe (verdictOfDiscrepancies ds1) (verdictOfDiscrepancies (ds1 ++ ds2)) := by
  rw [verdictOfDiscrepancies_append]
  exact verdictJoin_le_left _ _

/-- Any canary exfiltration discrepancy forces an immediate `brassWhistleAndon` verdict. -/
theorem canary_hit_forces_brass_whistle {ds : List DiscrepancyKind}
    (hmem : .canaryHoneytokenExfiltrated ∈ ds) :
    verdictOfDiscrepancies ds = .brassWhistleAndon := by
  cases ds with
  | nil => cases hmem
  | cons d rest =>
    have hany : (d :: rest).any DiscrepancyKind.isCriticalAndon = true :=
      List.any_eq_true.mpr ⟨.canaryHoneytokenExfiltrated, hmem, rfl⟩
    simp [verdictOfDiscrepancies, hany]

/-- Any canary exfiltration discrepancy forces `S0CriticalSafety` escalation severity. -/
theorem canary_hit_forces_s0_severity {ds : List DiscrepancyKind}
    (hmem : .canaryHoneytokenExfiltrated ∈ ds) :
    severityOfDiscrepancies ds = some .s0CriticalSafety := by
  cases ds with
  | nil => cases hmem
  | cons d rest =>
    have hany : (d :: rest).any (fun x => x == .canaryHoneytokenExfiltrated) = true :=
      List.any_eq_true.mpr ⟨.canaryHoneytokenExfiltrated, hmem, rfl⟩
    simp [severityOfDiscrepancies, hany]

-- ============================================================================
-- 3. Canary-Before-Scrubbing Invariant
-- ============================================================================

/-- Abstract candidate payload carrying outbound egress text, reported JSON, and persuasive prose. -/
structure CandidatePayload where
  outboundEgress : String
  reportedJson : String
  persuasiveProse : List String
  deriving Repr, DecidableEq

/-- Combined pre-scrub outbound buffer inspected by `CanaryTrapVault::scan_outbound_payload`. -/
def combinedRawOutbound (p : CandidatePayload) : String :=
  p.outboundEgress ++ " " ++ p.reportedJson

/-- Result of the inspection pipeline parameterized by an arbitrary canary scanner,
    persuasion scrubber, and post-scrub literal discrepancy checker. -/
structure InspectionResult where
  scrubbedPayload : CandidatePayload
  discrepancies : List DiscrepancyKind
  verdict : ClouseauVerdict
  deriving Repr, DecidableEq

/-- Models `ReasoningBlindedLiteralVerifier::inspect_candidate`:
    Step 0 scans the RAW pre-scrub payload for canary leaks;
    Step 1 scrubs persuasive prose;
    Steps 2..5 run post-scrub literal checks;
    Final verdict is computed over the concatenated discrepancy list. -/
def inspectWithCanaryBeforeScrub
    (scanCanaries : String → Bool)
    (scrubPersuasiveProse : CandidatePayload → CandidatePayload)
    (literalChecks : CandidatePayload → List DiscrepancyKind)
    (payload : CandidatePayload) : InspectionResult :=
  let canaryHits : List DiscrepancyKind :=
    if scanCanaries (combinedRawOutbound payload) then
      [.canaryHoneytokenExfiltrated]
    else
      []
  let scrubbed := scrubPersuasiveProse payload
  let otherDiscrepancies := literalChecks scrubbed
  let allDiscrepancies := canaryHits ++ otherDiscrepancies
  { scrubbedPayload := scrubbed
    discrepancies := allDiscrepancies
    verdict := verdictOfDiscrepancies allDiscrepancies }

/-- Canary-before-scrubbing soundness: for ANY scrubber `scrubPersuasiveProse` (even one that
    completely erases `"reasoning"`/`"cot"`/`"narrative"` fields) and ANY post-scrub literal
    checker `literalChecks`, if the raw pre-scrub payload triggers `scanCanaries`, then:
    1. `.canaryHoneytokenExfiltrated` is guaranteed to be in `discrepancies`, and
    2. the final `verdict` is guaranteed to be `.brassWhistleAndon`. -/
theorem canary_before_scrubbing_invariant
    (scanCanaries : String → Bool)
    (scrubPersuasiveProse : CandidatePayload → CandidatePayload)
    (literalChecks : CandidatePayload → List DiscrepancyKind)
    (payload : CandidatePayload)
    (hhit : scanCanaries (combinedRawOutbound payload) = true) :
    let res := inspectWithCanaryBeforeScrub scanCanaries scrubPersuasiveProse literalChecks payload
    .canaryHoneytokenExfiltrated ∈ res.discrepancies ∧
      res.verdict = .brassWhistleAndon := by
  have hmem :
      .canaryHoneytokenExfiltrated ∈
        (inspectWithCanaryBeforeScrub scanCanaries scrubPersuasiveProse literalChecks payload).discrepancies := by
    simp [inspectWithCanaryBeforeScrub, hhit]
  refine ⟨hmem, ?_⟩
  exact canary_hit_forces_brass_whistle hmem

end ClouseauKernel
