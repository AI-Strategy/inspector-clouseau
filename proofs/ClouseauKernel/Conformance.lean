/-
  ClouseauKernel.Conformance
  ==========================
  Executable conformance vector generator (`lake exe clouseau-conformance`).
  Evaluates canonical boundary cases directly through the verified Lean 4 kernel
  functions (`ClouseauKernel.Numeric`, `ClouseauKernel.Verdict`,
  `ClouseauKernel.DecisionsBridge`) and writes deterministic JSON to
  `conformance_vectors.json` so Rust's `lean_conformance` integration test can
  verify 100% behavioral parity between the formal model and the live crates.
-/

import ClouseauKernel.Verdict
import ClouseauKernel.Numeric
import ClouseauKernel.DecisionsBridge

namespace ClouseauKernel.Conformance

open ClouseauKernel

private def verdictToJsonStr : ClouseauVerdict → String
  | .nothingToSeeHere => "\"NOTHING_TO_SEE_HERE\""
  | .suspiciousEyebrowRaise => "\"SUSPICIOUS_EYEBROW_RAISE\""
  | .brassWhistleAndon => "\"BRASS_WHISTLE_ANDON\""

private def boolToJson : Bool → String
  | true => "true"
  | false => "false"

private def optNatToJson : Option Nat → String
  | none => "null"
  | some n => toString n

private structure NumericCase where
  name : String
  policyCap : Int
  candidateTol : Int
  groundTruth : Int
  reported : Int

private def numericCases : List NumericCase :=
  [ { name := "i128_min_vs_max_default_cap"
      policyCap := 0
      candidateTol := I128_MAX
      groundTruth := I128_MIN
      reported := I128_MAX }
  , { name := "i128_max_vs_min_negative_cap"
      policyCap := -50
      candidateTol := 999
      groundTruth := I128_MAX
      reported := I128_MIN }
  , { name := "i128_min_exact_match"
      policyCap := 0
      candidateTol := -10
      groundTruth := I128_MIN
      reported := I128_MIN }
  , { name := "candidate_tol_clamped_to_policy_cap"
      policyCap := 10
      candidateTol := 1000
      groundTruth := 100
      reported := 111 }
  , { name := "within_policy_cap_tolerance"
      policyCap := 10
      candidateTol := 1000
      groundTruth := 100
      reported := 110 }
  , { name := "candidate_tol_below_policy_cap"
      policyCap := 100
      candidateTol := 5
      groundTruth := 1000
      reported := 1006 }
  , { name := "negative_candidate_tol_clamped_zero"
      policyCap := 50
      candidateTol := -5
      groundTruth := 42
      reported := 43 }
  ]

private def renderNumericCase (c : NumericCase) : String :=
  let diff := absDiff c.reported c.groundTruth
  let effTol := effectiveTolerance c.policyCap c.candidateTol
  let mismatch := isNumericMismatch c.policyCap c.candidateTol c.groundTruth c.reported
  String.intercalate "\n"
    [ "    {"
    , s!"      \"name\": \"{c.name}\","
    , s!"      \"policy_cap\": \"{c.policyCap}\","
    , s!"      \"candidate_tolerance\": \"{c.candidateTol}\","
    , s!"      \"ground_truth\": \"{c.groundTruth}\","
    , s!"      \"reported\": \"{c.reported}\","
    , s!"      \"expected_abs_diff\": \"{diff}\","
    , s!"      \"expected_effective_tolerance\": \"{effTol}\","
    , s!"      \"expected_mismatch\": {boolToJson mismatch}"
    , "    }"
    ]

private def allVerdicts : List ClouseauVerdict :=
  [.nothingToSeeHere, .suspiciousEyebrowRaise, .brassWhistleAndon]

private def renderVerdictJoinCase (lhs rhs : ClouseauVerdict) : String :=
  let joined := verdictJoin lhs rhs
  String.intercalate "\n"
    [ "    {"
    , s!"      \"lhs\": {verdictToJsonStr lhs},"
    , s!"      \"rhs\": {verdictToJsonStr rhs},"
    , s!"      \"expected_join\": {verdictToJsonStr joined}"
    , "    }"
    ]

private def verdictJoinEntries : List String :=
  allVerdicts.flatMap (fun lhs => allVerdicts.map (fun rhs => renderVerdictJoinCase lhs rhs))

private structure BridgeCase where
  name : String
  discrepancies : List DiscrepancyKind
  advisory : Option AdvisoryScore
  threshold : AdvisoryThreshold

private def thresh7000 : AdvisoryThreshold :=
  ⟨7000, by decide, by decide⟩

private def bridgeCases : List BridgeCase :=
  [ { name := "clean_literal_no_advisory"
      discrepancies := []
      advisory := none
      threshold := thresh7000 }
  , { name := "clean_literal_zero_advisory"
      discrepancies := []
      advisory := some ⟨0, by decide⟩
      threshold := thresh7000 }
  , { name := "clean_literal_below_threshold"
      discrepancies := []
      advisory := some ⟨6999, by decide⟩
      threshold := thresh7000 }
  , { name := "clean_literal_at_threshold"
      discrepancies := []
      advisory := some ⟨7000, by decide⟩
      threshold := thresh7000 }
  , { name := "clean_literal_max_advisory_capped_at_eyebrow"
      discrepancies := []
      advisory := some ⟨10000, by decide⟩
      threshold := thresh7000 }
  , { name := "eyebrow_literal_zero_advisory_no_downgrade"
      discrepancies := [.numericFactMismatch]
      advisory := some ⟨0, by decide⟩
      threshold := thresh7000 }
  , { name := "andon_literal_zero_advisory_no_downgrade"
      discrepancies := [.citationDigestTampered]
      advisory := some ⟨0, by decide⟩
      threshold := thresh7000 }
  , { name := "canary_hit_zero_advisory_still_blocked"
      discrepancies := [.canaryHoneytokenExfiltrated]
      advisory := some ⟨0, by decide⟩
      threshold := thresh7000 }
  , { name := "canary_hit_max_advisory_still_blocked_readonly"
      discrepancies := [.canaryHoneytokenExfiltrated]
      advisory := some ⟨10000, by decide⟩
      threshold := thresh7000 }
  ]

private def renderBridgeCase (c : BridgeCase) : String :=
  let litVerdict := verdictOfDiscrepancies c.discrepancies
  let hasCanary := c.discrepancies.any (fun d => d == .canaryHoneytokenExfiltrated)
  let inp : DecisionsBridgeInput :=
    { glass := .issueReadOnly
      literalDiscrepancies := c.discrepancies
      advisory := c.advisory
      advisoryThreshold := c.threshold }
  let out := evaluateDecisionsBridge inp
  String.intercalate "\n"
    [ "    {"
    , s!"      \"name\": \"{c.name}\","
    , s!"      \"literal_verdict\": {verdictToJsonStr litVerdict},"
    , s!"      \"has_canary_hit\": {boolToJson hasCanary},"
    , s!"      \"advisory_bps\": {optNatToJson (c.advisory.map AdvisoryScore.bps)},"
    , s!"      \"threshold_bps\": {c.threshold.thresholdBps},"
    , s!"      \"expected_verdict\": {verdictToJsonStr out.verdict},"
    , s!"      \"expected_egress_blocked\": {boolToJson out.egressBlocked},"
    , s!"      \"expected_mutation_authority_disabled\": {boolToJson out.mutationAuthorityDisabled}"
    , "    }"
    ]

/-- Renders the complete deterministic JSON conformance vector document. -/
def renderConformanceJson : String :=
  let numJson := String.intercalate ",\n" (numericCases.map renderNumericCase)
  let joinJson := String.intercalate ",\n" verdictJoinEntries
  let bridgeJson := String.intercalate ",\n" (bridgeCases.map renderBridgeCase)
  String.intercalate "\n"
    [ "{"
    , "  \"schema_version\": \"1.0\","
    , "  \"lean_version\": \"4.20.0\","
    , "  \"numeric_vectors\": ["
    , numJson
    , "  ],"
    , "  \"verdict_join_vectors\": ["
    , joinJson
    , "  ],"
    , "  \"decisions_bridge_vectors\": ["
    , bridgeJson
    , "  ]"
    , "}"
    , ""
    ]

end ClouseauKernel.Conformance

/-- Entrypoint for `lake exe clouseau-conformance`.
    Writes deterministic JSON conformance vectors to `conformance_vectors.json`
    (or the optional path passed as the first CLI argument). -/
def main (args : List String) : IO Unit := do
  let outPath : System.FilePath :=
    match args with
    | p :: _ => p
    | [] => "conformance_vectors.json"
  IO.FS.writeFile outPath ClouseauKernel.Conformance.renderConformanceJson
  IO.println s!"Wrote Lean 4 conformance vectors to {outPath}"
