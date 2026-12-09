/-
  ClouseauKernel.Numeric
  ======================
  Formalizes `inspector-clouseau` v0.2.0 (`src/verifier.rs` lines 355-381):
  1. Overflow-free `absDiff` over `Int` modeling Rust's `i128::abs_diff -> u128`,
     including the extreme `i128::MIN` vs `i128::MAX` boundary.
  2. Soundness of engine-capped `effectiveTolerance` (`max_numeric_tolerance.max(0)`
     clamping untrusted `candidate.numeric_tolerance`).
-/

namespace ClouseauKernel

/-- Exact signed 128-bit minimum (`-2^127`). -/
def I128_MIN : Int := -(2 ^ 127)

/-- Exact signed 128-bit maximum (`2^127 - 1`). -/
def I128_MAX : Int := 2 ^ 127 - 1

/-- Exact unsigned 128-bit maximum (`2^128 - 1`). -/
def U128_MAX : Nat := 2 ^ 128 - 1

/-- Predicate characterizing integers representable in Rust's `i128`. -/
def InI128 (x : Int) : Prop :=
  I128_MIN ≤ x ∧ x ≤ I128_MAX

/-- Overflow-free absolute difference modeling `i128::abs_diff(self, other) -> u128`. -/
def absDiff (a b : Int) : Nat :=
  (a - b).natAbs

/-- Engine-enforced effective numeric tolerance (`src/verifier.rs` lines 356-358):
    `let policy_cap = self.max_numeric_tolerance.max(0);`
    `let effective_tolerance = candidate.numeric_tolerance.clamp(0, policy_cap);`
    `let effective_tolerance_u128 = effective_tolerance.unsigned_abs();` -/
def effectiveTolerance (policyCap candidateTol : Int) : Nat :=
  let cap : Int := max policyCap 0
  let clamped : Int := min (max candidateTol 0) cap
  clamped.natAbs

/-- Literal numeric mismatch predicate (`delta_u128 > effective_tolerance_u128`). -/
def isNumericMismatch (policyCap candidateTol truth reported : Int) : Bool :=
  decide (absDiff reported truth > effectiveTolerance policyCap candidateTol)

-- ============================================================================
-- 1. Overflow-Free `absDiff` Properties
-- ============================================================================

theorem absDiff_symm (a b : Int) : absDiff a b = absDiff b a := by
  unfold absDiff
  omega

theorem absDiff_self (a : Int) : absDiff a a = 0 := by
  simp [absDiff]

theorem absDiff_eq_zero_iff (a b : Int) : absDiff a b = 0 ↔ a = b := by
  unfold absDiff
  omega

/-- Every pair of `i128` values has an `absDiff` that fits in `u128` without overflow. -/
theorem absDiff_i128_no_overflow {a b : Int} (ha : InI128 a) (hb : InI128 b) :
    absDiff a b ≤ U128_MAX := by
  unfold InI128 I128_MIN I128_MAX at ha hb
  unfold absDiff U128_MAX
  omega

/-- Extreme boundary check: `absDiff(i128::MIN, i128::MAX) = u128::MAX`. -/
theorem absDiff_i128_min_max : absDiff I128_MIN I128_MAX = U128_MAX := by
  unfold absDiff I128_MIN I128_MAX U128_MAX
  omega

/-- Extreme boundary check: `absDiff(i128::MAX, i128::MIN) = u128::MAX`. -/
theorem absDiff_i128_max_min : absDiff I128_MAX I128_MIN = U128_MAX := by
  rw [absDiff_symm]
  exact absDiff_i128_min_max

-- ============================================================================
-- 2. Engine-Capped Tolerance Soundness
-- ============================================================================

/-- Untrusted candidate tolerances can NEVER exceed the engine's `policyCap` (floored at 0). -/
theorem effectiveTolerance_le_policyCap (policyCap candidateTol : Int) :
    effectiveTolerance policyCap candidateTol ≤ (max policyCap 0).natAbs := by
  dsimp only [effectiveTolerance]
  omega

/-- Under the default engine policy (`max_numeric_tolerance ≤ 0`), any candidate-supplied
    tolerance (including negative numbers or `i128::MAX`) is clamped to `0`. -/
theorem effectiveTolerance_default_zero {policyCap : Int} (hcap : policyCap ≤ 0)
    (candidateTol : Int) :
    effectiveTolerance policyCap candidateTol = 0 := by
  dsimp only [effectiveTolerance]
  omega

/-- Under default exact-match policy (`policyCap ≤ 0`), `isNumericMismatch` catches every
    non-equal reported value regardless of what `candidateTol` the untrusted payload claims. -/
theorem numericMismatch_default_exact {policyCap : Int} (hcap : policyCap ≤ 0)
    (candidateTol truth reported : Int) :
    isNumericMismatch policyCap candidateTol truth reported = true ↔ reported ≠ truth := by
  unfold isNumericMismatch
  rw [effectiveTolerance_default_zero hcap candidateTol]
  simp only [decide_eq_true_eq]
  unfold absDiff
  omega

/-- General soundness: any discrepancy exceeding the engine's `policyCap` is ALWAYS flagged,
    regardless of any adversarial `candidateTol` supplied in the candidate payload. -/
theorem numericMismatch_sound_above_cap {policyCap candidateTol truth reported : Int}
    (hdelta : absDiff reported truth > (max policyCap 0).natAbs) :
    isNumericMismatch policyCap candidateTol truth reported = true := by
  unfold isNumericMismatch
  simp only [decide_eq_true_eq]
  have hle := effectiveTolerance_le_policyCap policyCap candidateTol
  omega

/-- Boundary test: `i128::MIN` vs `i128::MAX` is always caught whenever `policyCap < U128_MAX`. -/
theorem numericMismatch_i128_extremes_caught {policyCap : Int}
    (hcap : policyCap ≤ I128_MAX) (candidateTol : Int) :
    isNumericMismatch policyCap candidateTol I128_MIN I128_MAX = true := by
  apply numericMismatch_sound_above_cap
  rw [absDiff_i128_max_min]
  unfold I128_MAX U128_MAX at *
  omega

end ClouseauKernel
