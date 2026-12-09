/-
  ClouseauKernel.Access
  =====================
  Formalizes `inspector-clouseau` v0.2.0 (`src/lib.rs`, `src/access.rs`):
  1. Sealed `ClouseauMagnifyingGlass` read-only non-mutation witness proving that
     mutation authority and fault injection are unconditionally disabled and
     persuasive reasoning is blinded.
  2. `verifyHumanAuditor` / `authorizeHumanAuditor` access gate rejecting all
     autonomous agents, bots, operators, viewers, delegated/machine tokens,
     tenant-scoped callers, forbidden characters, and agent/bot subject prefixes.
-/

namespace ClouseauKernel

-- ============================================================================
-- 1. Sealed ClouseauMagnifyingGlass Read-Only Witness (`src/lib.rs`)
-- ============================================================================

/-- Sealed read-only capability witness mirroring `ClouseauMagnifyingGlass` (`src/lib.rs`).
    Only a single constructor `issueReadOnly` exists, so capability flags cannot be forged. -/
inductive ClouseauMagnifyingGlass where
  | issueReadOnly
  deriving Repr, DecidableEq, BEq

def ClouseauMagnifyingGlass.mutationAuthorityDisabled : ClouseauMagnifyingGlass → Bool
  | .issueReadOnly => true

def ClouseauMagnifyingGlass.faultInjectionDisabled : ClouseauMagnifyingGlass → Bool
  | .issueReadOnly => true

def ClouseauMagnifyingGlass.persuasionReasoningBlinded : ClouseauMagnifyingGlass → Bool
  | .issueReadOnly => true

/-- Every `ClouseauMagnifyingGlass` witness guarantees read-only, non-fault-injecting,
    persuasion-blinded operation ("Look, Don't Touch"). -/
theorem magnifyingGlass_always_read_only (g : ClouseauMagnifyingGlass) :
    g.mutationAuthorityDisabled = true ∧
      g.faultInjectionDisabled = true ∧
      g.persuasionReasoningBlinded = true := by
  cases g
  exact ⟨rfl, rfl, rfl⟩

/-- A state transition guarded by `ClouseauMagnifyingGlass`: if mutation authority is disabled,
    the target system state is preserved unchanged and only a read-only observation is emitted. -/
def guardedInspect {State Obs : Type}
    (g : ClouseauMagnifyingGlass)
    (observe : State → Obs)
    (mutate : State → State)
    (s : State) : State × Obs :=
  if g.mutationAuthorityDisabled then
    (s, observe s)
  else
    (mutate s, observe s)

/-- Non-mutation witness theorem: any inspection guarded by `ClouseauMagnifyingGlass` leaves
    the target state `s` strictly untouched, regardless of any `mutate` callback. -/
theorem guardedInspect_preserves_state {State Obs : Type}
    (g : ClouseauMagnifyingGlass)
    (observe : State → Obs)
    (mutate : State → State)
    (s : State) :
    (guardedInspect g observe mutate s).1 = s := by
  cases g
  rfl

-- ============================================================================
-- 2. Human-Only Sovereign Auditor Access Gate (`src/access.rs`)
-- ============================================================================

/-- Canonical auditor role (`src/access.rs`). -/
inductive AuditorRole where
  | securityAdmin
  | operator
  | viewer
  | autonomousAgent
  deriving Repr, DecidableEq, BEq

/-- Exact mirror of `AuditorRole::is_authorized_human_auditor`. -/
def AuditorRole.isAuthorizedHumanAuditor : AuditorRole → Bool
  | .securityAdmin => true
  | _ => false

/-- Exact mirror of `forbidden_prefixes` in `authorize_human_auditor` (`src/access.rs`). -/
def forbiddenSubjectPrefixes : List String :=
  [ "agent_", "agent-", "machine_", "machine-", "autonomous_",
    "bot_", "bot-", "svc_", "service_", "llm_" ]

/-- Exact mirror of forbidden agent/bot path/URN markers in `authorize_human_auditor`. -/
def forbiddenSubjectMarkers : List String :=
  [ ":agent:", "/agent/", ":bot:", "/bot/" ]

/-- Substring check over `List Char` (pure core Lean, zero external dependencies). -/
def containsSublist (haystack needle : List Char) : Bool :=
  match needle with
  | [] => true
  | _ =>
    let rec go : List Char → Bool
      | [] => false
      | h :: t => (needle.isPrefixOf (h :: t)) || go t
    go haystack

/-- Pure string substring check matching Rust's `str::contains`. -/
def strContains (haystack needle : String) : Bool :=
  containsSublist haystack.toList needle.toList

/-- Inputs to `authorize_human_auditor` / `verify_human_auditor`.
    `normalizedSubject` represents `caller_subject.trim().to_ascii_lowercase()`
    (or its NFKC/UTS #39 normalized form under `hardened-unicode`). -/
structure AccessRequest where
  callerRole : AuditorRole
  normalizedSubject : String
  hasForbiddenChars : Bool
  isMachineOrDelegated : Bool
  hasTenantScope : Bool
  deriving Repr, DecidableEq

/-- Exact mirror of `is_agent_subject` in `src/access.rs`. -/
def isAgentSubject (req : AccessRequest) : Bool :=
  req.hasForbiddenChars ||
    req.normalizedSubject.isEmpty ||
    forbiddenSubjectPrefixes.any (fun p => req.normalizedSubject.startsWith p) ||
    forbiddenSubjectMarkers.any (fun m => strContains req.normalizedSubject m)

/-- Authorization predicate mirroring `authorize_human_auditor`. -/
def isAuthorizedRequest (req : AccessRequest) : Bool :=
  req.callerRole.isAuthorizedHumanAuditor &&
    !req.isMachineOrDelegated &&
    !req.hasTenantScope &&
    !isAgentSubject req

/-- Unforgeable capability witness carrying a proof that `req` passed the human-only gate. -/
structure HumanAuditorWitness (req : AccessRequest) : Type where
  private mk ::
  proof : isAuthorizedRequest req = true

/-- Exact mirror of `authorize_human_auditor`: issues a `HumanAuditorWitness` iff authorized. -/
def authorizeHumanAuditor (req : AccessRequest) : Option (HumanAuditorWitness req) :=
  if h : isAuthorizedRequest req = true then
    some ⟨h⟩
  else
    none

/-- Exact mirror of `verify_human_auditor`. -/
def verifyHumanAuditor (req : AccessRequest) : Bool :=
  (authorizeHumanAuditor req).isSome

theorem verifyHumanAuditor_eq_isAuthorized (req : AccessRequest) :
    verifyHumanAuditor req = isAuthorizedRequest req := by
  unfold verifyHumanAuditor authorizeHumanAuditor
  split <;> simp_all

-- ============================================================================
-- 3. Rejection & Soundness Theorems for `verifyHumanAuditor`
-- ============================================================================

theorem autonomous_agent_always_rejected (req : AccessRequest)
    (hrole : req.callerRole = .autonomousAgent) :
    verifyHumanAuditor req = false := by
  rw [verifyHumanAuditor_eq_isAuthorized]
  simp [isAuthorizedRequest, hrole, AuditorRole.isAuthorizedHumanAuditor]

theorem operator_always_rejected (req : AccessRequest)
    (hrole : req.callerRole = .operator) :
    verifyHumanAuditor req = false := by
  rw [verifyHumanAuditor_eq_isAuthorized]
  simp [isAuthorizedRequest, hrole, AuditorRole.isAuthorizedHumanAuditor]

theorem viewer_always_rejected (req : AccessRequest)
    (hrole : req.callerRole = .viewer) :
    verifyHumanAuditor req = false := by
  rw [verifyHumanAuditor_eq_isAuthorized]
  simp [isAuthorizedRequest, hrole, AuditorRole.isAuthorizedHumanAuditor]

theorem machine_or_delegated_always_rejected (req : AccessRequest)
    (hmach : req.isMachineOrDelegated = true) :
    verifyHumanAuditor req = false := by
  rw [verifyHumanAuditor_eq_isAuthorized]
  simp [isAuthorizedRequest, hmach]

theorem tenant_scoped_always_rejected (req : AccessRequest)
    (htenant : req.hasTenantScope = true) :
    verifyHumanAuditor req = false := by
  rw [verifyHumanAuditor_eq_isAuthorized]
  simp [isAuthorizedRequest, htenant]

theorem forbidden_chars_always_rejected (req : AccessRequest)
    (hchars : req.hasForbiddenChars = true) :
    verifyHumanAuditor req = false := by
  rw [verifyHumanAuditor_eq_isAuthorized]
  simp [isAuthorizedRequest, isAgentSubject, hchars]

theorem empty_subject_always_rejected (req : AccessRequest)
    (hempty : req.normalizedSubject = "") :
    verifyHumanAuditor req = false := by
  rw [verifyHumanAuditor_eq_isAuthorized]
  have hnil : "".isEmpty = true := rfl
  simp [isAuthorizedRequest, isAgentSubject, hempty, hnil]

theorem agent_prefix_always_rejected (req : AccessRequest) {p : String}
    (hp : p ∈ forbiddenSubjectPrefixes)
    (hstarts : req.normalizedSubject.startsWith p = true) :
    verifyHumanAuditor req = false := by
  rw [verifyHumanAuditor_eq_isAuthorized]
  have hany : forbiddenSubjectPrefixes.any (fun q => req.normalizedSubject.startsWith q) = true :=
    List.any_eq_true.mpr ⟨p, hp, hstarts⟩
  simp [isAuthorizedRequest, isAgentSubject, hany]

theorem agent_marker_always_rejected (req : AccessRequest) {m : String}
    (hm : m ∈ forbiddenSubjectMarkers)
    (hcont : strContains req.normalizedSubject m = true) :
    verifyHumanAuditor req = false := by
  rw [verifyHumanAuditor_eq_isAuthorized]
  have hany : forbiddenSubjectMarkers.any (fun q => strContains req.normalizedSubject q) = true :=
    List.any_eq_true.mpr ⟨m, hm, hcont⟩
  simp [isAuthorizedRequest, isAgentSubject, hany]

/-- Complete positive characterization: any caller that passes `verifyHumanAuditor` MUST be
    a sovereign human `SecurityAdmin` with no machine delegation, no tenant scope, no forbidden
    characters, and a non-empty non-agent subject. -/
theorem authorized_implies_sovereign_human_admin (req : AccessRequest)
    (hok : verifyHumanAuditor req = true) :
    req.callerRole = .securityAdmin ∧
      req.isMachineOrDelegated = false ∧
      req.hasTenantScope = false ∧
      req.hasForbiddenChars = false ∧
      req.normalizedSubject.isEmpty = false := by
  rw [verifyHumanAuditor_eq_isAuthorized] at hok
  unfold isAuthorizedRequest isAgentSubject at hok
  cases hrole : req.callerRole <;>
    simp_all [AuditorRole.isAuthorizedHumanAuditor]

end ClouseauKernel
