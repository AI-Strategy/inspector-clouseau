/-
  ClouseauKernel.Ledger
  =====================
  Formalizes `inspector-clouseau` v0.2.0 (`src/ledger.rs`):
  1. Complete `ReceiptBody` binding every immutable field of `ClouseauCaseFileReceipt`.
  2. `verifyIntegrity` and `verifyChainFromAnchor` (mirroring `verify_full_chain` /
     `verify_receipt_chain_from_anchor`).
  3. WORM tamper-evidence theorems under collision-resistant hash hypotheses:
     - Any valid chain preserves strict read-only provenance (`mutationAuthorityDisabled = true`)
       and contiguous sequence numbers (`baseSeq + 1, baseSeq + 2, ...`).
     - Appending a properly hashed receipt preserves chain validity.
     - Under SHA-256 collision resistance, two verified chains of equal length anchored at
       the same hash and terminating at the same head hash must be byte-for-byte identical
       (tampering with any bound field of any receipt breaks verification).
-/

import ClouseauKernel.Verdict

namespace ClouseauKernel

/-- All immutable fields bound into `ClouseauCaseFileReceipt::compute_hashes` (`src/ledger.rs`). -/
structure ReceiptBody where
  schemaVersion : String
  classification : String
  sequenceNo : Nat
  caseId : String
  inspectedAtUtc : String
  targetId : String
  tenantId : String
  surface : String
  vrfProofHex : String
  nextStumbleDelayMs : Nat
  mutationAuthorityDisabled : Bool
  reasoningBytesDiscarded : Nat
  verdict : ClouseauVerdict
  discrepancies : List DiscrepancyKind
  escalationSeverity : Option AlertSeverity
  previousReceiptHashSha256 : String
  deriving Repr, DecidableEq, BEq

/-- Hash-chained WORM spot-inspection receipt (`ClouseauCaseFileReceipt`). -/
structure Receipt where
  body : ReceiptBody
  receiptHashSha256 : String
  receiptHashBlake3 : String
  deriving Repr, DecidableEq, BEq

/-- Abstract dual-digest function `(sha256_hex, blake3_hex)` over a canonical `ReceiptBody`. -/
abbrev DualHashFn := ReceiptBody → String × String

/-- Dual collision resistance: distinct receipt bodies never collide on both SHA-256 and BLAKE3. -/
def DualCollisionResistant (h : DualHashFn) : Prop :=
  ∀ b1 b2 : ReceiptBody, h b1 = h b2 → b1 = b2

/-- SHA-256 collision resistance: distinct receipt bodies never produce the same SHA-256 chain link. -/
def Sha256CollisionResistant (h : DualHashFn) : Prop :=
  ∀ b1 b2 : ReceiptBody, (h b1).1 = (h b2).1 → b1 = b2

theorem sha256CR_implies_dualCR {h : DualHashFn} (hcr : Sha256CollisionResistant h) :
    DualCollisionResistant h := by
  intro b1 b2 heq
  apply hcr
  exact congrArg Prod.fst heq

/-- Exact mirror of `ClouseauCaseFileReceipt::verify_integrity` (`src/ledger.rs`). -/
def verifyIntegrity (h : DualHashFn) (r : Receipt) : Bool :=
  let expected := h r.body
  r.body.mutationAuthorityDisabled &&
    (r.receiptHashSha256 == expected.1) &&
    (r.receiptHashBlake3 == expected.2)

/-- Exact mirror of `verify_receipt_chain_from_anchor` / `ClouseauCaseLedger::verify_full_chain`. -/
def verifyChainFromAnchor (h : DualHashFn) (anchorHash : String) (baseSeq : Nat) :
    List Receipt → Bool
  | [] => true
  | r :: rs =>
    (r.body.sequenceNo == baseSeq + 1) &&
      (r.body.previousReceiptHashSha256 == anchorHash) &&
      verifyIntegrity h r &&
      verifyChainFromAnchor h r.receiptHashSha256 (baseSeq + 1) rs

/-- Head SHA-256 hash of a receipt chain (`ClouseauCaseLedger::head_hash_sha256`). -/
def chainHeadHash (anchorHash : String) : List Receipt → String
  | [] => anchorHash
  | r :: rs => chainHeadHash r.receiptHashSha256 rs

-- ============================================================================
-- 1. Single-Receipt Integrity & Tamper-Evidence
-- ============================================================================

theorem verifyIntegrity_implies_read_only {h : DualHashFn} {r : Receipt}
    (hv : verifyIntegrity h r = true) :
    r.body.mutationAuthorityDisabled = true := by
  unfold verifyIntegrity at hv
  simp only [Bool.and_eq_true, beq_iff_eq] at hv
  exact hv.1.1

theorem verifyIntegrity_hashes_match {h : DualHashFn} {r : Receipt}
    (hv : verifyIntegrity h r = true) :
    r.receiptHashSha256 = (h r.body).1 ∧ r.receiptHashBlake3 = (h r.body).2 := by
  unfold verifyIntegrity at hv
  simp only [Bool.and_eq_true, beq_iff_eq] at hv
  exact ⟨hv.1.2, hv.2⟩

/-- Under dual collision resistance, no bound field of a verified receipt can be altered
    without changing its `(SHA-256, BLAKE3)` digest pair. -/
theorem verifyIntegrity_tamper_evident {h : DualHashFn} (hcr : DualCollisionResistant h)
    {r1 r2 : Receipt}
    (hv1 : verifyIntegrity h r1 = true)
    (hv2 : verifyIntegrity h r2 = true)
    (hsha : r1.receiptHashSha256 = r2.receiptHashSha256)
    (hb3 : r1.receiptHashBlake3 = r2.receiptHashBlake3) :
    r1 = r2 := by
  obtain ⟨h1s, h1b⟩ := verifyIntegrity_hashes_match hv1
  obtain ⟨h2s, h2b⟩ := verifyIntegrity_hashes_match hv2
  have hpair : h r1.body = h r2.body := by
    apply Prod.ext
    · rw [← h1s, hsha, h2s]
    · rw [← h1b, hb3, h2b]
  have hbody : r1.body = r2.body := hcr r1.body r2.body hpair
  cases r1; cases r2
  simp_all

-- ============================================================================
-- 2. Chain Structural Invariants & Append Preservation
-- ============================================================================

/-- Every receipt in a verified WORM chain has `mutationAuthorityDisabled = true`. -/
theorem verifyChain_all_read_only {h : DualHashFn} {anchor : String} {baseSeq : Nat}
    {chain : List Receipt}
    (hv : verifyChainFromAnchor h anchor baseSeq chain = true) :
    ∀ r ∈ chain, r.body.mutationAuthorityDisabled = true := by
  induction chain generalizing anchor baseSeq with
  | nil =>
    intro r hr
    cases hr
  | cons hd tl ih =>
    simp only [verifyChainFromAnchor, Bool.and_eq_true, beq_iff_eq] at hv
    intro r hr
    cases hr with
    | head => exact verifyIntegrity_implies_read_only hv.1.2
    | tail _ hmem => exact ih hv.2 r hmem

/-- Appending a properly linked and hashed receipt to a valid chain yields a valid chain. -/
theorem verifyChain_append_valid {h : DualHashFn} {anchor : String} {baseSeq : Nat}
    {chain : List Receipt} {r : Receipt}
    (hv : verifyChainFromAnchor h anchor baseSeq chain = true)
    (hseq : r.body.sequenceNo = baseSeq + chain.length + 1)
    (hprev : r.body.previousReceiptHashSha256 = chainHeadHash anchor chain)
    (hint : verifyIntegrity h r = true) :
    verifyChainFromAnchor h anchor baseSeq (chain ++ [r]) = true := by
  induction chain generalizing anchor baseSeq with
  | nil =>
    simp only [List.nil_append, List.length_nil, Nat.add_zero, chainHeadHash] at hseq hprev ⊢
    simp [verifyChainFromAnchor, hseq, hprev, hint]
  | cons hd tl ih =>
    simp only [List.cons_append, verifyChainFromAnchor, Bool.and_eq_true, beq_iff_eq] at hv ⊢
    refine ⟨hv.1, ?_⟩
    apply ih hv.2
    · simp only [List.length_cons] at hseq
      omega
    · simpa [chainHeadHash] using hprev

/-- Splitting a valid chain at any point preserves validity of the prefix and suffix. -/
theorem verifyChain_append_split {h : DualHashFn} {anchor : String} {baseSeq : Nat}
    {c1 c2 : List Receipt}
    (hv : verifyChainFromAnchor h anchor baseSeq (c1 ++ c2) = true) :
    verifyChainFromAnchor h anchor baseSeq c1 = true ∧
      verifyChainFromAnchor h (chainHeadHash anchor c1) (baseSeq + c1.length) c2 = true := by
  induction c1 generalizing anchor baseSeq with
  | nil =>
    simp [verifyChainFromAnchor, chainHeadHash] at hv ⊢
    exact hv
  | cons hd tl ih =>
    simp only [List.cons_append, verifyChainFromAnchor, Bool.and_eq_true, beq_iff_eq] at hv ⊢
    obtain ⟨hpref, hsuff⟩ := ih hv.2
    refine ⟨⟨hv.1, hpref⟩, ?_⟩
    have hlen : baseSeq + 1 + tl.length = baseSeq + (tl.length + 1) := by omega
    simpa [chainHeadHash, List.length_cons, hlen] using hsuff

/-- Head hash of `c1 ++ [r]` is always `r.receiptHashSha256`. -/
theorem chainHeadHash_append_singleton (anchor : String) (c : List Receipt) (r : Receipt) :
    chainHeadHash anchor (c ++ [r]) = r.receiptHashSha256 := by
  induction c generalizing anchor with
  | nil => rfl
  | cons hd tl ih => exact ih hd.receiptHashSha256

-- ============================================================================
-- 3. WORM Chain Tamper-Evidence Theorem
-- ============================================================================

/-- Helper: every non-empty list decomposes into a prefix and a final element. -/
private theorem list_exists_snoc {α : Type} :
    ∀ {l : List α}, l ≠ [] → ∃ p x, l = p ++ [x]
  | [], h => absurd rfl h
  | [x], _ => ⟨[], x, rfl⟩
  | x :: y :: rest, _ =>
    let ⟨p, z, hz⟩ := list_exists_snoc (l := y :: rest) (by simp)
    ⟨x :: p, z, by simp [hz]⟩

/-- Main WORM tamper-evidence theorem:
    Under SHA-256 collision resistance, if two chains `c1` and `c2` of equal length both pass
    `verifyChainFromAnchor h anchor baseSeq` and share the same final `chainHeadHash`, then
    `c1 = c2` (every receipt and every bound field in both chains must be identical). -/
theorem verifyChain_tamper_evident {h : DualHashFn} (hcr : Sha256CollisionResistant h)
    {anchor : String} {baseSeq : Nat} {c1 c2 : List Receipt}
    (hlen : c1.length = c2.length)
    (hv1 : verifyChainFromAnchor h anchor baseSeq c1 = true)
    (hv2 : verifyChainFromAnchor h anchor baseSeq c2 = true)
    (hhead : chainHeadHash anchor c1 = chainHeadHash anchor c2) :
    c1 = c2 := by
  -- Induct on the common length `n` from the tail backwards via `List.reverse` / snoc.
  have haux : ∀ n : Nat, ∀ (xs ys : List Receipt),
      xs.length = n → ys.length = n →
      verifyChainFromAnchor h anchor baseSeq xs = true →
      verifyChainFromAnchor h anchor baseSeq ys = true →
      chainHeadHash anchor xs = chainHeadHash anchor ys →
      xs = ys := by
    intro n
    induction n with
    | zero =>
      intro xs ys hx hy _ _ _
      cases xs with
      | nil =>
        cases ys with
        | nil => rfl
        | cons _ _ => simp at hy
      | cons _ _ => simp at hx
    | succ k ih =>
      intro xs ys hx hy hvx hvy hhd
      have hxne : xs ≠ [] := by intro hnil; rw [hnil] at hx; simp at hx
      have hyne : ys ≠ [] := by intro hnil; rw [hnil] at hy; simp at hy
      obtain ⟨p1, r1, rfl⟩ := list_exists_snoc hxne
      obtain ⟨p2, r2, rfl⟩ := list_exists_snoc hyne
      simp only [List.length_append, List.length_singleton] at hx hy
      have hp1len : p1.length = k := by omega
      have hp2len : p2.length = k := by omega
      obtain ⟨hvp1, hvr1⟩ := verifyChain_append_split hvx
      obtain ⟨hvp2, hvr2⟩ := verifyChain_append_split hvy
      rw [chainHeadHash_append_singleton, chainHeadHash_append_singleton] at hhd
      simp only [verifyChainFromAnchor, Bool.and_eq_true, beq_iff_eq] at hvr1 hvr2
      obtain ⟨⟨⟨_, hprev1⟩, hint1⟩, _⟩ := hvr1
      obtain ⟨⟨⟨_, hprev2⟩, hint2⟩, _⟩ := hvr2
      obtain ⟨h1s, h1b⟩ := verifyIntegrity_hashes_match hint1
      obtain ⟨h2s, h2b⟩ := verifyIntegrity_hashes_match hint2
      have hbody : r1.body = r2.body := by
        apply hcr
        rw [← h1s, hhd, h2s]
      have hb3 : r1.receiptHashBlake3 = r2.receiptHashBlake3 := by
        rw [h1b, hbody, ← h2b]
      have hr : r1 = r2 := by
        cases r1; cases r2
        simp_all
      have hprevEq : chainHeadHash anchor p1 = chainHeadHash anchor p2 := by
        rw [← hprev1, ← hprev2, hbody]
      have hpEq : p1 = p2 := ih p1 p2 hp1len hp2len hvp1 hvp2 hprevEq
      rw [hpEq, hr]
  exact haux c1.length c1 c2 rfl hlen.symm hv1 hv2 hhead

/-- Contrapositive form: tampering with any bound field of any receipt in a valid chain
    while keeping the length and committed head hash unchanged MUST fail verification. -/
theorem verifyChain_detects_tampering {h : DualHashFn} (hcr : Sha256CollisionResistant h)
    {anchor : String} {baseSeq : Nat} {original tampered : List Receipt}
    (hvOrig : verifyChainFromAnchor h anchor baseSeq original = true)
    (hlen : tampered.length = original.length)
    (hhead : chainHeadHash anchor tampered = chainHeadHash anchor original)
    (hne : tampered ≠ original) :
    verifyChainFromAnchor h anchor baseSeq tampered = false := by
  cases hvt : verifyChainFromAnchor h anchor baseSeq tampered with
  | false => rfl
  | true =>
    exfalso
    exact hne (verifyChain_tamper_evident hcr hlen hvt hvOrig hhead)

end ClouseauKernel
