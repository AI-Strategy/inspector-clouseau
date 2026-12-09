/-
  ClouseauKernel.Merkle
  =====================
  Formalizes `inspector-clouseau` v0.2.0 (`src/merkle.rs`):
  1. RFC 9162 Section 2.1 domain-separated hashing (`0x00` leaf prefix vs
     `0x01` internal node prefix) and second-preimage separation.
  2. Binary Merkle tree root computation and `O(log N)` inclusion proof
     verification (`verifyInclusionPath`).
  3. Completeness of audit-path extraction, inclusion-proof tamper-evidence,
     and full Merkle root tamper-evidence under collision-resistant fixed-length
     hashing (SHA-256 = 32 bytes).
-/

namespace ClouseauKernel

/-- RFC 9162 Section 2.1 leaf domain separation byte (`0x00`). -/
def LEAF_DOMAIN_PREFIX : UInt8 := 0x00

/-- RFC 9162 Section 2.1 internal node domain separation byte (`0x01`). -/
def NODE_DOMAIN_PREFIX : UInt8 := 0x01

/-- Canonical RFC 9162 leaf preimage: `0x00 || payload`. -/
def merkleLeafPreimage (payload : List UInt8) : List UInt8 :=
  LEAF_DOMAIN_PREFIX :: payload

/-- Canonical RFC 9162 internal node preimage: `0x01 || left || right`. -/
def merkleNodePreimage (left right : List UInt8) : List UInt8 :=
  NODE_DOMAIN_PREFIX :: (left ++ right)

/-- Abstract cryptographic hash function over byte lists (modeling SHA-256). -/
abbrev ByteHashFn := List UInt8 → List UInt8

/-- Collision resistance over byte-list preimages. -/
def ByteHashCollisionResistant (h : ByteHashFn) : Prop :=
  ∀ a b : List UInt8, h a = h b → a = b

/-- Fixed-length digest property (e.g., SHA-256 always outputs 32 bytes). -/
def FixedDigestLen (h : ByteHashFn) (n : Nat) : Prop :=
  ∀ x : List UInt8, (h x).length = n

/-- RFC 9162 leaf hash: `H(0x00 || payload)`. -/
def merkleLeafHash (h : ByteHashFn) (payload : List UInt8) : List UInt8 :=
  h (merkleLeafPreimage payload)

/-- RFC 9162 internal node hash: `H(0x01 || left || right)`. -/
def merkleNodeHash (h : ByteHashFn) (left right : List UInt8) : List UInt8 :=
  h (merkleNodePreimage left right)

-- ============================================================================
-- 1. RFC 9162 Second-Preimage Separation (`0x00` Leaf vs `0x01` Internal Node)
-- ============================================================================

theorem domain_prefixes_distinct : LEAF_DOMAIN_PREFIX ≠ NODE_DOMAIN_PREFIX := by
  decide

theorem leaf_node_preimage_disjoint (payload left right : List UInt8) :
    merkleLeafPreimage payload ≠ merkleNodePreimage left right := by
  intro heq
  unfold merkleLeafPreimage merkleNodePreimage at heq
  injection heq with hhead _
  exact domain_prefixes_distinct hhead

/-- Under collision resistance, a leaf hash can NEVER collide with an internal node hash
    (defeats RFC 9162 second-preimage attacks). -/
theorem second_preimage_separation {h : ByteHashFn} (hcr : ByteHashCollisionResistant h)
    (payload left right : List UInt8) :
    merkleLeafHash h payload ≠ merkleNodeHash h left right := by
  intro heq
  exact leaf_node_preimage_disjoint payload left right (hcr _ _ heq)

/-- Leaf hashing is injective under collision resistance. -/
theorem merkleLeafHash_injective {h : ByteHashFn} (hcr : ByteHashCollisionResistant h)
    {p1 p2 : List UInt8} (heq : merkleLeafHash h p1 = merkleLeafHash h p2) :
    p1 = p2 := by
  have hpre := hcr _ _ heq
  unfold merkleLeafPreimage at hpre
  injection hpre

/-- Internal node hashing is injective on fixed-length child digests under collision resistance. -/
theorem merkleNodeHash_injective {h : ByteHashFn} (hcr : ByteHashCollisionResistant h)
    {l1 r1 l2 r2 : List UInt8} (hlen : l1.length = l2.length)
    (heq : merkleNodeHash h l1 r1 = merkleNodeHash h l2 r2) :
    l1 = l2 ∧ r1 = r2 := by
  have hpre := hcr _ _ heq
  unfold merkleNodePreimage at hpre
  injection hpre with _ happ
  exact List.append_inj happ hlen

-- ============================================================================
-- 2. Binary Merkle Tree & Inclusion Proof Verification
-- ============================================================================

/-- Non-empty binary Merkle tree mirroring RFC 9162 recursive MTH decomposition. -/
inductive MerkleTree where
  | leaf (payload : List UInt8)
  | branch (left right : MerkleTree)
  deriving Repr, DecidableEq, BEq

/-- Recursive RFC 9162 Merkle Tree Hash (`mth`). -/
def MerkleTree.root (h : ByteHashFn) : MerkleTree → List UInt8
  | .leaf payload => merkleLeafHash h payload
  | .branch left right => merkleNodeHash h (left.root h) (right.root h)

theorem MerkleTree.root_length {h : ByteHashFn} {n : Nat} (hfix : FixedDigestLen h n)
    (t : MerkleTree) :
    (t.root h).length = n := by
  cases t with
  | leaf p => exact hfix (merkleLeafPreimage p)
  | branch l r => exact hfix (merkleNodePreimage (l.root h) (r.root h))

/-- Sibling position in a Merkle audit path (`left` = sibling is left child; `right` = right child). -/
inductive SiblingSide where
  | left
  | right
  deriving Repr, DecidableEq, BEq

/-- Single step in an `O(log N)` Merkle inclusion audit path. -/
structure AuditStep where
  side : SiblingSide
  siblingHash : List UInt8
  deriving Repr, DecidableEq, BEq

/-- Bottom-up root reconstruction from a leaf hash and its audit path. -/
def computeAuditRoot (h : ByteHashFn) : List UInt8 → List AuditStep → List UInt8
  | curr, [] => curr
  | curr, step :: rest =>
    let parent :=
      match step.side with
      | .left => merkleNodeHash h step.siblingHash curr
      | .right => merkleNodeHash h curr step.siblingHash
    computeAuditRoot h parent rest

/-- Verifies an inclusion proof against an expected Merkle root hash. -/
def verifyInclusionPath (h : ByteHashFn) (leafHash : List UInt8)
    (path : List AuditStep) (expectedRoot : List UInt8) : Bool :=
  computeAuditRoot h leafHash path == expectedRoot

/-- Valid leaf address within a `MerkleTree`. -/
inductive TreePath where
  | here
  | goLeft (sub : TreePath)
  | goRight (sub : TreePath)
  deriving Repr, DecidableEq, BEq

/-- Extracts `(leafPayload, auditPath)` if `pos` addresses a leaf in `t`. -/
def MerkleTree.extractInclusion (h : ByteHashFn) :
    MerkleTree → TreePath → Option (List UInt8 × List AuditStep)
  | .leaf payload, .here => some (payload, [])
  | .branch left right, .goLeft sub =>
    match left.extractInclusion h sub with
    | some (payload, steps) =>
      some (payload, steps ++ [{ side := .right, siblingHash := right.root h }])
    | none => none
  | .branch left right, .goRight sub =>
    match right.extractInclusion h sub with
    | some (payload, steps) =>
      some (payload, steps ++ [{ side := .left, siblingHash := left.root h }])
    | none => none
  | _, _ => none

theorem computeAuditRoot_append (h : ByteHashFn) (curr : List UInt8)
    (p1 p2 : List AuditStep) :
    computeAuditRoot h curr (p1 ++ p2) =
      computeAuditRoot h (computeAuditRoot h curr p1) p2 := by
  induction p1 generalizing curr with
  | nil => rfl
  | cons step rest ih =>
    simp only [List.cons_append, computeAuditRoot]
    exact ih _

/-- Completeness: every leaf extracted from a `MerkleTree` passes `verifyInclusionPath`
    against the tree's root hash. -/
theorem inclusion_proof_completeness {h : ByteHashFn} {t : MerkleTree} {pos : TreePath}
    {payload : List UInt8} {path : List AuditStep}
    (hext : t.extractInclusion h pos = some (payload, path)) :
    verifyInclusionPath h (merkleLeafHash h payload) path (t.root h) = true := by
  unfold verifyInclusionPath
  simp only [beq_iff_eq]
  induction t generalizing pos payload path with
  | leaf p =>
    cases pos with
    | here =>
      simp only [MerkleTree.extractInclusion, Option.some.injEq, Prod.mk.injEq] at hext
      obtain ⟨rfl, rfl⟩ := hext
      rfl
    | goLeft _ => simp [MerkleTree.extractInclusion] at hext
    | goRight _ => simp [MerkleTree.extractInclusion] at hext
  | branch left right ihL ihR =>
    cases pos with
    | here => simp [MerkleTree.extractInclusion] at hext
    | goLeft sub =>
      simp only [MerkleTree.extractInclusion] at hext
      cases hsub : left.extractInclusion h sub with
      | none => simp [hsub] at hext
      | some res =>
        simp only [hsub, Option.some.injEq, Prod.mk.injEq] at hext
        obtain ⟨rfl, rfl⟩ := hext
        rw [computeAuditRoot_append, ihL hsub]
        rfl
    | goRight sub =>
      simp only [MerkleTree.extractInclusion] at hext
      cases hsub : right.extractInclusion h sub with
      | none => simp [hsub] at hext
      | some res =>
        simp only [hsub, Option.some.injEq, Prod.mk.injEq] at hext
        obtain ⟨rfl, rfl⟩ := hext
        rw [computeAuditRoot_append, ihR hsub]
        rfl

-- ============================================================================
-- 3. Inclusion-Proof & Full-Tree Root Tamper-Evidence Theorems
-- ============================================================================

/-- Helper: under collision-resistant fixed-length hashing, `computeAuditRoot` is injective
    in the starting digest for any fixed audit path whose sibling hashes have length `n`. -/
theorem computeAuditRoot_injective {h : ByteHashFn} {n : Nat}
    (hcr : ByteHashCollisionResistant h)
    (hfix : FixedDigestLen h n)
    {path : List AuditStep}
    {d1 d2 : List UInt8}
    (hd1 : d1.length = n) (hd2 : d2.length = n)
    (heq : computeAuditRoot h d1 path = computeAuditRoot h d2 path) :
    d1 = d2 := by
  induction path generalizing d1 d2 with
  | nil => exact heq
  | cons step rest ih =>
    simp only [computeAuditRoot] at heq
    cases hside : step.side with
    | left =>
      simp only [hside] at heq
      have hparent := ih (hfix _) (hfix _) heq
      have hpair := merkleNodeHash_injective hcr rfl hparent
      exact hpair.2
    | right =>
      simp only [hside] at heq
      have hparent := ih (hfix _) (hfix _) heq
      have hpair := merkleNodeHash_injective hcr (hd1.trans hd2.symm) hparent
      exact hpair.1

/-- Inclusion proof tamper-evidence: under collision-resistant fixed-length hashing, two leaf
    payloads that verify at the same audit path against the same root MUST be identical. -/
theorem inclusion_proof_tamper_evident {h : ByteHashFn} {n : Nat}
    (hcr : ByteHashCollisionResistant h)
    (hfix : FixedDigestLen h n)
    {p1 p2 : List UInt8} {path : List AuditStep} {expectedRoot : List UInt8}
    (hv1 : verifyInclusionPath h (merkleLeafHash h p1) path expectedRoot = true)
    (hv2 : verifyInclusionPath h (merkleLeafHash h p2) path expectedRoot = true) :
    p1 = p2 := by
  unfold verifyInclusionPath at hv1 hv2
  simp only [beq_iff_eq] at hv1 hv2
  have hleafEq : merkleLeafHash h p1 = merkleLeafHash h p2 :=
    computeAuditRoot_injective hcr hfix (hfix _) (hfix _) (hv1.trans hv2.symm)
  exact merkleLeafHash_injective hcr hleafEq

/-- Full Merkle root tamper-evidence: under RFC 9162 domain-separated collision-resistant
    fixed-length hashing, two trees with the same root hash MUST have identical structure
    and identical leaf payloads everywhere. -/
theorem merkle_root_tamper_evident {h : ByteHashFn} {n : Nat}
    (hcr : ByteHashCollisionResistant h)
    (hfix : FixedDigestLen h n)
    {t1 t2 : MerkleTree}
    (hroot : t1.root h = t2.root h) :
    t1 = t2 := by
  induction t1 generalizing t2 with
  | leaf p1 =>
    cases t2 with
    | leaf p2 =>
      simp only [MerkleTree.root] at hroot
      exact congrArg MerkleTree.leaf (merkleLeafHash_injective hcr hroot)
    | branch l2 r2 =>
      simp only [MerkleTree.root] at hroot
      exact absurd hroot (second_preimage_separation hcr p1 (l2.root h) (r2.root h))
  | branch l1 r1 ihL ihR =>
    cases t2 with
    | leaf p2 =>
      simp only [MerkleTree.root] at hroot
      exact absurd hroot.symm (second_preimage_separation hcr p2 (l1.root h) (r1.root h))
    | branch l2 r2 =>
      simp only [MerkleTree.root] at hroot
      have hlen : (l1.root h).length = (l2.root h).length := by
        rw [MerkleTree.root_length hfix l1, MerkleTree.root_length hfix l2]
      obtain ⟨hl, hr⟩ := merkleNodeHash_injective hcr hlen hroot
      rw [ihL hl, ihR hr]

end ClouseauKernel
