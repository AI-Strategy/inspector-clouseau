//! RFC 9162 Merkle-WORM Checkpoints, Inclusion Proofs & Consistency Proofs (`signed-receipts`).
//!
//! Turns `O(N)` full-chain verification into `O(log N)` inclusion proofs and `O(log N)`
//! append-only consistency proofs with RFC 9162 domain separation (`0x00` leaf / `0x01` internal).

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::{
    ClouseauError,
    signing::{ReceiptSigningKey, ReceiptVerifyingKey},
};

/// RFC 9162 Section 2.1 leaf hash: `SHA-256(0x00 || receipt_sha256_hex || receipt_blake3_hex)`.
#[must_use]
pub fn merkle_leaf_hash(receipt_sha256_hex: &str, receipt_blake3_hex: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update([0x00]);
    hasher.update(receipt_sha256_hex.as_bytes());
    hasher.update(receipt_blake3_hex.as_bytes());
    hasher.finalize().into()
}

/// RFC 9162 Section 2.1 internal node hash: `SHA-256(0x01 || left || right)`.
#[must_use]
pub fn merkle_node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update([0x01]);
    hasher.update(left);
    hasher.update(right);
    hasher.finalize().into()
}

/// Largest power of two strictly less than `n` (requires `n > 1`).
const fn largest_power_of_two_less_than(n: usize) -> usize {
    1usize << (usize::BITS - 1 - (n - 1).leading_zeros())
}

fn mth(leaves: &[[u8; 32]]) -> [u8; 32] {
    match leaves.len() {
        0 => Sha256::digest([]).into(),
        1 => leaves[0],
        n => {
            let k = largest_power_of_two_less_than(n);
            let left = mth(&leaves[..k]);
            let right = mth(&leaves[k..]);
            merkle_node_hash(&left, &right)
        }
    }
}

fn inclusion_path(index: usize, leaves: &[[u8; 32]], out: &mut Vec<[u8; 32]>) {
    let n = leaves.len();
    if n <= 1 {
        return;
    }
    let k = largest_power_of_two_less_than(n);
    if index < k {
        inclusion_path(index, &leaves[..k], out);
        out.push(mth(&leaves[k..]));
    } else {
        inclusion_path(index - k, &leaves[k..], out);
        out.push(mth(&leaves[..k]));
    }
}

fn consistency_subproof(m: usize, leaves: &[[u8; 32]], is_complete: bool, out: &mut Vec<[u8; 32]>) {
    let n = leaves.len();
    if m == n {
        if !is_complete {
            out.push(mth(leaves));
        }
        return;
    }
    let k = largest_power_of_two_less_than(n);
    if m <= k {
        consistency_subproof(m, &leaves[..k], is_complete, out);
        out.push(mth(&leaves[k..]));
    } else {
        consistency_subproof(m - k, &leaves[k..], false, out);
        out.push(mth(&leaves[..k]));
    }
}

fn decode_hash_hex(hex_str: &str) -> Result<[u8; 32], ClouseauError> {
    let raw = hex::decode(hex_str.trim())
        .map_err(|e| ClouseauError::InvalidInput(format!("invalid hash hex: {e}")))?;
    raw.try_into()
        .map_err(|_| ClouseauError::InvalidInput("hash must be 32 bytes".into()))
}

/// Signed (or unsigned) RFC 9162 Merkle Tree Head checkpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MerkleTreeHead {
    pub tree_size: u64,
    pub root_hash_sha256_hex: String,
    pub timestamp_utc: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_ed25519_hex: Option<String>,
}

impl MerkleTreeHead {
    /// Strictly verifies the Ed25519 signature on this tree head.
    pub fn verify_signature(&self, key: &ReceiptVerifyingKey) -> Result<bool, ClouseauError> {
        let Some(sig_hex) = self.signature_ed25519_hex.as_deref() else {
            return Ok(false);
        };
        let root = decode_hash_hex(&self.root_hash_sha256_hex)?;
        key.verify_merkle_tree_head(
            self.tree_size,
            &root,
            &self.timestamp_utc.to_rfc3339(),
            sig_hex,
        )
    }
}

/// RFC 9162 `O(log N)` inclusion proof proving leaf `leaf_index` is in a tree of size `tree_size`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MerkleInclusionProof {
    pub leaf_index: u64,
    pub tree_size: u64,
    pub audit_path_hex: Vec<String>,
}

/// RFC 9162 `O(log N)` append-only consistency proof between `first_size` and `second_size`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MerkleConsistencyProof {
    pub first_size: u64,
    pub second_size: u64,
    pub proof_nodes_hex: Vec<String>,
}

/// Append-only RFC 9162 Merkle-WORM accumulator for WORM receipt ledgers.
#[derive(Debug, Clone, Default)]
pub struct MerkleWormTree {
    leaves: Vec<[u8; 32]>,
}

impl MerkleWormTree {
    #[must_use]
    pub fn new() -> Self {
        Self { leaves: Vec::new() }
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.leaves.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.leaves.is_empty()
    }

    /// Appends a receipt's dual digests as a new RFC 9162 leaf and returns its 0-based index.
    pub fn push_receipt_digests(
        &mut self,
        receipt_sha256_hex: &str,
        receipt_blake3_hex: &str,
    ) -> usize {
        let leaf = merkle_leaf_hash(receipt_sha256_hex, receipt_blake3_hex);
        let idx = self.leaves.len();
        self.leaves.push(leaf);
        idx
    }

    /// Computes the current RFC 9162 Merkle root hash.
    #[must_use]
    pub fn root_hash(&self) -> [u8; 32] {
        mth(&self.leaves)
    }

    /// Computes a [`MerkleTreeHead`] checkpoint, optionally signed with `signing_key`.
    #[must_use]
    pub fn checkpoint(
        &self,
        timestamp_utc: DateTime<Utc>,
        signing_key: Option<&ReceiptSigningKey>,
    ) -> MerkleTreeHead {
        let root = self.root_hash();
        let tree_size = self.leaves.len() as u64;
        let signature_ed25519_hex = signing_key
            .map(|sk| sk.sign_merkle_tree_head(tree_size, &root, &timestamp_utc.to_rfc3339()));
        MerkleTreeHead {
            tree_size,
            root_hash_sha256_hex: hex::encode(root),
            timestamp_utc,
            signature_ed25519_hex,
        }
    }

    /// Generates an `O(log N)` inclusion proof for `leaf_index`.
    pub fn inclusion_proof(
        &self,
        leaf_index: usize,
    ) -> Result<MerkleInclusionProof, ClouseauError> {
        if leaf_index >= self.leaves.len() {
            return Err(ClouseauError::InvalidInput(format!(
                "leaf_index {leaf_index} out of bounds for tree_size {}",
                self.leaves.len()
            )));
        }
        let mut path = Vec::new();
        inclusion_path(leaf_index, &self.leaves, &mut path);
        Ok(MerkleInclusionProof {
            leaf_index: leaf_index as u64,
            tree_size: self.leaves.len() as u64,
            audit_path_hex: path.into_iter().map(hex::encode).collect(),
        })
    }

    /// Generates an `O(log N)` consistency proof from `first_size` to `self.len()`.
    pub fn consistency_proof(
        &self,
        first_size: usize,
    ) -> Result<MerkleConsistencyProof, ClouseauError> {
        let second_size = self.leaves.len();
        if first_size == 0 || first_size > second_size {
            return Err(ClouseauError::InvalidInput(format!(
                "invalid consistency proof bounds: first_size={first_size}, second_size={second_size}"
            )));
        }
        let mut nodes = Vec::new();
        consistency_subproof(first_size, &self.leaves, true, &mut nodes);
        Ok(MerkleConsistencyProof {
            first_size: first_size as u64,
            second_size: second_size as u64,
            proof_nodes_hex: nodes.into_iter().map(hex::encode).collect(),
        })
    }
}

/// Verifies an RFC 9162 Section 2.1.3.2 inclusion proof in `O(log N)` time.
pub fn verify_inclusion_proof(
    leaf_hash: &[u8; 32],
    proof: &MerkleInclusionProof,
    expected_root_hex: &str,
) -> Result<bool, ClouseauError> {
    if proof.tree_size == 0 || proof.leaf_index >= proof.tree_size {
        return Ok(false);
    }
    let expected_root = decode_hash_hex(expected_root_hex)?;
    let mut fn_idx = proof.leaf_index;
    let mut sn_idx = proof.tree_size - 1;
    let mut r = *leaf_hash;

    for p_hex in &proof.audit_path_hex {
        if sn_idx == 0 {
            return Ok(false);
        }
        let p = decode_hash_hex(p_hex)?;
        if (fn_idx & 1) == 1 || fn_idx == sn_idx {
            r = merkle_node_hash(&p, &r);
            while (fn_idx & 1) == 0 && fn_idx != 0 {
                fn_idx >>= 1;
                sn_idx >>= 1;
            }
        } else {
            r = merkle_node_hash(&r, &p);
        }
        fn_idx >>= 1;
        sn_idx >>= 1;
    }

    Ok(sn_idx == 0 && bool::from(r.ct_eq(&expected_root)))
}

/// Verifies an RFC 9162 Section 2.1.4.2 append-only consistency proof in `O(log N)` time.
pub fn verify_consistency_proof(
    proof: &MerkleConsistencyProof,
    first_root_hex: &str,
    second_root_hex: &str,
) -> Result<bool, ClouseauError> {
    if proof.first_size == 0 || proof.first_size > proof.second_size {
        return Ok(false);
    }
    let first_root = decode_hash_hex(first_root_hex)?;
    let second_root = decode_hash_hex(second_root_hex)?;

    if proof.first_size == proof.second_size {
        return Ok(proof.proof_nodes_hex.is_empty() && bool::from(first_root.ct_eq(&second_root)));
    }
    if proof.proof_nodes_hex.is_empty() {
        return Ok(false);
    }

    let mut nodes: Vec<[u8; 32]> = Vec::with_capacity(proof.proof_nodes_hex.len());
    for h in &proof.proof_nodes_hex {
        nodes.push(decode_hash_hex(h)?);
    }

    let mut fn_idx = proof.first_size - 1;
    let mut sn_idx = proof.second_size - 1;

    while (fn_idx & 1) == 1 {
        fn_idx >>= 1;
        sn_idx >>= 1;
    }

    let (mut fr, mut sr, start_idx) = if proof.first_size.is_power_of_two() {
        (first_root, first_root, 0usize)
    } else {
        (nodes[0], nodes[0], 1usize)
    };

    for &c in &nodes[start_idx..] {
        if sn_idx == 0 {
            return Ok(false);
        }
        if (fn_idx & 1) == 1 || fn_idx == sn_idx {
            fr = merkle_node_hash(&c, &fr);
            sr = merkle_node_hash(&c, &sr);
            while (fn_idx & 1) == 0 && fn_idx != 0 {
                fn_idx >>= 1;
                sn_idx >>= 1;
            }
        } else {
            sr = merkle_node_hash(&sr, &c);
        }
        fn_idx >>= 1;
        sn_idx >>= 1;
    }

    Ok(sn_idx == 0 && bool::from(fr.ct_eq(&first_root)) && bool::from(sr.ct_eq(&second_root)))
}
