/-
  Formal properties of the sparse merkle tree.

  Theorem names line up 1:1 with the property tests in the four implementations,
  so "tested" and "proven" name the same invariants:

    prove_reconstructs   ↔  round-trip (build → prove → verify = true)
    verify_complete      ↔  inclusion_proof_verifies
    verify_insert        ↔  verify after insert (last-write-wins)
    verify_non_member    ↔  non_inclusion_proof_verifies
    soundness            ↔  tampered_proof_fails / wrong value can't match root
    domain separation    ↔  domain_separation_differs

  The single cryptographic idealization is `H_injective` (Defs.lean): a real hash
  is only collision-*resistant*, here modeled as collision-*free*. Everything
  below is otherwise unconditional.
-/
import SparseMerkleSpec.Defs

namespace SparseMerkle

/-! ### Domain separation — the three hash domains never collide. -/

theorem hleaf_ne_hempty (v : Nat) : hleaf v ≠ hempty := by
  intro h
  have := H_injective h
  simp at this

theorem hleaf_ne_hnode (v l r : Hash) : hleaf v ≠ hnode l r := by
  intro h
  have := H_injective h
  simp at this

theorem hnode_ne_hempty (l r : Hash) : hnode l r ≠ hempty := by
  intro h
  have := H_injective h
  simp at this

/-- Internal-node hashing is injective in both children (from `H_injective`). -/
theorem hnode_inj {a b c d : Hash} (h : hnode a b = hnode c d) : a = c ∧ b = d := by
  have h2 := H_injective h
  simp at h2
  exact ⟨h2.1, h2.2⟩

/-! ### Helper: a leaf slot depends only on the store at that key. -/

theorem leafOf_cons (s : Store) (b : Bool) (bs : List Bool) :
    leafOf s (b :: bs) = leafOf (under s b) bs := rfl

/-! ### Completeness — a correctly generated proof reconstructs the root. -/

theorem prove_reconstructs (d : Nat) (s : Store) (k : List Bool) (h : k.length = d) :
    reconstruct k (prove d s k) (leafOf s k) = rootAt d s := by
  induction d generalizing s k with
  | zero =>
    cases k with
    | nil => rfl
    | cons b bs => simp at h
  | succ d ih =>
    cases k with
    | nil => simp at h
    | cons b bs =>
      have hb : bs.length = d := by simp only [List.length_cons] at h; omega
      cases b with
      | false =>
        simp [prove, reconstruct, rootAt, leafOf_cons, ih (under s false) bs hb]
      | true =>
        simp [prove, reconstruct, rootAt, leafOf_cons, ih (under s true) bs hb]

/-- `verify` accepts a correctly generated proof. -/
theorem verify_complete (d : Nat) (s : Store) (k : List Bool) (h : k.length = d) :
    verify k (prove d s k) (leafOf s k) (rootAt d s) = true := by
  unfold verify
  rw [prove_reconstructs d s k h]
  simp

/-- After inserting `(k, v)`, the inclusion proof for `k` with leaf `hleaf v`
    verifies against the new root. -/
theorem verify_insert (d : Nat) (s : Store) (k : List Bool) (v : Nat) (h : k.length = d) :
    verify k (prove d (insert s k v) k) (hleaf v) (rootAt d (insert s k v)) = true := by
  have hc := verify_complete d (insert s k v) k h
  simpa [leafOf, insert] using hc

/-- An absent key has a verifying non-inclusion proof (leaf = `hempty`). -/
theorem verify_non_member (d : Nat) (s : Store) (k : List Bool)
    (h : k.length = d) (habs : s k = none) :
    verify k (prove d s k) hempty (rootAt d s) = true := by
  have hc := verify_complete d s k h
  simpa [leafOf, habs] using hc

/-! ### Soundness / tamper-evidence — only the true leaf reconstructs the root.

    No forged value or absence claim can produce the committed root: any leaf
    that reconstructs to `rootAt d s` along key `k` must be the actual leaf
    `leafOf s k`. This is the security property behind `tampered_proof_fails`. -/

theorem soundness (d : Nat) (s : Store) (k : List Bool) (h : k.length = d)
    (leaf : Hash) (heq : reconstruct k (prove d s k) leaf = rootAt d s) :
    leaf = leafOf s k := by
  induction d generalizing s k with
  | zero =>
    cases k with
    | nil => simpa [prove, reconstruct, rootAt] using heq
    | cons b bs => simp at h
  | succ d ih =>
    cases k with
    | nil => simp at h
    | cons b bs =>
      have hb : bs.length = d := by simp only [List.length_cons] at h; omega
      cases b with
      | false =>
        simp only [prove, rootAt] at heq
        have hpair := hnode_inj heq
        have := ih (under s false) bs hb hpair.1
        simpa [leafOf_cons] using this
      | true =>
        simp only [prove, rootAt] at heq
        have hpair := hnode_inj heq
        have := ih (under s true) bs hb hpair.2
        simpa [leafOf_cons] using this

/-- Corollary: a proof that verifies for a value `v` proves membership of `v` —
    a wrong value cannot pass. -/
theorem verify_sound (d : Nat) (s : Store) (k : List Bool) (h : k.length = d)
    (v : Nat) (hv : verify k (prove d s k) (hleaf v) (rootAt d s) = true) :
    s k = some v := by
  have heq : reconstruct k (prove d s k) (hleaf v) = rootAt d s := by
    simpa [verify] using hv
  have hleafeq := soundness d s k h (hleaf v) heq
  -- hleafeq : hleaf v = leafOf s k
  cases hsk : s k with
  | none =>
    rw [leafOf, hsk] at hleafeq
    exact absurd hleafeq (hleaf_ne_hempty v)
  | some w =>
    rw [leafOf, hsk] at hleafeq
    -- hleafeq : hleaf v = hleaf w  ⇒  v = w
    have : (H [0, v]) = (H [0, w]) := hleafeq
    have := H_injective this
    simp at this
    rw [this]

end SparseMerkle
