/-
  Canonical wire encoding and non-malleability  (audit finding M-1).

  Properties.lean proves the abstract algorithm over a *full positional* sibling
  list. The implementations ship a *compressed* proof: default-empty siblings are
  omitted and marked by a bitmap, and the canonicality rule (audit M-1) forbids
  encoding a default sibling explicitly. This file models that encoding and proves
  it admits at most one accepting proof per root — i.e. the proof is
  **non-malleable**, the property the M-1 fix enforces in all four implementations.

  A compressed sibling is `none` (the default, carried by the bitmap and omitted
  from the wire) or `some h` (an explicit frontier sibling). `defs` lists the
  default sibling value at each position.
-/
import SparseMerkleSpec.Defs
import SparseMerkleSpec.Properties

namespace SparseMerkle

/-- Reconstruction is injective in the sibling list: for a fixed key path and
    leaf, a given root determines the full positional sibling list uniquely —
    no two distinct sibling lists reconstruct the same root. -/
theorem reconstruct_inj (leaf : Hash) :
    ∀ (k : List Bool) (s1 s2 : List Hash),
      s1.length = k.length → s2.length = k.length →
      reconstruct k s1 leaf = reconstruct k s2 leaf → s1 = s2 := by
  intro k
  induction k with
  | nil =>
    intro s1 s2 h1 h2 _
    cases s1 with
    | nil =>
      cases s2 with
      | nil => rfl
      | cons _ _ => simp at h2
    | cons _ _ => simp at h1
  | cons b bs ih =>
    intro s1 s2 h1 h2 heq
    cases s1 with
    | nil => simp at h1
    | cons x xs =>
      cases s2 with
      | nil => simp at h2
      | cons y ys =>
        have hx : xs.length = bs.length := by
          simp only [List.length_cons] at h1; omega
        have hy : ys.length = bs.length := by
          simp only [List.length_cons] at h2; omega
        cases b with
        | false =>
          simp only [reconstruct] at heq
          have hp := hnode_inj heq
          have ht := ih xs ys hx hy hp.1
          rw [ht, hp.2]
        | true =>
          simp only [reconstruct] at heq
          have hp := hnode_inj heq
          have ht := ih xs ys hx hy hp.2
          rw [ht, hp.1]

/-- A compressed sibling: `none` = default (bitmap, omitted), `some h` = explicit. -/
abbrev CSib := Option Hash

/-- Decode a compressed proof against its per-position defaults. -/
def decode : List CSib → List Hash → List Hash
  | [],           _       => []
  | none :: cp,   d :: ds => d :: decode cp ds
  | some h :: cp, _ :: ds => h :: decode cp ds
  | none :: _,    []      => []
  | some _ :: _,  []      => []

/-- Canonicality (audit M-1): each position is either the default (`none`) or an
    explicit sibling that is NOT equal to the default; the compressed length is
    pinned to the defaults length. -/
def canonical : List CSib → List Hash → Prop
  | [],           []      => True
  | none :: cp,   _ :: ds => canonical cp ds
  | some h :: cp, d :: ds => h ≠ d ∧ canonical cp ds
  | _,            _       => False

/-- A canonical proof decodes to a list as long as its defaults list. -/
theorem decode_length :
    ∀ (cp : List CSib) (defs : List Hash), canonical cp defs →
      (decode cp defs).length = defs.length := by
  intro cp defs
  induction defs generalizing cp with
  | nil =>
    intro hc
    cases cp with
    | nil => rfl
    | cons c cp' => cases c <;> simp only [canonical] at hc
  | cons d ds ih =>
    intro hc
    cases cp with
    | nil => simp only [canonical] at hc
    | cons c cp' =>
      cases c with
      | none =>
        simp only [canonical] at hc
        simp only [decode, List.length_cons, ih cp' hc]
      | some h =>
        simp only [canonical] at hc
        simp only [decode, List.length_cons, ih cp' hc.2]

/-- Non-malleability of the encoding: two canonical compressed proofs that decode
    to the same sibling list are identical — encoding a default explicitly is
    rejected by `canonical`, so each sibling list has exactly one canonical form. -/
theorem decode_canonical_inj :
    ∀ (cp1 cp2 : List CSib) (defs : List Hash),
      canonical cp1 defs → canonical cp2 defs →
      decode cp1 defs = decode cp2 defs → cp1 = cp2 := by
  intro cp1 cp2 defs
  induction defs generalizing cp1 cp2 with
  | nil =>
    intro h1 h2 _
    cases cp1 with
    | nil =>
      cases cp2 with
      | nil => rfl
      | cons c cp => cases c <;> simp only [canonical] at h2
    | cons c cp => cases c <;> simp only [canonical] at h1
  | cons d ds ih =>
    intro h1 h2 hdec
    cases cp1 with
    | nil => simp only [canonical] at h1
    | cons c1 cp1' =>
      cases cp2 with
      | nil => simp only [canonical] at h2
      | cons c2 cp2' =>
        cases c1 with
        | none =>
          cases c2 with
          | none =>
            simp only [decode] at hdec
            injection hdec with _ htail
            rw [ih cp1' cp2' h1 h2 htail]
          | some h2v =>
            simp only [decode] at hdec
            injection hdec with hhead _
            simp only [canonical] at h2
            exact absurd hhead.symm h2.1
        | some h1v =>
          cases c2 with
          | none =>
            simp only [decode] at hdec
            injection hdec with hhead _
            simp only [canonical] at h1
            exact absurd hhead h1.1
          | some h2v =>
            simp only [decode] at hdec
            injection hdec with hhead htail
            simp only [canonical] at h1 h2
            rw [hhead, ih cp1' cp2' h1.2 h2.2 htail]

/-- **Non-malleability.** For a fixed key path and leaf, at most one canonical
    compressed proof reconstructs a given root: if two canonical proofs produce
    the same root, they are identical. This is the spec-level statement of the
    M-1 fix that is enforced (and regression-tested) in all four implementations. -/
theorem nonmalleable (k : List Bool) (leaf : Hash) (defs : List Hash)
    (hlen : defs.length = k.length)
    (cp1 cp2 : List CSib)
    (h1 : canonical cp1 defs) (h2 : canonical cp2 defs)
    (hroot : reconstruct k (decode cp1 defs) leaf = reconstruct k (decode cp2 defs) leaf) :
    cp1 = cp2 := by
  have l1 : (decode cp1 defs).length = k.length := by rw [decode_length cp1 defs h1, hlen]
  have l2 : (decode cp2 defs).length = k.length := by rw [decode_length cp2 defs h2, hlen]
  have hsib := reconstruct_inj leaf k (decode cp1 defs) (decode cp2 defs) l1 l2 hroot
  exact decode_canonical_inj cp1 cp2 defs h1 h2 hsib

end SparseMerkle
