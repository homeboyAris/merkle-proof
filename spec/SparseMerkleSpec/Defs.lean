/-
  Formal specification of the sparse merkle tree (definitions).

  The implementations hash real bytes with SHA-256; here we model the hash as an
  injective encoding of word lists. `List Nat` is countable, so an injective
  `H : List Nat → Nat` provably exists — we model collision resistance as the
  *absence* of collisions rather than assuming a falsehood, so the spec stays
  consistent. This is the single cryptographic idealization.

  A real sparse tree stores only populated subtrees, but its root equals the
  root of the fully expanded tree. We therefore compute the root as a recursive
  fold over a `Store` (key → optional value): faithful to the root *value* while
  keeping the proofs structural.
-/
namespace SparseMerkle

/-- Hash values, modeled as naturals. -/
abbrev Hash := Nat

/-- The idealized hash. -/
opaque H : List Nat → Hash

/-- Collision resistance, idealized as injectivity (such an encoding exists). -/
axiom H_injective : ∀ {a b : List Nat}, H a = H b → a = b

/-- Domain-separated hashing: leaf prefix `0`, internal-node prefix `1`,
    empty-leaf marker `2` — mirroring `H(0x00 ‖ …)` / `H(0x01 ‖ …)`. -/
def hleaf (v : Nat) : Hash := H [0, v]
def hnode (l r : Hash) : Hash := H [1, l, r]
def hempty : Hash := H [2]

/-- A key is a path of bits; a store maps keys to optional values. -/
abbrev Store := List Bool → Option Nat

/-- Hash of the leaf slot at key `k`: the value's leaf hash, or the empty
    marker when absent. -/
def leafOf (s : Store) (k : List Bool) : Hash :=
  match s k with
  | some v => hleaf v
  | none   => hempty

/-- Restrict a store under a one-bit prefix. -/
def under (s : Store) (b : Bool) : Store := fun bs => s (b :: bs)

/-- Root of the tree of depth `d` over store `s`. -/
def rootAt : Nat → Store → Hash
  | 0,     s => leafOf s []
  | d + 1, s => hnode (rootAt d (under s false)) (rootAt d (under s true))

/-- Inclusion/non-inclusion proof: the sibling subtree roots along the path,
    top of the tree first. -/
def prove : Nat → Store → List Bool → List Hash
  | 0,     _, _        => []
  | _ + 1, _, []       => []
  | d + 1, s, b :: bs  =>
      if b then rootAt d (under s false) :: prove d (under s true) bs
      else      rootAt d (under s true)  :: prove d (under s false) bs

/-- Reconstruct a root from a leaf hash and the sibling list (top first). -/
def reconstruct : List Bool → List Hash → Hash → Hash
  | [],       _,          leaf => leaf
  | _ :: _,   [],         leaf => leaf
  | b :: bs,  sib :: sibs, leaf =>
      if b then hnode sib (reconstruct bs sibs leaf)
      else      hnode (reconstruct bs sibs leaf) sib

/-- Verify a proof against a claimed root. -/
def verify (k : List Bool) (sibs : List Hash) (leaf root : Hash) : Bool :=
  decide (reconstruct k sibs leaf = root)

/-- Insert (last-write-wins). -/
def insert (s : Store) (k : List Bool) (v : Nat) : Store :=
  fun k' => if k' = k then some v else s k'

end SparseMerkle
