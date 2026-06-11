# Changes from CAP-Tree v0.2 to v0.3

v0.3 is a breaking revision. Its goal is to make the protocol's security
claims true by construction and to separate the protocol from any single
host. Every change below is one of three moves: *pin a hash*, *sign a
sequence*, or *write down the rule*.

## Trust anchor

- **Hash-pinned references everywhere.** All references (`parents`,
  entries, approvals, branches, tags, review messages) are now
  `ObjectRef {id?, hash}` instead of bare page IDs. The parent chain
  transitively pins all of history; server immutability promises become
  defense-in-depth instead of the whole defense. *(v0.2: `parents` and
  `CAP-References` carried page IDs only.)*
- **Canonical serialization specified.** JCS (RFC 8785) over every
  structured object. Object identity is the hash of canonical bytes.
  *(v0.2: unspecified; the reference client hashed pretty-printed JSON
  embedded in an `html` field.)*
- **treeId is the genesis root hash.** Repository identity is
  content-derived and location-independent. *(v0.2: tree identity was the
  initial root's server-assigned page ID — a host-controlled, globally
  collidable namespace.)*
- **Refs are a signed hash chain** (`seq` + `prev`). Force-pushes remain
  legal but become detectable; equivocation at the same `seq` is provable.
  *(v0.2: refs were a single mutable page with no tamper-evidence.)*
- **Signature envelope defined** and self-contained (carries the public
  key); verification requires no key-registry trust.

## Review and merge

- **Declared, verifiable merge policy.** A `policy` object
  (`requiredApprovals`, `reviewers`, `selfReview`) rides in the TreeRoot;
  clients mechanically evaluate merges against the policy of the target
  branch tip. Policy-violating merges are valid objects but MUST be marked.
  *(v0.2: approval counting was "client-side policy" with no declared
  policy to count against.)*
- **Approvals are content-bound.** A `review-response` signs the root hash
  it approves; approvals cannot be replayed against different content.
- **Merge is just a TreeRoot** with ≥ 2 parents and an `approvals` array.
  The separate `CAP-Type: merge` message is gone.
- **Normative verification algorithm** (data-model § 6) — object, chain,
  merge-vs-policy, refs chain — specified step-by-step for client-side
  implementation. `POST /v1/verify` as a trusted server oracle is removed.

## Protocol/service separation

- **Spec split** into a transport-neutral data model and an HTTP binding.
  Hosts are couriers; conformance is defined by test vectors and endpoint
  behavior, not compatibility with zenbin.org.
- **Objects addressed by hash** (`/v1/objects/{hash}`), not by slug.
  Slug collisions and host-owned namespaces are gone from the protocol
  layer.
- **Billing/quotas removed from the spec.** Host business concerns use
  standard HTTP semantics and cannot alter protocol behavior.
- **Discovery document** at `/.well-known/cap-tree.json`.
- **Headers renamed** `X-Zenbin-*` → `CAP-*` (legacy aliases recognized).

## Data model gaps closed

- **Subtrees hashed like Git tree objects** — pure `tree` nodes; entries
  hold single path segments; unchanged subtrees are structurally shared.
  *(v0.2: flat slash-separated paths in the root.)*
- **Path canonicalization rules** (NFC, forbidden segments, byte-exact
  comparison) — including the path-traversal defense for materializing
  clients.
- **Chunk manifests** for large content.
- **Deletion semantics stated explicitly** (absence in child = deleted).
- **Key rotation** via an old-key-signed rotation root with `rotateTo`.
- **Entry ordering mandated** (sorted by path) so equal snapshots have
  equal hashes.

## Process

- **Threat-model section** (data-model § 9): what a malicious host can and
  cannot do, what a malicious owner can do, timestamps as claims.
- **RFC 2119 normative language** throughout.
- **Machine-readable test vectors** with a regeneration script; conformance
  defined against them.
- **Versioning rules:** breaking object changes bump `specVersion`; mixed
  versions may coexist in one tree's history.

## Explicitly unchanged

- Ed25519 + SHA-256 only; no new cryptography.
- One owner, flat admin delegation; the root manifest is the ACL.
- No state machine, no conflict engine, no comment system, no server-side
  approval gate.
- Forward-only revocation; history is never rewritten.
- Branch names and merge etiquette remain conventions.
