# CAP-Tree Data Model — v0.3 (Draft)

**Status:** Draft
**Date:** 2026-06-11
**Supersedes:** CAP-Tree v0.2 (https://zenbin.org/p/cap-tree-v0.2)
**License:** CC-BY-4.0

CAP-Tree defines Git-like, content-addressed, cryptographically signed file
trees with a verifiable review-and-merge workflow. This document specifies the
**data model and verification rules only**. It is transport-neutral: any
system that can store and retrieve immutable byte strings can host CAP-Tree
objects. The companion document [`http-binding.md`](./http-binding.md)
specifies one concrete transport.

The key words MUST, MUST NOT, SHOULD, SHOULD NOT, and MAY are to be
interpreted as described in RFC 2119.

---

## 1. Design principles

1. **Objects, not infrastructure.** Every protocol concept — commit, branch,
   merge, review request, approval — is a signed, canonically serialized,
   content-addressed object. There is no state machine; the reference chain
   is the state.
2. **Hashes bind history; signatures bind authorship.** Every reference
   between objects carries the SHA-256 hash of the referenced object's
   canonical bytes. A root hash transitively pins the entire history below
   it, exactly as a Git commit hash does.
3. **Servers are couriers, not authorities.** A conforming client MUST be
   able to fully verify any object graph it receives without trusting the
   party that delivered it. See § 9 (Threat model).
4. **Policy is declared, not enforced.** Merge requirements are stated in a
   signed policy object inside the tree itself. Servers do not gate merges;
   clients mechanically evaluate whether a merge satisfies the policy of the
   branch it lands on.
5. **Convention over enforcement, but verification over trust.** Branch
   names and merge etiquette remain conventions. Integrity, authorship, and
   policy conformance are verifiable facts.

## 2. Cryptographic primitives

- **Signing:** Ed25519 (RFC 8032).
- **Hashing:** SHA-256 (FIPS 180-4).
- **Hash encoding:** base64url without padding (RFC 4648 § 5), always 43
  characters for SHA-256.
- **Canonical serialization:** JSON Canonicalization Scheme, JCS (RFC 8785).

### 2.1 Fingerprints

A key's **fingerprint** is:

```
fingerprint = base64url( SHA-256( SPKI-DER(publicKey) ) )
```

where `SPKI-DER` is the DER encoding of the SubjectPublicKeyInfo structure
for the Ed25519 public key. Fingerprints identify actors everywhere in this
specification. Fingerprints are 43-character base64url strings.

### 2.2 Object hashes

Every structured object in this specification has a canonical hash:

```
objectHash = base64url( SHA-256( JCS(object) ) )
```

`JCS(object)` is the RFC 8785 canonicalization of the object **excluding any
signature envelope** (§ 2.4). Blob (file) content is hashed as raw bytes:

```
blobHash = base64url( SHA-256( bytes ) )
```

### 2.3 Object references

All references between objects use the **ObjectRef** structure:

```jsonc
{
  "id":   "string",   // OPTIONAL transport locator hint (e.g. a page ID or URL)
  "hash": "string"    // REQUIRED objectHash or blobHash of the target
}
```

The `hash` field is the identity of the reference. The `id` field is a hint
for retrieval and carries **no authority**: a client MUST verify that
retrieved bytes hash to `hash` and MUST reject the object graph otherwise.
Two ObjectRefs are equal iff their `hash` fields are equal.

### 2.4 Signature envelope

Objects are transmitted inside a signature envelope:

```jsonc
{
  "payload":            { /* the object */ },
  "signerFingerprint":  "base64url, 43 chars",
  "publicKey":          { /* Ed25519 public JWK */ },
  "signature":          "base64url(Ed25519-sign(privateKey, JCS(payload)))"
}
```

Verification of an envelope (normative):

1. Compute `SPKI-DER` of `publicKey`; its fingerprint MUST equal
   `signerFingerprint`.
2. Verify `signature` over `JCS(payload)` with `publicKey`.
3. The object's hash for reference purposes is
   `base64url(SHA-256(JCS(payload)))` — the envelope is NOT hashed.

The envelope is deliberately self-contained: verification requires no key
registry lookup. Transports MAY additionally register keys for discovery.

## 3. Objects

All objects carry `"specVersion": 3`. A client encountering an unknown
`specVersion` MUST NOT attempt to interpret the object and SHOULD surface it
as unverifiable rather than invalid.

### 3.1 TreeRoot

The commit object. A TreeRoot binds a snapshot of content (its entries) to a
position in history (its parents).

```jsonc
{
  "type": "tree-root",
  "specVersion": 3,
  "ownerFingerprint":  "...",          // signer of this root
  "adminFingerprints": ["..."],        // flat delegation, MAY be empty
  "entries":  [ TreeEntry, ... ],      // sorted by path, see § 3.3
  "parents":  [ ObjectRef, ... ],      // [] for a genesis root; 2+ for a merge
  "policy":   Policy | null,           // see § 3.5
  "approvals": [ ObjectRef, ... ],     // review-response refs; REQUIRED non-empty
                                       // semantics only when policy applies (§ 6)
  "message":   "string",
  "timestamp": "ISO 8601 UTC"          // advisory; see § 9
}
```

Rules:

- A **genesis root** has `parents: []`. The hash of the genesis root is the
  **treeId** — the permanent, location-independent identity of the
  repository.
- A root with two or more parents is a **merge root**.
- Roots are immutable. A new version is a new root whose `parents` includes
  the previous root's ObjectRef.
- Every root in a tree MUST be signed by a key whose fingerprint equals the
  `ownerFingerprint` of the genesis root, except across an explicit key
  rotation (§ 7.2).
- `entries` MUST be sorted by `path` ascending, comparing UTF-8 bytes. This
  makes the canonical form of two equal snapshots identical.

### 3.2 Tree (subtree)

A pure content node, hashed like a Git tree object. Subtrees carry no
history, ownership, or policy — only entries.

```jsonc
{
  "type": "tree",
  "specVersion": 3,
  "entries": [ TreeEntry, ... ]   // sorted by path
}
```

A subtree's hash transitively pins everything beneath it, so deep trees do
not require flat entry lists in the root, and unchanged subtrees are shared
between versions by hash.

### 3.3 TreeEntry

```jsonc
{
  "path": "string",          // single segment, see § 4
  "kind": "blob" | "tree",
  "ref":  ObjectRef          // blobHash for blobs, objectHash for subtrees
}
```

Note `path` in v0.3 is a **single path segment** (a name within its parent
tree), not a slash-separated path: nesting is expressed by subtree objects.
A root or tree MUST NOT contain two entries with the same `path`. Deletion
is expressed by absence: an entry present in a parent root and absent in a
child is deleted. Renames are not tracked; clients MAY infer them by hash
equality.

### 3.4 Refs

Branch and tag state, maintained as a **signed hash chain** so that history
rewrites of the mutable layer are detectable.

```jsonc
{
  "type": "refs",
  "specVersion": 3,
  "treeId":   "hash of genesis root",
  "seq":      1,                       // strictly increasing integer
  "prev":     "objectHash | null",     // hash of previous refs object; null iff seq == 1
  "branches": { "main": ObjectRef, ... },
  "tags":     { "v1.0": ObjectRef, ... },
  "timestamp": "ISO 8601 UTC"
}
```

Rules:

- Refs objects MUST be signed by the current tree owner.
- `seq` MUST increase by exactly 1 from `prev`'s `seq`; `prev` MUST be the
  hash of the refs object with `seq - 1`.
- Every ObjectRef in `branches`/`tags` MUST point to a TreeRoot whose
  history (parent chain) contains the genesis root identified by `treeId`.
- Force-pushes are permitted — a refs update MAY move a branch to a root
  that is not a descendant of its previous value — but they are
  **detectable**: a client that has previously observed refs `seq = n` MUST
  treat any divergent object claiming `seq <= n` as evidence of equivocation
  by the owner or the transport, and SHOULD surface it.

### 3.5 Policy

Declared merge requirements, carried inside the TreeRoot it governs.

```jsonc
{
  "requiredApprovals": 1,              // integer >= 0
  "reviewers":  [ "fingerprint", ... ],// approvals MUST come from this set;
                                       // empty array means any non-author key counts
  "selfReview": false                  // may the root's signer approve their own merge
}
```

A policy governs merges **landing on top of the root that carries it**: when
verifying a merge root M, the applicable policy is the `policy` of M's
**first parent** (the target branch tip). `policy: null` means no
requirements (any merge by the owner verifies).

### 3.6 ReviewRequest

```jsonc
{
  "type": "review-request",
  "specVersion": 3,
  "root":      ObjectRef,        // the TreeRoot being proposed
  "target":    ObjectRef,        // the TreeRoot it is proposed onto
  "authorFingerprint":    "...",
  "reviewerFingerprint":  "...",
  "message":   "string",
  "timestamp": "ISO 8601 UTC"
}
```

### 3.7 ReviewResponse

```jsonc
{
  "type": "review-response",
  "specVersion": 3,
  "request":  ObjectRef,         // the ReviewRequest
  "root":     ObjectRef,         // MUST equal request.root — approves these bytes
  "outcome":  "approved" | "changes-requested" | "commented",
  "reviewerFingerprint": "...",
  "message":   "string",
  "timestamp": "ISO 8601 UTC"
}
```

Because `root` carries a hash, an approval is bound to exact content: it
cannot be replayed against a different root that reuses the request's `id`.
A ReviewResponse MUST be signed by `reviewerFingerprint`.

There is no separate merge message type: **a merge is a TreeRoot** with two
or more parents and (where policy applies) a non-empty `approvals` array.

## 4. Path rules

- Path segments are UTF-8, normalized to Unicode NFC before hashing or
  comparison.
- A segment MUST NOT be empty, `"."`, or `".."`, MUST NOT contain `"/"`,
  `"\"`, or NUL, and MUST NOT exceed 255 bytes.
- Comparison is byte-exact after NFC normalization (case-sensitive).
- Clients that materialize trees to a filesystem MUST treat any violation
  of these rules as an error, not a warning (path-traversal defense).

## 5. Large content

A blob larger than the transport's practical object limit SHOULD be
published as a **chunk manifest**:

```jsonc
{
  "type": "chunks",
  "specVersion": 3,
  "totalBytes": 123456789,
  "chunks": [ ObjectRef, ... ]   // ordered; each ref.hash is the blobHash of the chunk bytes
}
```

A TreeEntry pointing at a chunk manifest uses `kind: "blob"`; its
`ref.hash` is the objectHash of the manifest. The logical content hash of
the file is defined as the manifest's objectHash. Clients MUST verify each
chunk against its ref and the assembled length against `totalBytes`.

## 6. Verification algorithm (normative)

### 6.1 Verify an object

1. Verify the signature envelope (§ 2.4).
2. Check `specVersion` is supported.
3. Check structural validity for the object's `type` (§ 3).

### 6.2 Verify a root chain

Given a TreeRoot R and trust in a treeId T:

1. Verify R (§ 6.1).
2. Walk `parents` recursively, fetching each referenced root and verifying
   that its canonical bytes hash to the reference's `hash`. Any mismatch
   invalidates R and everything above it.
3. The walk MUST reach a genesis root (`parents: []`) whose objectHash
   equals T.
4. Every root on the walk MUST be signed by the genesis
   `ownerFingerprint`, or by a successor key introduced by an explicit
   rotation root (§ 7.2) at or below that point in history.
5. For each entry, on retrieval, verify content against `ref.hash`
   (recursively for subtrees and chunk manifests).

### 6.3 Verify a merge against policy

Given a merge root M (≥ 2 parents):

1. Verify M's chain (§ 6.2).
2. Let P = the `policy` of M's first parent. If P is null, M verifies.
3. Resolve each ObjectRef in `M.approvals` to a ReviewResponse; verify each
   (§ 6.1) and that its bytes hash to the reference.
4. Each counted approval MUST satisfy all of:
   - `outcome == "approved"`;
   - `response.root.hash` equals the hash of one of M's non-first parents
     (the content being merged);
   - signed by a fingerprint in `P.reviewers` (or any non-author key if
     `P.reviewers` is empty);
   - if `P.selfReview` is false, the signer is not M's signer.
5. Count at most one approval per distinct reviewer fingerprint. M
   **satisfies policy** iff the count ≥ `P.requiredApprovals`.

A merge that fails policy is still a valid object — clients MUST be able to
display it — but conforming clients MUST mark it as **policy-violating**
and MUST NOT present it as approved.

### 6.4 Verify a refs chain

1. Verify the refs object (§ 6.1); signer MUST be the current owner per
   § 6.2 rule 4.
2. If a previously observed refs object exists for this treeId, the new
   object's `seq` MUST be greater; on conflict at equal `seq` with
   different hashes, flag equivocation.
3. Verify each branch/tag target's chain reaches `treeId` (§ 6.2).

## 7. Lifecycle operations

### 7.1 Fork

Any key MAY create a new genesis root whose entries reference another
tree's blobs and subtrees by hash. This is a new tree with a new treeId and
independent ownership. No permission is required or possible — content
hashes are public facts.

### 7.2 Key rotation

The owner publishes a **rotation root**: a TreeRoot, signed by the *old*
key, whose payload includes
`"rotateTo": "newFingerprint"`. All subsequent roots MUST be signed by the
new key. Verifiers treat the rotation root as the handover point (§ 6.2
rule 4). A rotation root MAY carry no entry changes.

### 7.3 Admin revocation

Forward-only, as in v0.2: the owner publishes a new root with the admin's
fingerprint removed from `adminFingerprints`. History is never rewritten;
the revoked admin's prior contributions remain pinned by hash.

## 8. What's not required

Carried forward from v0.2, deliberately:

- No new cryptography — Ed25519 + SHA-256 only.
- No state machine — the reference chain is the state.
- No conflict-resolution engine — entries are immutable; clients diff.
- No comment system — `review-response` with `outcome: "commented"`.
- No server-side approval gate — policy conformance is client-verified
  (§ 6.3); transports MAY additionally refuse to store policy-violating
  merges, but clients MUST NOT rely on that.

## 9. Threat model

CAP-Tree distinguishes what a malicious or compromised transport **can**
and **cannot** do against a conforming client.

A malicious transport CAN:

- **Withhold** objects (denial of service / selective availability).
- **Present stale refs** — show an old refs object. Bounded by the refs
  chain: it cannot present two *different* refs at the same `seq` without
  detectable equivocation, and it cannot fabricate newer ones.
- **Observe** everything: this specification provides no confidentiality.
  All objects are assumed public. (Encrypted-blob profiles are future work.)
- **Refuse writes** arbitrarily.

A malicious transport CANNOT (without breaking SHA-256 or Ed25519):

- Forge or alter any object — content is hash-pinned, authorship is signed.
- Rewrite history — parent references pin ancestors by hash.
- Forge approvals or replay an approval against different content —
  responses sign the root hash they approve.
- Impersonate an owner, admin, or reviewer.

A malicious **owner** CAN force-push (move refs to a divergent root) — this
is a feature — but cannot do so *silently* against clients that retain the
last-seen refs `seq`, and cannot alter any root already referenced by hash.

Timestamps throughout are **claims by the signer**, not facts. Clients MUST
NOT use timestamps for ordering decisions; ordering comes from the parent
and refs chains. Replay protection of transport requests is a binding
concern (see `http-binding.md` § replay).

## 10. Versioning

- Breaking changes to object structure increment `specVersion`.
- Objects of different specVersions MAY coexist in one tree's history
  (e.g. across a long-lived repository); verification rules are those of
  each object's own version.
- This document is versioned with the spec; normative changes require a
  version bump and a changelog entry.

## 11. Changes from v0.2

See [`CHANGES-v0.2-to-v0.3.md`](../CHANGES-v0.2-to-v0.3.md).

## 12. Test vectors

Machine-readable vectors — a fixed keypair, fingerprint, canonical
serializations, object hashes, and signatures for every object type — live
in [`/test-vectors`](../test-vectors/). An implementation MUST reproduce
all of them. Vectors are regenerated by `node test-vectors/generate.mjs`.
