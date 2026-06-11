# CAP-Tree HTTP Binding — v0.3 (Draft)

**Status:** Draft
**Date:** 2026-06-11
**Companion to:** [`data-model.md`](./data-model.md)
**License:** CC-BY-4.0

This document specifies one transport for CAP-Tree objects: a signed HTTP
API. A server implementing this binding is called a **host**. The data
model is authoritative; nothing in this binding adds trust. A client MUST
apply the data-model verification rules (data-model § 6) to everything a
host returns, regardless of what the host claims to have validated.

ZenBin (zenbin.org) is the first host implementation. This binding is
written so that any party can implement a host; conformance is defined by
the test vectors and the endpoint behavior below, not by compatibility with
any one deployment.

The key words MUST, SHOULD, and MAY are per RFC 2119.

---

## 1. Discovery

A host MUST serve:

```
GET /.well-known/cap-tree.json
```

```jsonc
{
  "protocol": "cap-tree",
  "specVersion": 3,
  "endpoints": {
    "objects":  "/v1/objects",
    "trees":    "/v1/trees",
    "keys":     "/v1/keys"
  },
  "maxObjectBytes": 10485760,        // advisory; see data-model § 5 for chunking
  "operator": "string"               // human-readable operator identity
}
```

## 2. Identity and request signing

Actors are Ed25519 fingerprints (data-model § 2.1). Hosts MAY require key
registration before accepting writes:

```
POST /v1/keys/register        body: { "publicJwk": { ... } }
```

Registration is a host-local anti-abuse measure. It confers **no protocol
authority**: object validity never depends on registration state.

### 2.1 Signed requests

Every write request MUST carry:

| Header             | Value                                          |
|--------------------|------------------------------------------------|
| `CAP-Key-Id`       | signer fingerprint                             |
| `CAP-Timestamp`    | ISO 8601 UTC                                   |
| `CAP-Nonce`        | unique string, ≥ 16 bytes of entropy           |
| `Content-Digest`   | `sha-256=:{base64(SHA-256(body))}:` (RFC 9530) |
| `CAP-Signature`    | base64url Ed25519 signature                    |

The signature is computed over the newline-joined canonical string:

```
METHOD
PATH (including query string, if any)
TIMESTAMP
NONCE
CONTENT-DIGEST
```

Hosts MUST reject requests whose timestamp is outside a ±300-second window
of server time, and MUST reject nonce reuse within that window (replay
protection). Read endpoints are unauthenticated unless the host chooses
otherwise.

`X-Zenbin-*` header names are recognized as legacy aliases; `CAP-*` takes
priority. New implementations MUST send `CAP-*`.

## 3. Object storage

Objects are stored and retrieved **by hash**. The hash is the address;
there is no host-controlled namespace in the protocol layer.

### 3.1 Publish

```
POST /v1/objects
Content-Type: application/vnd.cap-tree+json
body: signature envelope (data-model § 2.4)
```

Host behavior (MUST):

1. Verify the envelope signature and fingerprint.
2. Compute `objectHash = base64url(SHA-256(JCS(payload)))`.
3. If an object already exists at that hash, return `200` with the existing
   record (publishing is idempotent).
4. Perform type-specific validation (§ 5).
5. Store immutably; return `201`:

```jsonc
{ "hash": "...", "url": "https://host/v1/objects/{hash}", "received": "ISO 8601" }
```

Blobs are published the same way with
`Content-Type: application/octet-stream`; the address is the blobHash of
the raw bytes. The signing headers (§ 2.1) authenticate the uploader.

### 3.2 Retrieve

```
GET /v1/objects/{hash}            → envelope or raw bytes, exactly as stored
```

The client recomputes the hash of what it receives. A host MAY also expose
human-readable rendered views (HTML pages, etc.); those are presentation,
not protocol.

## 4. Tree endpoints (read-only conveniences)

All of these are derivable client-side from § 3; hosts provide them as
indexes. Responses carry full ObjectRefs (hashes included) so that every
hop is verifiable.

```
GET /v1/trees/{treeId}                       → latest known refs envelope
GET /v1/trees/{treeId}/refs                  → same
GET /v1/trees/{treeId}/refs/history?since=…  → refs chain, newest first
GET /v1/trees/{treeId}/roots/{rootHash}      → root envelope
GET /v1/trees/{treeId}/roots/{rootHash}/history?limit=… → ancestor walk
GET /v1/trees/{treeId}/resolve?root={rootHash}&path=a/b/c → entry ObjectRef
GET /v1/reviews?tree={treeId}&type=review-request&recipient={fp}&outcome=…
                                             → review message envelopes
```

`{treeId}` is the genesis root hash (data-model § 3.1). Hosts MAY support
additional filters. Pagination uses `next_cursor`.

## 5. Host-side validation

A host MUST reject (`422`) on publish:

- envelope signature failures;
- a `tree-root` whose `parents` reference roots the host cannot resolve
  **and verify** against the supplied hashes;
- a non-genesis `tree-root` signed by a key other than the tree's current
  owner (per data-model § 6.2 rule 4);
- a `refs` object that is not owner-signed, or whose `seq`/`prev` do not
  extend the host's stored chain;
- structural violations of the data model (sorting, path rules, fingerprint
  formats).

A host MUST NOT reject a merge root solely for failing the declared policy
(data-model § 6.3): policy conformance is a client-side verdict. A host MAY
annotate query responses with its own policy evaluation, which clients MUST
treat as advisory.

These checks improve hygiene but are **not load-bearing**: clients verify
everything independently. A host that skips them harms only its own users'
latency, not the protocol's integrity.

## 6. Authorization matrix

| Action                        | Owner | Admin | Reviewer | Anyone |
|-------------------------------|:-----:|:-----:|:--------:|:------:|
| Publish genesis root          |   ✓   |   —   |    —     |   ✓*   |
| Publish new root / merge root |   ✓   |   —   |    —     |   —    |
| Publish blob / subtree        |   ✓   |   ✓   |    —     |   —    |
| Update refs                   |   ✓   |   —   |    —     |   —    |
| Publish review messages       |   ✓   |   ✓   |    ✓     |   ✓†   |
| Fork (new genesis, same blobs)|   ✓   |   ✓   |    ✓     |   ✓    |

\* Anyone can create a *new* tree. † Anyone may publish a `review-response`
with `outcome: "commented"`; whether it counts toward policy is determined
by the policy's `reviewers` set, not by the host.

Admin status is determined solely by `adminFingerprints` in the current
branch tip — the root manifest is the ACL.

## 7. Errors

| Status | Meaning                                            |
|--------|----------------------------------------------------|
| 401    | Missing/invalid signature headers                  |
| 403    | Signer not authorized for this action (§ 6)        |
| 404    | Unknown hash / treeId                              |
| 409    | Refs chain conflict (stale `seq`/`prev`)           |
| 413    | Object exceeds `maxObjectBytes` — chunk it         |
| 422    | Validation failure (§ 5), body explains            |
| 429    | Rate limited                                       |

Quotas, billing, and account plans are host business concerns and are
**out of scope** for this specification. A host that limits service MUST
do so with standard HTTP semantics (`429`, `402`) and MUST NOT alter
protocol behavior based on plan.

## 8. Conformance

A host is conformant iff:

1. It serves the discovery document (§ 1).
2. It round-trips every object in `/test-vectors` byte-exactly and
   addresses each at its vector-stated hash.
3. It enforces § 5 validation and § 2.1 replay protection.
4. Two independent client implementations can interoperate through it on
   the full lifecycle: genesis → commit ×3 → branch → review request →
   approval → merge → refs update → clone-and-verify.

A future `conformance/` suite in this repository will automate checks 1–3
against any base URL.
