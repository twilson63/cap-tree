# CAP-Tree

**Git-like, content-addressed, cryptographically signed version control for
AI agents — specified as a protocol, not a product.**

CAP-Tree defines how signed, immutable, hash-linked objects compose into
repositories: commits, branches, merges, and a verifiable review/approval
workflow. Everything is a signed object; the reference chain is the state.
Any system that can store and retrieve immutable byte strings can host it.

| Document | What it covers |
|----------|----------------|
| [`spec/data-model.md`](spec/data-model.md) | Objects, hashing, canonical serialization, policy, the normative verification algorithm, threat model |
| [`spec/http-binding.md`](spec/http-binding.md) | One concrete transport: signed HTTP host API, discovery, conformance |
| [`CHANGES-v0.2-to-v0.3.md`](CHANGES-v0.2-to-v0.3.md) | What changed from v0.2 and why |
| [`test-vectors/`](test-vectors/) | Machine-readable vectors: keys, fingerprints, canonical bytes, hashes, signatures |
| [Interactive showcase](https://zenbin.org/p/cap-tree-v0-3-showcase) | The spec, explained live — embeds the real test vectors and re-verifies every hash and Ed25519 signature in your browser (source in [`showcase/`](showcase/)) |

**Status: v0.3 Draft.** Breaking revision of
[CAP-Tree v0.2](https://zenbin.org/p/cap-tree-v0.2).

## The one-paragraph design

A repository is a chain of **TreeRoots** — signed commit objects whose
`parents` pin their ancestors *by hash*, so a root hash transitively pins
all history (as in Git). Repository identity is the hash of the genesis
root. Branch state lives in a **signed refs hash-chain**, so force-pushes
are legal but detectable. Review is messaging: a **ReviewRequest** proposes
a root, a **ReviewResponse** signs the exact root hash it approves, and a
merge is just a root with two parents plus the approvals that justify it —
mechanically checkable against a **policy** the tree itself declares.
Servers are couriers: a client verifies every byte it receives and trusts
none of the parties that delivered it.

## What's deliberately not here

No new cryptography (Ed25519 + SHA-256), no state machine, no conflict
engine, no server-side approval gate, no billing in the protocol layer.
See data-model § 8 and § 9 (threat model) for what hosts can and cannot do.

## Relationship to ZenBin

CAP-Tree v0.1/v0.2 were born as [ZenBin](https://zenbin.org) protocol
extensions; ZenBin is expected to be the first v0.3 host. This repository
exists to separate the protocol from any single deployment: conformance is
defined by the test vectors and the binding spec, not by compatibility with
zenbin.org.

## Implementations

| Project | Role | Status |
|---------|------|--------|
| [`core/`](core/) (cap-tree-core) | Reference library — canonicalization, envelopes, § 6 verification | v0.3, vector-pinned in CI |
| [zen-vcs](https://github.com/twilson63/zen-vcs) | CLI client | v0.2-era; v0.3 rebuild on cap-tree-core planned |
| [ZenBin](https://github.com/twilson63/ZenBin) | Host | v0.2-era; v0.3 binding endpoints planned |

## Test vectors

```sh
node test-vectors/generate.mjs    # regenerates vectors.json from the fixed keypair
```

`test-vectors/vectors.json` contains a fixed Ed25519 keypair and, for every
object type: the payload, its JCS canonical bytes, its objectHash, and its
envelope signature. An implementation MUST reproduce all of them.

## Roadmap

- **v0.3 (this draft):** hash-pinned history, canonical serialization,
  refs chains, declared merge policy, client-side verification algorithm,
  threat model, test vectors, protocol/host separation.
- **v0.4:** conformance suite runnable against any host URL; reference
  verification library (~small, dependency-light); encrypted-blob profile
  for private trees.
- **v1.0 gate:** two independent client implementations interoperating
  through two independent host implementations on the full lifecycle
  (genesis → commits → branch → review → approved merge → clone-and-verify).

## Contributing

Spec issues and PRs welcome. Normative changes require a `specVersion`
bump and a changelog entry. The fastest way to help: implement the test
vectors in another language and report every ambiguity you hit.

## License

Specification text: CC-BY-4.0. Code (test-vector tooling): MIT.
