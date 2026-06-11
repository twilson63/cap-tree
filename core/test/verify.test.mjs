/**
 * The § 6 verification algorithms: chain walk, merge-vs-policy, refs chain,
 * path rules. Negative cases are synthesized with the committed keypairs.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  objectHash, signEnvelope, generateKeyPair,
  verifyRootChain, verifyMerge, verifyRefs,
  validatePathSegment, validateObject,
} from '../dist/index.js';

const DIR = dirname(fileURLToPath(import.meta.url));
const vectors = JSON.parse(readFileSync(join(DIR, '../../test-vectors/vectors.json'), 'utf8'));
const owner = JSON.parse(readFileSync(join(DIR, '../../test-vectors/keypair.json'), 'utf8'));
const reviewer = JSON.parse(readFileSync(join(DIR, '../../test-vectors/keypair-reviewer.json'), 'utf8'));
const TREE_ID = vectors.treeId;

/** In-memory resolver over the committed vectors plus any extra envelopes. */
function makeResolver(extra = []) {
  const store = new Map();
  for (const o of Object.values(vectors.objects)) {
    if (o.envelope) store.set(o.hash, o.envelope);
  }
  return {
    store,
    async add(env) { store.set(await objectHash(env.payload), env); },
    resolve: async (ref) => store.get(ref.hash) ?? null,
    init: (async () => { for (const e of extra) store.set(await objectHash(e.payload), e); })(),
  };
}

const ownerSign = (payload) => signEnvelope(payload, owner.privateJwk, owner.publicJwk);
const reviewerSign = (payload) => signEnvelope(payload, reviewer.privateJwk, reviewer.publicJwk);

// --- § 6.2 chain walk ---

test('merge root chain verifies back to treeId', async () => {
  const r = makeResolver(); await r.init;
  const verdict = await verifyRootChain(vectors.objects.mergeRoot.envelope, TREE_ID, r.resolve);
  assert.equal(verdict.ok, true, verdict.errors.join('; '));
  assert.equal(verdict.genesisHash, TREE_ID);
  assert.equal(verdict.roots.size, 4); // genesis, second, feature, merge
});

test('chain rejects when an ancestor is unavailable', async () => {
  const r = makeResolver(); await r.init;
  r.store.delete(vectors.objects.secondRoot.hash);
  const verdict = await verifyRootChain(vectors.objects.mergeRoot.envelope, TREE_ID, r.resolve);
  assert.equal(verdict.ok, false);
  assert.match(verdict.errors.join(' '), /unavailable/);
});

test('chain rejects a swapped ancestor (hash pin mismatch)', async () => {
  const r = makeResolver(); await r.init;
  // Serve a different (validly signed!) object where secondRoot should be.
  const impostor = await ownerSign({ ...vectors.objects.secondRoot.payload, message: 'rewritten history' });
  r.store.set(vectors.objects.secondRoot.hash, impostor);
  const verdict = await verifyRootChain(vectors.objects.mergeRoot.envelope, TREE_ID, r.resolve);
  assert.equal(verdict.ok, false);
  assert.match(verdict.errors.join(' '), /reference pins/);
});

test('chain rejects the wrong treeId', async () => {
  const r = makeResolver(); await r.init;
  const verdict = await verifyRootChain(vectors.objects.mergeRoot.envelope, vectors.objects.secondRoot.hash, r.resolve);
  assert.equal(verdict.ok, false);
});

test('chain rejects a root signed by a non-owner', async () => {
  const r = makeResolver(); await r.init;
  const rogue = await reviewerSign({
    ...vectors.objects.featureRoot.payload,
    message: 'rogue root',
  });
  const verdict = await verifyRootChain(rogue, TREE_ID, r.resolve);
  assert.equal(verdict.ok, false);
  assert.match(verdict.errors.join(' '), /active owner/);
});

test('key rotation: successor key is honored, others rejected (§ 7.2)', async () => {
  const r = makeResolver(); await r.init;
  const successor = await generateKeyPair();
  const rotation = await ownerSign({
    type: 'tree-root', specVersion: 3,
    ownerFingerprint: vectors.keys.owner.fingerprint,
    adminFingerprints: [], entries: [],
    parents: [{ hash: vectors.objects.secondRoot.hash }],
    policy: null, approvals: [],
    message: 'rotate signing key', timestamp: '2026-06-11T01:00:00Z',
    rotateTo: successor.fingerprint,
  });
  await r.add(rotation);
  const rotationHash = await objectHash(rotation.payload);

  const afterRotation = {
    type: 'tree-root', specVersion: 3,
    ownerFingerprint: successor.fingerprint,
    adminFingerprints: [], entries: [],
    parents: [{ hash: rotationHash }],
    policy: null, approvals: [],
    message: 'first root under new key', timestamp: '2026-06-11T01:01:00Z',
  };
  const goodEnv = await signEnvelope(afterRotation, successor.privateJwk, successor.publicJwk);
  await r.add(goodEnv);
  const good = await verifyRootChain(goodEnv, TREE_ID, r.resolve);
  assert.equal(good.ok, true, good.errors.join('; '));

  // The OLD key must no longer be able to extend history past the rotation.
  const stale = await ownerSign({ ...afterRotation, ownerFingerprint: vectors.keys.owner.fingerprint, message: 'old key refuses to die' });
  const bad = await verifyRootChain(stale, TREE_ID, r.resolve);
  assert.equal(bad.ok, false);
});

// --- § 6.3 merge vs policy ---

test('vector merge satisfies its declared policy', async () => {
  const r = makeResolver(); await r.init;
  const verdict = await verifyMerge(vectors.objects.mergeRoot.envelope, TREE_ID, r.resolve);
  assert.equal(verdict.ok, true, verdict.errors.join('; '));
  assert.equal(verdict.policySatisfied, true);
  assert.equal(verdict.countedApprovals, 1);
});

test('merge without approvals violates policy but remains a valid object', async () => {
  const r = makeResolver(); await r.init;
  const bare = await ownerSign({ ...vectors.objects.mergeRoot.payload, approvals: [], message: 'merge without review' });
  await r.add(bare);
  assert.deepEqual(validateObject(bare.payload), []); // structurally fine
  const verdict = await verifyMerge(bare, TREE_ID, r.resolve);
  assert.equal(verdict.policySatisfied, false);
  assert.match(verdict.errors.join(' '), /requires 1 approval/);
});

test('approval replay against different content is rejected', async () => {
  const r = makeResolver(); await r.init;
  // A new root the reviewer never approved, merged using the OLD approval.
  const sneaky = await ownerSign({
    ...vectors.objects.featureRoot.payload,
    message: 'unreviewed changes', timestamp: '2026-06-11T02:00:00Z',
  });
  await r.add(sneaky);
  const sneakyHash = await objectHash(sneaky.payload);
  const merge = await ownerSign({
    ...vectors.objects.mergeRoot.payload,
    parents: [{ hash: vectors.objects.secondRoot.hash }, { hash: sneakyHash }],
    approvals: [{ hash: vectors.objects.reviewResponse.hash }], // replayed
  });
  await r.add(merge);
  const verdict = await verifyMerge(merge, TREE_ID, r.resolve);
  assert.equal(verdict.policySatisfied, false);
  assert.match(verdict.errors.join(' '), /not among the merged parents/);
});

test('self-approval is rejected when policy forbids it', async () => {
  const r = makeResolver(); await r.init;
  // Policy in the vectors names only the reviewer; simulate an owner-signed
  // "approval" — it must fail both the reviewer-set and selfReview checks.
  const selfApproval = await ownerSign({
    type: 'review-response', specVersion: 3,
    request: { hash: vectors.objects.reviewRequest.hash },
    root: { hash: vectors.objects.featureRoot.hash },
    outcome: 'approved',
    reviewerFingerprint: vectors.keys.owner.fingerprint,
    message: 'looks great, signed: me', timestamp: '2026-06-11T02:10:00Z',
  });
  await r.add(selfApproval);
  const merge = await ownerSign({
    ...vectors.objects.mergeRoot.payload,
    approvals: [{ hash: await objectHash(selfApproval.payload) }],
  });
  await r.add(merge);
  const verdict = await verifyMerge(merge, TREE_ID, r.resolve);
  assert.equal(verdict.policySatisfied, false);
});

test('changes-requested does not count as approval', async () => {
  const r = makeResolver(); await r.init;
  const rejection = await reviewerSign({
    ...vectors.objects.reviewResponse.payload,
    outcome: 'changes-requested', message: 'please fix', timestamp: '2026-06-11T02:20:00Z',
  });
  await r.add(rejection);
  const merge = await ownerSign({
    ...vectors.objects.mergeRoot.payload,
    approvals: [{ hash: await objectHash(rejection.payload) }],
  });
  await r.add(merge);
  const verdict = await verifyMerge(merge, TREE_ID, r.resolve);
  assert.equal(verdict.policySatisfied, false);
});

// --- § 6.4 refs chain ---

test('refs chain verifies: seq 1 then seq 2', async () => {
  const r = makeResolver(); await r.init;
  const v1 = await verifyRefs(vectors.objects.refsSeq1.envelope, { treeId: TREE_ID, resolve: r.resolve });
  assert.equal(v1.ok, true, v1.errors.join('; '));
  const v2 = await verifyRefs(vectors.objects.refsSeq2.envelope, {
    treeId: TREE_ID, resolve: r.resolve, previous: vectors.objects.refsSeq1.envelope,
  });
  assert.equal(v2.ok, true, v2.errors.join('; '));
  assert.equal(v2.equivocation, false);
});

test('equivocation: a different refs object at an already-seen seq is flagged', async () => {
  const r = makeResolver(); await r.init;
  const forked = await ownerSign({
    ...vectors.objects.refsSeq2.payload,
    branches: { main: { hash: vectors.objects.featureRoot.hash } }, // silently moved
  });
  const verdict = await verifyRefs(forked, {
    treeId: TREE_ID, resolve: r.resolve, previous: vectors.objects.refsSeq2.envelope,
  });
  assert.equal(verdict.ok, false);
  assert.equal(verdict.equivocation, true);
});

test('refs with broken prev linkage is rejected', async () => {
  const r = makeResolver(); await r.init;
  const broken = await ownerSign({
    ...vectors.objects.refsSeq2.payload,
    seq: 3,
    prev: vectors.objects.genesisRoot.hash, // not a refs object hash
  });
  const verdict = await verifyRefs(broken, {
    treeId: TREE_ID, resolve: r.resolve, previous: vectors.objects.refsSeq2.envelope,
  });
  assert.equal(verdict.ok, false);
  assert.match(verdict.errors.join(' '), /refs\.prev/);
});

test('refs signed by a non-owner is rejected', async () => {
  const r = makeResolver(); await r.init;
  const rogue = await reviewerSign(vectors.objects.refsSeq1.payload);
  const verdict = await verifyRefs(rogue, { treeId: TREE_ID, resolve: r.resolve });
  assert.equal(verdict.ok, false);
  assert.match(verdict.errors.join(' '), /owner/);
});

// --- § 4 path rules ---

test('path segment rules: traversal and malformed names rejected', () => {
  assert.equal(validatePathSegment('README.md'), 'README.md');
  assert.equal(validatePathSegment('café'), 'café'); // NFC normalization
  for (const bad of ['', '.', '..', 'a/b', 'a\\b', 'a\u0000b', 'x'.repeat(256)]) {
    assert.throws(() => validatePathSegment(bad), undefined, `should reject ${JSON.stringify(bad)}`);
  }
});

test('unsorted or duplicate entries are structural violations', () => {
  const base = { type: 'tree', specVersion: 3 };
  const ref = { hash: vectors.objects.blob.hash };
  const unsorted = validateObject({ ...base, entries: [
    { path: 'b', kind: 'blob', ref }, { path: 'a', kind: 'blob', ref },
  ]});
  assert.match(unsorted.join(' '), /not sorted/);
  const dupes = validateObject({ ...base, entries: [
    { path: 'a', kind: 'blob', ref }, { path: 'a', kind: 'blob', ref },
  ]});
  assert.match(dupes.join(' '), /duplicate/);
});
