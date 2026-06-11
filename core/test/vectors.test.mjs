/**
 * cap-tree-core must reproduce every committed test vector exactly
 * (data-model § 12), and reject tampered variants.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  canonicalize, objectHash, blobHash, fingerprint, verifyEnvelope,
  signEnvelope, validateObject,
} from '../dist/index.js';

const DIR = dirname(fileURLToPath(import.meta.url));
const vectors = JSON.parse(readFileSync(join(DIR, '../../test-vectors/vectors.json'), 'utf8'));
const ownerKeys = JSON.parse(readFileSync(join(DIR, '../../test-vectors/keypair.json'), 'utf8'));

test('fingerprints of committed keys reproduce', async () => {
  assert.equal(await fingerprint(vectors.keys.owner.publicJwk), vectors.keys.owner.fingerprint);
  assert.equal(await fingerprint(vectors.keys.reviewer.publicJwk), vectors.keys.reviewer.fingerprint);
});

test('every vector object: canonical bytes, hash, signature, structure', async () => {
  for (const [name, o] of Object.entries(vectors.objects)) {
    if (!o.envelope) continue; // the raw blob vector
    assert.equal(canonicalize(o.payload), o.canonical, `${name}: canonical form`);
    assert.equal(await objectHash(o.payload), o.hash, `${name}: objectHash`);
    const verdict = await verifyEnvelope(o.envelope);
    assert.equal(verdict.ok, true, `${name}: envelope verifies (${verdict.errors.join('; ')})`);
    assert.equal(verdict.hash, o.hash, `${name}: envelope hash identity`);
    assert.deepEqual(validateObject(o.payload), [], `${name}: structurally valid`);
  }
});

test('blob vector reproduces', async () => {
  const bytes = new TextEncoder().encode(vectors.objects.blob.contentUtf8);
  assert.equal(await blobHash(bytes), vectors.objects.blob.hash);
});

test('treeId equals the genesis root hash', async () => {
  assert.equal(vectors.treeId, vectors.objects.genesisRoot.hash);
});

test('tampered payload: hash diverges and signature rejects', async () => {
  const env = structuredClone(vectors.objects.genesisRoot.envelope);
  env.payload.message = 'tampered';
  assert.notEqual(await objectHash(env.payload), vectors.objects.genesisRoot.hash);
  const verdict = await verifyEnvelope(env);
  assert.equal(verdict.ok, false);
});

test('forged signer: envelope rejects fingerprint mismatch', async () => {
  const env = structuredClone(vectors.objects.reviewResponse.envelope);
  env.signerFingerprint = vectors.keys.owner.fingerprint; // claim the owner signed it
  const verdict = await verifyEnvelope(env);
  assert.equal(verdict.ok, false);
});

test('signEnvelope round-trips with the committed owner key', async () => {
  const payload = { type: 'tree', specVersion: 3, entries: [] };
  const env = await signEnvelope(payload, ownerKeys.privateJwk, ownerKeys.publicJwk);
  assert.equal(env.signerFingerprint, vectors.keys.owner.fingerprint);
  const verdict = await verifyEnvelope(env);
  assert.equal(verdict.ok, true);
});

test('Ed25519 determinism: re-signing a vector payload reproduces its signature', async () => {
  const env = await signEnvelope(
    vectors.objects.genesisRoot.payload,
    ownerKeys.privateJwk,
    ownerKeys.publicJwk
  );
  assert.equal(env.signature, vectors.objects.genesisRoot.envelope.signature);
});
