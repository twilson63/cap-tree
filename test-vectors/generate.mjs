#!/usr/bin/env node
/**
 * CAP-Tree v0.3 test-vector generator.
 *
 * Produces vectors.json: a fixed Ed25519 keypair and, for every object type,
 * the payload, its JCS canonical form, its objectHash, and its signature
 * envelope. Ed25519 is deterministic (RFC 8032), so regeneration from the
 * committed keypair reproduces identical vectors.
 *
 * The keypair lives in keypair.json. Delete it to mint a fresh one (this
 * changes every vector — only do that for a new spec version).
 */

import {
  generateKeyPairSync, createPrivateKey, createPublicKey,
  createHash, sign, verify,
} from 'node:crypto';
import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const DIR = dirname(fileURLToPath(import.meta.url));

// --- JCS (RFC 8785) ---
// Sufficient for CAP-Tree objects: strings, integers, booleans, null,
// arrays, objects. Property names sort by UTF-16 code units (JS default
// string comparison). CAP-Tree objects never contain non-integer numbers.

function jcs(value) {
  if (value === null || typeof value === 'boolean' || typeof value === 'string') {
    return JSON.stringify(value);
  }
  if (typeof value === 'number') {
    if (!Number.isInteger(value)) throw new Error('non-integer numbers are not used in CAP-Tree objects');
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map(jcs).join(',')}]`;
  }
  if (typeof value === 'object') {
    const keys = Object.keys(value).sort();
    return `{${keys.map(k => `${JSON.stringify(k)}:${jcs(value[k])}`).join(',')}}`;
  }
  throw new Error(`cannot canonicalize ${typeof value}`);
}

const b64url = (buf) => Buffer.from(buf).toString('base64url');
const sha256 = (data) => createHash('sha256').update(data).digest();
const objectHash = (payload) => b64url(sha256(Buffer.from(jcs(payload), 'utf8')));
const blobHash = (bytes) => b64url(sha256(bytes));

// --- Keys ---

function loadOrCreateKeypair() {
  const path = join(DIR, 'keypair.json');
  if (existsSync(path)) return JSON.parse(readFileSync(path, 'utf8'));
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const pair = {
    publicJwk: publicKey.export({ format: 'jwk' }),
    privateJwk: privateKey.export({ format: 'jwk' }),
  };
  writeFileSync(path, JSON.stringify(pair, null, 2) + '\n');
  return pair;
}

function fingerprintOf(publicJwk) {
  const key = createPublicKey({ key: publicJwk, format: 'jwk' });
  return b64url(sha256(key.export({ type: 'spki', format: 'der' })));
}

function envelope(payload, keys, fingerprint) {
  const privateKey = createPrivateKey({ key: keys.privateJwk, format: 'jwk' });
  const canonical = Buffer.from(jcs(payload), 'utf8');
  const signature = b64url(sign(null, canonical, privateKey));
  // self-check
  const publicKey = createPublicKey({ key: keys.publicJwk, format: 'jwk' });
  if (!verify(null, canonical, publicKey, Buffer.from(signature, 'base64url'))) {
    throw new Error('signature self-check failed');
  }
  return { payload, signerFingerprint: fingerprint, publicKey: keys.publicJwk, signature };
}

// --- Build vectors ---

const owner = loadOrCreateKeypair();
const ownerFp = fingerprintOf(owner.publicJwk);

// A second keypair acts as the reviewer.
const reviewerPath = join(DIR, 'keypair-reviewer.json');
let reviewer;
if (existsSync(reviewerPath)) {
  reviewer = JSON.parse(readFileSync(reviewerPath, 'utf8'));
} else {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  reviewer = {
    publicJwk: publicKey.export({ format: 'jwk' }),
    privateJwk: privateKey.export({ format: 'jwk' }),
  };
  writeFileSync(reviewerPath, JSON.stringify(reviewer, null, 2) + '\n');
}
const reviewerFp = fingerprintOf(reviewer.publicJwk);

const vectors = { spec: 'cap-tree', specVersion: 3, objects: {} };

function add(name, payload, keys = owner, fp = ownerFp) {
  const env = envelope(payload, keys, fp);
  vectors.objects[name] = {
    payload,
    canonical: jcs(payload),
    hash: objectHash(payload),
    envelope: env,
  };
  return vectors.objects[name];
}

// 1. Blob
const readmeBytes = Buffer.from('# hello cap-tree\n', 'utf8');
vectors.objects.blob = {
  contentUtf8: readmeBytes.toString('utf8'),
  hash: blobHash(readmeBytes),
};

// 2. Subtree containing the blob
const subtree = add('subtree', {
  type: 'tree',
  specVersion: 3,
  entries: [
    { path: 'README.md', kind: 'blob', ref: { hash: vectors.objects.blob.hash } },
  ],
});

// 3. Genesis root — its hash is the treeId
const genesis = add('genesisRoot', {
  type: 'tree-root',
  specVersion: 3,
  ownerFingerprint: ownerFp,
  adminFingerprints: [],
  entries: [
    { path: 'docs', kind: 'tree', ref: { hash: subtree.hash } },
  ],
  parents: [],
  policy: null,
  approvals: [],
  message: 'genesis',
  timestamp: '2026-06-11T00:00:00Z',
});
vectors.treeId = genesis.hash;

// 4. Second root with a declared policy, parent-pinned to genesis
const second = add('secondRoot', {
  type: 'tree-root',
  specVersion: 3,
  ownerFingerprint: ownerFp,
  adminFingerprints: [],
  entries: [
    { path: 'README.md', kind: 'blob', ref: { hash: vectors.objects.blob.hash } },
    { path: 'docs', kind: 'tree', ref: { hash: subtree.hash } },
  ],
  parents: [{ hash: genesis.hash }],
  policy: { requiredApprovals: 1, reviewers: [reviewerFp], selfReview: false },
  approvals: [],
  message: 'add README, declare review policy',
  timestamp: '2026-06-11T00:01:00Z',
});

// 5. Feature root branching from second
const feature = add('featureRoot', {
  type: 'tree-root',
  specVersion: 3,
  ownerFingerprint: ownerFp,
  adminFingerprints: [],
  entries: [
    { path: 'README.md', kind: 'blob', ref: { hash: vectors.objects.blob.hash } },
    { path: 'docs', kind: 'tree', ref: { hash: subtree.hash } },
  ],
  parents: [{ hash: second.hash }],
  policy: { requiredApprovals: 1, reviewers: [reviewerFp], selfReview: false },
  approvals: [],
  message: 'feature work',
  timestamp: '2026-06-11T00:02:00Z',
});

// 6. Review request: propose feature onto second
const request = add('reviewRequest', {
  type: 'review-request',
  specVersion: 3,
  root: { hash: feature.hash },
  target: { hash: second.hash },
  authorFingerprint: ownerFp,
  reviewerFingerprint: reviewerFp,
  message: 'please review',
  timestamp: '2026-06-11T00:03:00Z',
});

// 7. Review response: reviewer approves the exact feature root hash
const approval = add('reviewResponse', {
  type: 'review-response',
  specVersion: 3,
  request: { hash: request.hash },
  root: { hash: feature.hash },
  outcome: 'approved',
  reviewerFingerprint: reviewerFp,
  message: 'LGTM',
  timestamp: '2026-06-11T00:04:00Z',
}, reviewer, reviewerFp);

// 8. Merge root: two parents, carries the approval that satisfies policy
add('mergeRoot', {
  type: 'tree-root',
  specVersion: 3,
  ownerFingerprint: ownerFp,
  adminFingerprints: [],
  entries: [
    { path: 'README.md', kind: 'blob', ref: { hash: vectors.objects.blob.hash } },
    { path: 'docs', kind: 'tree', ref: { hash: subtree.hash } },
  ],
  parents: [{ hash: second.hash }, { hash: feature.hash }],
  policy: { requiredApprovals: 1, reviewers: [reviewerFp], selfReview: false },
  approvals: [{ hash: approval.hash }],
  message: 'merge feature',
  timestamp: '2026-06-11T00:05:00Z',
});

// 9. Refs chain: seq 1 then seq 2
const refs1 = add('refsSeq1', {
  type: 'refs',
  specVersion: 3,
  treeId: genesis.hash,
  seq: 1,
  prev: null,
  branches: { main: { hash: genesis.hash } },
  tags: {},
  timestamp: '2026-06-11T00:00:30Z',
});

add('refsSeq2', {
  type: 'refs',
  specVersion: 3,
  treeId: genesis.hash,
  seq: 2,
  prev: refs1.hash,
  branches: {
    main: { hash: second.hash },
    feature: { hash: feature.hash },
  },
  tags: {},
  timestamp: '2026-06-11T00:02:30Z',
});

// 10. Chunk manifest
const chunkA = Buffer.from('chunk-a', 'utf8');
const chunkB = Buffer.from('chunk-b', 'utf8');
add('chunkManifest', {
  type: 'chunks',
  specVersion: 3,
  totalBytes: chunkA.length + chunkB.length,
  chunks: [{ hash: blobHash(chunkA) }, { hash: blobHash(chunkB) }],
});
vectors.objects.chunkManifest.chunkContentsUtf8 = ['chunk-a', 'chunk-b'];

// --- Keys section ---
vectors.keys = {
  owner: { publicJwk: owner.publicJwk, fingerprint: ownerFp },
  reviewer: { publicJwk: reviewer.publicJwk, fingerprint: reviewerFp },
};

writeFileSync(join(DIR, 'vectors.json'), JSON.stringify(vectors, null, 2) + '\n');

const count = Object.keys(vectors.objects).length;
console.log(`wrote vectors.json — ${count} objects, treeId ${vectors.treeId}`);
console.log(`owner fingerprint    ${ownerFp} (${ownerFp.length} chars)`);
console.log(`reviewer fingerprint ${reviewerFp} (${reviewerFp.length} chars)`);
