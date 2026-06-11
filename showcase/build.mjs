#!/usr/bin/env node
/**
 * Builds showcase/index.html by injecting the committed test vectors
 * into index.template.html. The page embeds only public material:
 * payloads, hashes, signatures, and public keys.
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const DIR = dirname(fileURLToPath(import.meta.url));
const vectors = JSON.parse(readFileSync(join(DIR, '../test-vectors/vectors.json'), 'utf8'));

const pick = ['genesisRoot', 'secondRoot', 'featureRoot', 'reviewRequest', 'reviewResponse', 'mergeRoot', 'refsSeq1', 'refsSeq2'];
const subset = {
  treeId: vectors.treeId,
  keys: {
    owner: { publicJwk: vectors.keys.owner.publicJwk, fingerprint: vectors.keys.owner.fingerprint },
    reviewer: { publicJwk: vectors.keys.reviewer.publicJwk, fingerprint: vectors.keys.reviewer.fingerprint },
  },
  objects: {},
};
for (const k of pick) {
  const o = vectors.objects[k];
  subset.objects[k] = {
    payload: o.payload,
    hash: o.hash,
    signature: o.envelope.signature,
    signerFingerprint: o.envelope.signerFingerprint,
  };
}

const template = readFileSync(join(DIR, 'index.template.html'), 'utf8');
const html = template.replace('__VECTORS_JSON__', JSON.stringify(subset));
if (html === template) throw new Error('placeholder __VECTORS_JSON__ not found');
writeFileSync(join(DIR, 'index.html'), html);
console.log(`wrote index.html (${(html.length / 1024).toFixed(1)} KB), ${pick.length} objects embedded`);
