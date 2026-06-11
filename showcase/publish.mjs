#!/usr/bin/env node
/**
 * Publishes showcase/index.html to ZenBin as a signed page.
 *
 * Usage: node showcase/publish.mjs [slug]
 *
 * Key handling: uses showcase/.zenbin-publish-key.json if present, otherwise
 * generates a fresh Ed25519 keypair and registers it with ZenBin. The key
 * file is gitignored — never commit it.
 */
import { generateKeyPairSync, createPrivateKey, createPublicKey, createHash, sign, randomBytes } from 'node:crypto';
import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const DIR = dirname(fileURLToPath(import.meta.url));
const BASE = process.env.ZENBIN_URL || 'https://zenbin.org';
const KEY_PATH = join(DIR, '.zenbin-publish-key.json');
const slug = process.argv[2] || 'cap-tree-v0-3-showcase';

function loadOrCreateKey() {
  if (existsSync(KEY_PATH)) return JSON.parse(readFileSync(KEY_PATH, 'utf8'));
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const pair = {
    keyId: null, // filled in after registration
    publicJwk: publicKey.export({ format: 'jwk' }),
    privateJwk: privateKey.export({ format: 'jwk' }),
  };
  writeFileSync(KEY_PATH, JSON.stringify(pair, null, 2) + '\n', { mode: 0o600 });
  return pair;
}

function signedHeaders(keys, method, path, body) {
  const digest = `sha-256=:${createHash('sha256').update(body).digest('base64')}:`;
  const timestamp = new Date().toISOString();
  const nonce = randomBytes(18).toString('base64url');
  const canonical = `${method}\n${path}\n${timestamp}\n${nonce}\n${digest}`;
  const privateKey = createPrivateKey({ key: keys.privateJwk, format: 'jwk' });
  const signature = sign(null, Buffer.from(canonical), privateKey).toString('base64url');
  return {
    'Content-Type': 'application/json',
    'X-Zenbin-Key-Id': keys.keyId,
    'X-Zenbin-Timestamp': timestamp,
    'X-Zenbin-Nonce': nonce,
    'Content-Digest': digest,
    'X-Zenbin-Signature': signature,
  };
}

async function api(keys, method, path, bodyObj) {
  const body = JSON.stringify(bodyObj);
  const res = await fetch(`${BASE}${path}`, {
    method,
    headers: keys?.keyId ? signedHeaders(keys, method, path, body) : { 'Content-Type': 'application/json' },
    body,
  });
  const text = await res.text();
  let json; try { json = JSON.parse(text); } catch { json = { raw: text }; }
  if (!res.ok) throw new Error(`${method} ${path} → ${res.status}: ${text.slice(0, 400)}`);
  return json;
}

const keys = loadOrCreateKey();

if (!keys.keyId) {
  const keyId = `cap-tree-showcase-${Date.now()}`;
  console.log('registering new key with ZenBin as', keyId, '…');
  const reg = await api(null, 'POST', '/v1/keys/register', {
    keyId,
    publicJwk: { kty: keys.publicJwk.kty, crv: keys.publicJwk.crv, x: keys.publicJwk.x },
  });
  console.log('register response:', JSON.stringify(reg).slice(0, 400));
  keys.keyId = keyId;
  writeFileSync(KEY_PATH, JSON.stringify(keys, null, 2) + '\n', { mode: 0o600 });
}

const html = readFileSync(join(DIR, 'index.html'), 'utf8');
console.log(`publishing ${(html.length / 1024).toFixed(1)} KB to ${BASE}/v1/pages/${slug} …`);
const result = await api(keys, 'POST', `/v1/pages/${slug}`, {
  html,
  title: 'CAP-Tree v0.3 — The reference chain is the state',
});
console.log(JSON.stringify(result, null, 2).slice(0, 800));
console.log('\npublished →', result.url || `${BASE}/p/${slug}`);
