import test from 'node:test';
import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import worker from '../src/index.mjs';

const keyV1 = Buffer.alloc(32, 7).toString('base64');
const keyV2 = Buffer.alloc(32, 8).toString('base64');
const digest = 'ab'.repeat(32);
const env = {
  MAS_BINDING_ACTIVE_VERSION: 'v2',
  MAS_BINDING_RETAINED_VERSIONS: 'v1,v2',
  MAS_BINDING_KEY_V1: keyV1,
  MAS_BINDING_KEY_V2: keyV2,
};
function request(body, options = {}) {
  return new Request('https://binding.example.test/v1/generate', {
    method: options.method ?? 'POST',
    headers: {
      'content-type': options.contentType ?? 'application/json',
      'cf-access-jwt-assertion': options.access === false ? '' : 'verified-by-access',
      ...(options.contentLength ? { 'content-length': options.contentLength } : {}),
    },
    body: options.method === 'GET' || options.method === 'HEAD' ? undefined : (typeof body === 'string' ? body : JSON.stringify(body)),
  });
}

test('generates an HMAC using the active Worker Secret and returns no key material', async () => {
  const response = await worker.fetch(request({ digest }), env);
  const body = await response.json();
  const expected = createHmac('sha256', Buffer.from(keyV2, 'base64'))
    .update(Buffer.concat([
      Buffer.from('MAS-IDENTITY-REQUEST-BINDING\0v1\0', 'utf8'),
      Buffer.from(digest, 'hex'),
    ]))
    .digest('hex');
  assert.equal(response.status, 200);
  assert.equal(body.contractVersion, '1');
  assert.equal(body.keyVersion, 'v2');
  assert.equal(body.mac, expected);
  assert.equal(JSON.stringify(body).includes(keyV2), false);
  assert.equal(response.headers.get('cache-control'), 'no-store, max-age=0');
});

test('generates using a retained historical version when explicitly requested', async () => {
  const response = await worker.fetch(request({ digest, keyVersion: 'v1' }), env);
  const body = await response.json();
  const expected = createHmac('sha256', Buffer.from(keyV1, 'base64'))
    .update(Buffer.concat([
      Buffer.from('MAS-IDENTITY-REQUEST-BINDING\0v1\0', 'utf8'),
      Buffer.from(digest, 'hex'),
    ]))
    .digest('hex');
  assert.equal(response.status, 200);
  assert.equal(body.keyVersion, 'v1');
  assert.equal(body.mac, expected);
});

test('fails closed without Cloudflare Access authentication assertion', async () => {
  const response = await worker.fetch(request({ digest }, { access: false }), env);
  assert.equal(response.status, 401);
});

test('rejects unsupported method, path, content type and oversized body', async () => {
  assert.equal((await worker.fetch(request({ digest }, { method: 'GET' }), env)).status, 404);
  const wrongPath = new Request('https://binding.example.test/other', {
    method: 'POST',
    headers: { 'cf-access-jwt-assertion': 'verified-by-access' },
  });
  assert.equal((await worker.fetch(wrongPath, env)).status, 404);
  assert.equal((await worker.fetch(request({ digest }, { contentType: 'text/plain' }), env)).status, 415);
  assert.equal((await worker.fetch(request({ digest: 'a'.repeat(600) }), env)).status, 413);
});

test('rejects malformed digests, extra fields, unknown versions and unavailable secrets', async () => {
  assert.equal((await worker.fetch(request({ digest: 'not-a-digest' }), env)).status, 400);
  assert.equal((await worker.fetch(request({ digest, extra: 'no' }), env)).status, 400);
  assert.equal((await worker.fetch(request({ digest, keyVersion: 'v3' }), env)).status, 503);
  const missingKey = { ...env, MAS_BINDING_KEY_V2: undefined };
  assert.equal((await worker.fetch(request({ digest }), missingKey)).status, 503);
});

test('rejects malformed keyring configuration', async () => {
  const invalid = { ...env, MAS_BINDING_ACTIVE_VERSION: 'v3' };
  const response = await worker.fetch(request({ digest }), invalid);
  assert.equal(response.status, 503);
});

test('Worker deployment config disables public development and preview URLs and contains no key material', async () => {
  const { readFile } = await import('node:fs/promises');
  const config = await readFile(new URL('../wrangler.toml', import.meta.url), 'utf8');
  assert.match(config, /workers_dev\s*=\s*false/);
  assert.match(config, /preview_urls\s*=\s*false/);
  assert.doesNotMatch(config, /MAS_BINDING_KEY_V[0-9]+\s*=/);
  assert.doesNotMatch(config, /plan\s*=\s*paid/i);
});
