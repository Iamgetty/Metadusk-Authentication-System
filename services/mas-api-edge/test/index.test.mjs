import test from 'node:test';
import assert from 'node:assert/strict';
import worker, { PER_SHARD_LIMIT } from '../src/index.mjs';

function harness({ quotaDenied = false, quotaFailure = false, lambdaFailure = false, missingLambda = false, diiFingerprint } = {}) {
  const calls = [];
  const binding = {
    async fetch(url, init) {
      const target = String(url);
      const headers = new Headers(init.headers);
      calls.push({ url: target, init, headers });
      if (target.includes('dynamodb.eu-north-1.amazonaws.com')) {
        if (quotaDenied) return new Response(JSON.stringify({ __type: 'ConditionalCheckFailedException' }), { status: 400 });
        if (quotaFailure) return new Response('unavailable', { status: 503 });
        return new Response(JSON.stringify({ Attributes: { requestCount: { N: '1' } } }), { status: 200 });
      }
      if (target.includes('lambda.eu-north-1.amazonaws.com')) {
        if (lambdaFailure) return new Response('failed', { status: 200, headers: { 'x-amz-function-error': 'Unhandled' } });
        const event = JSON.parse(init.body);
        calls.push({ event });
        return new Response(JSON.stringify({
          version: 'mas-edge-response-v1',
          statusCode: 200,
          headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' },
          body: JSON.stringify({ outcome: 'authenticated' }),
          isBase64Encoded: false,
        }), { status: 200 });
      }
      throw new Error('unexpected AWS host');
    },
  };
  return { env: { MAS_AWS: missingLambda ? undefined : binding, DII_MTLS_CLIENT_CERT_SHA256: diiFingerprint }, calls };
}

test('routes allowlisted MAS HTTP requests through AWS federation without forwarding edge or AWS headers', async () => {
  const h = harness();
  const request = new Request('https://metadusk-mas-api-edge.metadusk.workers.dev/v1/authenticate', {
    method: 'POST',
    headers: {
      authorization: 'Basic Y2xpZW50OnNlY3JldA==',
      'content-type': 'application/json',
      'x-forwarded-for': '192.0.2.10',
      'x-amz-target': 'DynamoDB_20120810.Scan',
      cookie: 'session=untrusted',
      'user-agent': 'MAS integration test',
    },
    body: JSON.stringify({ principalType: 'person', principalRef: 'p-1', password: 'not-logged' }),
  });
  const response = await worker.fetch(request, h.env);
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), { outcome: 'authenticated' });
  assert.equal(h.calls.length, 3);
  const quota = h.calls[0];
  assert.equal(quota.headers.get('x-amz-target'), 'DynamoDB_20120810.UpdateItem');
  assert.ok(quota.headers.get('x-amz-content-sha256'));
  const quotaBody = JSON.parse(quota.init.body);
  assert.equal(quotaBody.TableName, 'metadusk-mas-session-state');
  assert.equal(quotaBody.ConditionExpression, 'attribute_not_exists(#requestCount) OR #requestCount < :limit');
  assert.equal(quotaBody.ExpressionAttributeValues[':limit'].N, String(PER_SHARD_LIMIT));
  assert.match(quotaBody.Key.pk.S, /^SYSTEM#MAS_EDGE_QUOTA#\d{2}$/);
  assert.match(quotaBody.Key.sk.S, /^MONTH#\d{4}-\d{2}$/);

  const lambda = h.calls[1];
  assert.equal(lambda.headers.get('x-amz-invocation-type'), 'RequestResponse');
  assert.ok(lambda.headers.get('x-amz-content-sha256'));
  assert.equal(lambda.headers.has('x-amz-target'), false);
  const event = h.calls.find(x => x.event)?.event;
  assert.equal(event.version, 'mas-edge-v1');
  assert.equal(event.method, 'POST');
  assert.equal(event.path, '/v1/authenticate');
  assert.equal(event.headers.authorization, 'Basic Y2xpZW50OnNlY3JldA==');
  assert.equal(event.headers['x-forwarded-for'], undefined);
  assert.equal(event.headers['x-amz-target'], undefined);
  assert.equal(event.headers.cookie, undefined);
  assert.match(event.headers['x-request-id'], /^[0-9a-f-]{36}$/i);
  assert.equal(event.isBase64Encoded, true);
  assert.equal(atob(event.body), JSON.stringify({ principalType: 'person', principalRef: 'p-1', password: 'not-logged' }));
});

test('rejects unknown routes and query strings without invoking AWS', async () => {
  const h = harness();
  const unknown = await worker.fetch(new Request('https://edge.example/missing'), h.env);
  const query = await worker.fetch(new Request('https://edge.example/health/live?debug=1'), h.env);
  assert.equal(unknown.status, 404);
  assert.equal(query.status, 400);
  assert.equal(h.calls.length, 0);
});

test('enforces body size and JSON content type before reserving quota', async () => {
  const h = harness();
  const oversized = await worker.fetch(new Request('https://edge.example/v1/authenticate', {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: 'x'.repeat(16 * 1024 + 1),
  }), h.env);
  const wrongType = await worker.fetch(new Request('https://edge.example/v1/authenticate', {
    method: 'POST', headers: { 'content-type': 'text/plain' }, body: 'x',
  }), h.env);
  assert.equal(oversized.status, 413);
  assert.equal(wrongType.status, 415);
  assert.equal(h.calls.length, 0);
});

test('fails closed when monthly quota is exhausted or DynamoDB is unavailable', async () => {
  const denied = harness({ quotaDenied: true });
  const request = new Request('https://edge.example/health/live');
  const limited = await worker.fetch(request, denied.env);
  assert.equal(limited.status, 429);
  assert.equal(denied.calls.length, 1);

  const unavailable = harness({ quotaFailure: true });
  const failed = await worker.fetch(new Request('https://edge.example/health/live'), unavailable.env);
  assert.equal(failed.status, 503);
  assert.equal(unavailable.calls.length, 1);
});

test('fails closed when Lambda invocation fails or the federated binding is absent', async () => {
  const failedLambda = harness({ lambdaFailure: true });
  const response = await worker.fetch(new Request('https://edge.example/health/live'), failedLambda.env);
  assert.equal(response.status, 503);
  assert.equal(failedLambda.calls.length, 2);

  const missing = harness({ missingLambda: true });
  const unavailable = await worker.fetch(new Request('https://edge.example/health/live'), missing.env);
  assert.equal(unavailable.status, 503);
  assert.equal(missing.calls.length, 0);
});


function withTlsClientAuth(request, fingerprint, overrides = {}) {
  Object.defineProperty(request, 'cf', {
    value: {
      tlsClientAuth: {
        certPresented: '1',
        certVerified: 'SUCCESS',
        certRevoked: '0',
        certFingerprintSHA256: fingerprint,
        ...overrides,
      },
    },
  });
  return request;
}

test('DII lifecycle route requires a verified, non-revoked, pinned client certificate before AWS invocation', async () => {
  const fingerprint = 'A'.repeat(64);
  const h = harness({ diiFingerprint: fingerprint });
  const makeRequest = () => new Request('https://edge.example/v1/internal/dii/identity-lifecycle', {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      signature: 'dii-mas-v1=:AQIDBA==:',
      'signature-input': 'dii-mas-v1=("@method" "@authority" "@path" "content-type" "content-digest" "x-mas-dii-correlation-id");created=1800000000;expires=1800000030;keyid="dii-mas-lifecycle-request-ed25519-v1";alg="ed25519"',
      'content-digest': 'sha-256=:AQIDBA==:',
      'x-mas-dii-correlation-id': 'correlation-test-123456',
    },
    body: JSON.stringify({ eventId: 'dii_evt_0123456789abcdef01234567' }),
  });
  const noCertificate = await worker.fetch(makeRequest(), h.env);
  assert.equal(noCertificate.status, 401);
  assert.equal(h.calls.length, 0);

  const revoked = withTlsClientAuth(makeRequest(), fingerprint, { certRevoked: '1' });
  const revokedResponse = await worker.fetch(revoked, h.env);
  assert.equal(revokedResponse.status, 401);
  assert.equal(h.calls.length, 0);

  const wrongPeer = withTlsClientAuth(makeRequest(), 'B'.repeat(64));
  const wrongPeerResponse = await worker.fetch(wrongPeer, h.env);
  assert.equal(wrongPeerResponse.status, 401);
  assert.equal(h.calls.length, 0);

  const unconfigured = harness();
  const unconfiguredResponse = await worker.fetch(
    withTlsClientAuth(makeRequest(), fingerprint),
    unconfigured.env,
  );
  assert.equal(unconfiguredResponse.status, 503);
  assert.equal(unconfigured.calls.length, 0);
});

test('DII lifecycle route forwards only signed headers and Cloudflare-verified peer identity through IAM Lambda invocation', async () => {
  const fingerprint = 'A'.repeat(64);
  const h = harness({ diiFingerprint: fingerprint });
  const request = withTlsClientAuth(new Request('https://edge.example/v1/internal/dii/identity-lifecycle', {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      signature: 'dii-mas-v1=:AQIDBA==:',
      'signature-input': 'dii-mas-v1=("@method" "@authority" "@path" "content-type" "content-digest" "x-mas-dii-correlation-id");created=1800000000;expires=1800000030;keyid="dii-mas-lifecycle-request-ed25519-v1";alg="ed25519"',
      'content-digest': 'sha-256=:AQIDBA==:',
      'x-mas-dii-correlation-id': 'correlation-test-123456',
      authorization: 'Basic should-not-forward',
      cookie: 'session=should-not-forward',
    },
    body: JSON.stringify({ eventId: 'dii_evt_0123456789abcdef01234567' }),
  }), fingerprint);
  const response = await worker.fetch(request, h.env);
  assert.equal(response.status, 200);
  const event = h.calls.find(call => call.event)?.event;
  assert.equal(event.path, '/v1/internal/dii/identity-lifecycle');
  assert.equal(event.headers.host, 'edge.example');
  assert.equal(event.headers.signature, request.headers.get('signature'));
  assert.equal(event.headers['signature-input'], request.headers.get('signature-input'));
  assert.equal(event.headers['content-digest'], request.headers.get('content-digest'));
  assert.equal(event.headers['x-mas-dii-correlation-id'], 'correlation-test-123456');
  assert.equal(event.headers.authorization, undefined);
  assert.equal(event.headers.cookie, undefined);
  assert.equal(event.peerIdentity.serviceIdentity, 'spiffe://metadusk/dii/production');
  assert.equal(event.peerIdentity.certificateFingerprintSha256, fingerprint);
  assert.ok(Number.isFinite(Date.parse(event.peerIdentity.verifiedAt)));
  assert.equal(atob(event.body), JSON.stringify({ eventId: 'dii_evt_0123456789abcdef01234567' }));
});
