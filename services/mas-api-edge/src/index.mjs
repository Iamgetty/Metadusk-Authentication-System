const MAX_BODY_BYTES = 16 * 1024;
const MAX_RESPONSE_BYTES = 64 * 1024;
const MONTHLY_INVOCATION_LIMIT = 100_000;
const QUOTA_SHARDS = 64;
const PER_SHARD_LIMIT = Math.floor(MONTHLY_INVOCATION_LIMIT / QUOTA_SHARDS);
const TABLE_NAME = 'metadusk-mas-session-state';
const AWS_REGION = 'eu-north-1';
const LAMBDA_ARN = 'arn:aws:lambda:eu-north-1:661406600284:function:metadusk-mas-authentication';
const DII_LIFECYCLE_PATH = '/v1/internal/dii/identity-lifecycle';
const DII_SERVICE_IDENTITY = 'spiffe://metadusk/dii/production';
const ALLOWED_ROUTES = new Set([
  'GET /health/live',
  'GET /health/ready',
  'GET /.well-known/jwks.json',
  'POST /v1/authenticate',
  'POST /v1/challenges/totp/verify',
  'POST /v1/token/refresh',
  'POST /v1/logout',
  'POST /v1/registration',
  'POST ' + DII_LIFECYCLE_PATH,
]);
const RESPONSE_HEADERS = new Set([
  'content-type', 'cache-control', 'x-content-type-options',
  'referrer-policy', 'www-authenticate', 'retry-after',
]);

function json(body, status = 200, headers = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store, max-age=0',
      'x-content-type-options': 'nosniff',
      ...headers,
    },
  });
}

function base64(bytes) {
  let binary = '';
  for (let offset = 0; offset < bytes.length; offset += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(offset, Math.min(offset + 0x8000, bytes.length)));
  }
  return btoa(binary);
}

async function sha256Hex(value) {
  const bytes = typeof value === 'string' ? new TextEncoder().encode(value) : value;
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest), value => value.toString(16).padStart(2, '0')).join('');
}

async function boundedBody(request) {
  if (!request.body) return new Uint8Array();
  const reader = request.body.getReader();
  const chunks = [];
  let length = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    length += value.byteLength;
    if (length > MAX_BODY_BYTES) {
      await reader.cancel();
      throw new RangeError('payload_too_large');
    }
    chunks.push(value);
  }
  const body = new Uint8Array(length);
  let offset = 0;
  for (const chunk of chunks) {
    body.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return body;
}

function chooseQuotaShard() {
  const bytes = crypto.getRandomValues(new Uint8Array(4));
  const value = (((bytes[0] << 24) | (bytes[1] << 16) | (bytes[2] << 8) | bytes[3]) >>> 0);
  return value % QUOTA_SHARDS;
}

async function awsRequest(binding, url, body, target, contentType, extraHeaders = {}) {
  const digest = await sha256Hex(body);
  const headers = {
    'content-type': contentType,
    'x-amz-content-sha256': digest,
    ...extraHeaders,
  };
  if (target) headers['x-amz-target'] = target;
  return binding.fetch(url, {
    method: 'POST',
    headers,
    body,
    redirect: 'manual',
  });
}

async function reserveMonthlyQuota(binding, now) {
  const shard = String(chooseQuotaShard()).padStart(2, '0');
  const month = now.toISOString().slice(0, 7);
  const payload = {
    TableName: TABLE_NAME,
    Key: {
      pk: { S: 'SYSTEM#MAS_EDGE_QUOTA#' + shard },
      sk: { S: 'MONTH#' + month },
    },
    UpdateExpression: 'SET #requestCount = if_not_exists(#requestCount, :zero) + :one, #updatedAt = :now',
    ConditionExpression: 'attribute_not_exists(#requestCount) OR #requestCount < :limit',
    ExpressionAttributeNames: {
      '#requestCount': 'requestCount',
      '#updatedAt': 'updatedAt',
    },
    ExpressionAttributeValues: {
      ':zero': { N: '0' },
      ':one': { N: '1' },
      ':limit': { N: String(PER_SHARD_LIMIT) },
      ':now': { S: now.toISOString() },
    },
    ReturnValues: 'UPDATED_NEW',
  };
  const body = JSON.stringify(payload);
  const response = await awsRequest(
    binding,
    'https://dynamodb.' + AWS_REGION + '.amazonaws.com/',
    body,
    'DynamoDB_20120810.UpdateItem',
    'application/x-amz-json-1.0',
  );
  if (response.ok) return true;
  if (response.status === 400) {
    let error;
    try { error = await response.json(); } catch { error = null; }
    const code = String(error?.__type ?? error?.code ?? '');
    if (code.includes('ConditionalCheckFailedException')) return false;
  }
  throw new Error('MAS edge quota reservation unavailable.');
}

function forwardedHeaders(request) {
  const headers = Object.create(null);
  const authorization = request.headers.get('authorization');
  if (authorization && /^Basic [A-Za-z0-9+/]+={0,2}$/i.test(authorization) && authorization.length <= 8192) {
    headers.authorization = authorization;
  }
  const contentType = request.headers.get('content-type');
  if (contentType) headers['content-type'] = contentType;
  const accept = request.headers.get('accept');
  if (accept) headers.accept = accept;
  const userAgent = request.headers.get('user-agent');
  if (userAgent) headers['user-agent'] = userAgent.slice(0, 512);
  headers['x-request-id'] = crypto.randomUUID();
  return headers;
}

function lifecyclePeerIdentity(request, env, now) {
  const expected = String(env?.DII_MTLS_CLIENT_CERT_SHA256 ?? '').replaceAll(':', '').toUpperCase();
  if (!/^[A-F0-9]{64}$/.test(expected)) {
    return { status: 503, error: 'service_unavailable' };
  }
  const tls = request.cf?.tlsClientAuth;
  if (!tls || tls.certPresented !== '1' || tls.certVerified !== 'SUCCESS' ||
      tls.certRevoked !== '0') {
    return { status: 401, error: 'unauthorized' };
  }
  const fingerprint = String(tls.certFingerprintSHA256 ?? '').replaceAll(':', '').toUpperCase();
  if (!/^[A-F0-9]{64}$/.test(fingerprint) || fingerprint !== expected) {
    return { status: 401, error: 'unauthorized' };
  }
  return {
    status: 200,
    peerIdentity: Object.freeze({
      serviceIdentity: DII_SERVICE_IDENTITY,
      certificateFingerprintSha256: fingerprint,
      verifiedAt: now.toISOString(),
    }),
  };
}

function forwardedLifecycleHeaders(request, url) {
  const headers = Object.create(null);
  const required = [
    ['content-type', /^application\\/json(?:\\s*;|$)/i],
    ['signature', /^dii-mas-v1=:/],
    ['signature-input', /^dii-mas-v1=\\(/],
    ['content-digest', /^sha-256=:/],
    ['x-mas-dii-correlation-id', /^[A-Za-z0-9._:-]{16,128}$/],
  ];
  for (const [name, pattern] of required) {
    const value = request.headers.get(name);
    if (typeof value !== 'string' || value.length < 1 || value.length > 8192 ||
        /[\\r\\n,]/.test(value) || !pattern.test(value)) {
      throw new TypeError('invalid_signed_lifecycle_request');
    }
    headers[name] = value;
  }
  headers.host = url.host;
  headers['x-request-id'] = crypto.randomUUID();
  return headers;
}

function lambdaPayload(response) {
  if (!response || response.version !== 'mas-edge-response-v1' ||
      !Number.isInteger(response.statusCode) || response.statusCode < 100 || response.statusCode > 599 ||
      typeof response.body !== 'string' || response.isBase64Encoded !== false ||
      !response.headers || typeof response.headers !== 'object' || Array.isArray(response.headers)) {
    throw new Error('MAS Lambda returned an invalid HTTP envelope.');
  }
  const headers = new Headers();
  for (const [name, value] of Object.entries(response.headers)) {
    const normalized = name.toLowerCase();
    if (RESPONSE_HEADERS.has(normalized) && typeof value === 'string' && !/[\r\n]/.test(value)) {
      headers.set(normalized, value);
    }
  }
  headers.set('cache-control', 'no-store, max-age=0');
  headers.set('x-content-type-options', 'nosniff');
  return new Response(response.body, { status: response.statusCode, headers });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (/%(?:2f|5c|00)/i.test(url.pathname) || url.pathname.includes('..') || url.search) {
      return json({ error: 'invalid_request' }, 400);
    }
    if (!ALLOWED_ROUTES.has(request.method + ' ' + url.pathname)) {
      return json({ error: 'not_found' }, 404);
    }
    const binding = env?.MAS_AWS;
    if (!binding || typeof binding.fetch !== 'function') {
      return json({ error: 'service_unavailable' }, 503);
    }

    const isDiiLifecycle = url.pathname === DII_LIFECYCLE_PATH;
    const now = new Date();
    let peerIdentity;
    let headers;
    if (isDiiLifecycle) {
      const peer = lifecyclePeerIdentity(request, env, now);
      if (peer.status !== 200) return json({ error: peer.error }, peer.status);
      peerIdentity = peer.peerIdentity;
      try { headers = forwardedLifecycleHeaders(request, url); }
      catch { return json({ error: 'invalid_request' }, 400); }
    }

    let body;
    try { body = await boundedBody(request); }
    catch (error) {
      return error instanceof RangeError
        ? json({ error: 'payload_too_large' }, 413)
        : json({ error: 'invalid_request' }, 400);
    }
    const isPost = request.method === 'POST';
    if (isPost && !/^application\/json(?:\s*;|$)/i.test(request.headers.get('content-type') ?? '')) {
      return json({ error: 'unsupported_media_type' }, 415);
    }
    if (!isPost && body.length > 0) return json({ error: 'invalid_request' }, 400);

    try {
      const allowed = await reserveMonthlyQuota(binding, now);
      if (!allowed) return json({ error: 'rate_limit_exceeded' }, 429, { 'retry-after': '3600' });

      const payload = {
        version: 'mas-edge-v1',
        method: request.method,
        path: url.pathname,
        headers: isDiiLifecycle ? headers : forwardedHeaders(request),
        body: base64(body),
        isBase64Encoded: true,
        ...(isDiiLifecycle ? { peerIdentity } : {}),
      };
      const invokeBody = JSON.stringify(payload);
      const invokeResponse = await awsRequest(
        binding,
        'https://lambda.' + AWS_REGION + '.amazonaws.com/2015-03-31/functions/' + encodeURIComponent(LAMBDA_ARN) + '/invocations',
        invokeBody,
        undefined,
        'application/json',
        { 'x-amz-invocation-type': 'RequestResponse' },
      );
      if (!invokeResponse.ok || invokeResponse.headers.has('x-amz-function-error')) {
        return json({ error: 'service_unavailable' }, 503);
      }
      let result;
      try {
        const raw = await invokeResponse.text();
        if (new TextEncoder().encode(raw).byteLength > MAX_RESPONSE_BYTES) return json({ error: 'service_unavailable' }, 503);
        result = JSON.parse(raw);
      } catch { return json({ error: 'service_unavailable' }, 503); }
      return lambdaPayload(result);
    } catch {
      return json({ error: 'service_unavailable' }, 503);
    }
  },
};

export {
  ALLOWED_ROUTES,
  MONTHLY_INVOCATION_LIMIT,
  PER_SHARD_LIMIT,
  reserveMonthlyQuota,
};
