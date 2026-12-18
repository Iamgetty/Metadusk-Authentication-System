const PREFIX = 'MAS-IDENTITY-REQUEST-BINDING\0v1\0';
const VERSION_PATTERN = /^v[1-9][0-9]{0,2}$/;
const DIGEST_PATTERN = /^[a-f0-9]{64}$/;

function json(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store, max-age=0',
      'pragma': 'no-cache',
      'x-content-type-options': 'nosniff',
    },
  });
}

function retainedVersions(env) {
  const raw = env.MAS_BINDING_RETAINED_VERSIONS;
  if (typeof raw !== 'string' || raw.length === 0) return [];
  const versions = raw.split(',').map(value => value.trim());
  if (versions.length > 32 || versions.some(value => !VERSION_PATTERN.test(value)) ||
      new Set(versions).size !== versions.length) return [];
  return versions;
}

function decodeHex(hex) {
  const bytes = new Uint8Array(hex.length / 2);
  for (let index = 0; index < bytes.length; index += 1) {
    bytes[index] = Number.parseInt(hex.slice(index * 2, index * 2 + 2), 16);
  }
  return bytes;
}

function encodeHex(bytes) {
  return Array.from(new Uint8Array(bytes), value => value.toString(16).padStart(2, '0')).join('');
}

function decodeBase64(value) {
  if (typeof value !== 'string' || !/^[A-Za-z0-9+/]+={0,2}$/.test(value)) return null;
  try {
    const binary = atob(value);
    const bytes = Uint8Array.from(binary, character => character.charCodeAt(0));
    return bytes.length === 32 ? bytes : null;
  } catch {
    return null;
  }
}

async function generateMac(version, digest, env) {
  const keyName = 'MAS_BINDING_KEY_' + version.toUpperCase();
  const keyBytes = decodeBase64(env[keyName]);
  if (!keyBytes) return null;
  const key = await crypto.subtle.importKey(
    'raw',
    keyBytes,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const prefix = new TextEncoder().encode(PREFIX);
  const digestBytes = decodeHex(digest);
  const message = new Uint8Array(prefix.length + digestBytes.length);
  message.set(prefix);
  message.set(digestBytes, prefix.length);
  const signature = await crypto.subtle.sign('HMAC', key, message);
  return encodeHex(signature);
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method !== 'POST' || url.pathname !== '/v1/generate') {
      return json({ error: 'not_found' }, 404);
    }

    // The Worker must be deployed only behind a Cloudflare Access Service Auth
    // policy. workers.dev and preview URLs are disabled in wrangler.toml.
    // Access validates the service token before the request reaches this code.
    if (!request.headers.get('cf-access-jwt-assertion')) {
      return json({ error: 'unauthorized' }, 401);
    }

    const contentType = request.headers.get('content-type') ?? '';
    if (!contentType.toLowerCase().startsWith('application/json')) {
      return json({ error: 'unsupported_media_type' }, 415);
    }
    const contentLength = Number(request.headers.get('content-length') ?? '0');
    if (Number.isFinite(contentLength) && contentLength > 512) {
      return json({ error: 'payload_too_large' }, 413);
    }

    let input;
    try {
      const reader = request.body?.getReader();
      if (!reader) return json({ error: 'invalid_request' }, 400);
      const chunks = [];
      let totalBytes = 0;
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        totalBytes += value.byteLength;
        if (totalBytes > 512) {
          await reader.cancel();
          return json({ error: 'payload_too_large' }, 413);
        }
        chunks.push(value);
      }
      const bytes = new Uint8Array(totalBytes);
      let offset = 0;
      for (const chunk of chunks) {
        bytes.set(chunk, offset);
        offset += chunk.byteLength;
      }
      input = JSON.parse(new TextDecoder().decode(bytes));
    } catch {
      return json({ error: 'invalid_request' }, 400);
    }
    if (!input || typeof input !== 'object' || Array.isArray(input) ||
        Object.keys(input).some(key => !['keyVersion', 'digest'].includes(key)) ||
        typeof input.digest !== 'string' || !DIGEST_PATTERN.test(input.digest)) {
      return json({ error: 'invalid_request' }, 400);
    }

    const versions = retainedVersions(env);
    const activeVersion = env.MAS_BINDING_ACTIVE_VERSION;
    if (!VERSION_PATTERN.test(activeVersion ?? '') || !versions.includes(activeVersion)) {
      return json({ error: 'key_configuration_unavailable' }, 503);
    }
    const version = input.keyVersion ?? activeVersion;
    if (typeof version !== 'string' || !versions.includes(version)) {
      return json({ error: 'key_version_unavailable' }, 503);
    }

    try {
      const mac = await generateMac(version, input.digest, env);
      if (!mac) return json({ error: 'key_unavailable' }, 503);
      return json({ contractVersion: '1', keyVersion: version, mac });
    } catch {
      return json({ error: 'mac_generation_failed' }, 503);
    }
  },
};
