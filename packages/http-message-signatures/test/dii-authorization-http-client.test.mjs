import test from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { execFileSync } from 'node:child_process';
import { chmod, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash, generateKeyPairSync, sign as signEd25519 } from 'node:crypto';
import { signAsRFC9421ToRequestOrResponse } from '@misskey-dev/node-http-message-signatures';
import {
  createMasDiiAuthorizationHttpClient,
  HTTP_SIGNATURE_LABEL,
  CORRELATION_HEADER,
} from '../src/index.mjs';

class FakeClientRequest extends EventEmitter {
  constructor(url, options, responseFactory) {
    super();
    this.method = options.method;
    this.path = url.pathname;
    this.headers = Object.fromEntries(Object.entries(options.headers).map(([key, value]) => [key.toLowerCase(), value]));
    this.responseFactory = responseFactory;
  }
  setHeader(name, value) { this.headers[name.toLowerCase()] = value; }
  getHeaders() { return this.headers; }
  setTimeout() {}
  destroy(error) { if (error) this.emit('error', error); }
  end(rawBody) {
    queueMicrotask(async () => {
      try {
        const { response, body } = await this.responseFactory(this, Buffer.from(rawBody));
        this.emit('response', response);
        response.emit('data', body);
        response.emit('end');
      } catch (error) { this.emit('error', error); }
    });
  }
}

test('MAS DII HTTPS client signs requests and verifies the DII response before returning', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'mas-dii-client-'));
  const masSan = 'spiffe://metadusk.example/mas/production';
  const diiSan = 'spiffe://metadusk.example/dii/production';
  const fingerprint = 'B'.repeat(64);
  const masKeys = generateKeyPairSync('ed25519');
  const diiKeys = generateKeyPairSync('ed25519');
  const paths = {
    caKey: join(directory, 'ca.key'),
    caCert: join(directory, 'ca.crt'),
    clientKey: join(directory, 'mas-client.key'),
    clientCsr: join(directory, 'mas-client.csr'),
    clientCert: join(directory, 'mas-client.crt'),
    clientExt: join(directory, 'mas-client.ext'),
    diiPublic: join(directory, 'dii-response-public.pem'),
  };

  try {
    execFileSync('openssl', ['req', '-x509', '-newkey', 'ed25519', '-nodes',
      '-keyout', paths.caKey, '-out', paths.caCert, '-days', '2', '-subj', '/CN=MAS-DII Test CA']);
    execFileSync('openssl', ['genpkey', '-algorithm', 'ED25519', '-out', paths.clientKey]);
    execFileSync('openssl', ['req', '-new', '-key', paths.clientKey, '-out', paths.clientCsr,
      '-subj', '/CN=mas-production', '-addext', 'subjectAltName=URI:' + masSan]);
    await writeFile(paths.clientExt, 'subjectAltName=URI:' + masSan + '\nextendedKeyUsage=clientAuth\n');
    execFileSync('openssl', ['x509', '-req', '-in', paths.clientCsr, '-CA', paths.caCert,
      '-CAkey', paths.caKey, '-CAcreateserial', '-out', paths.clientCert, '-days', '1',
      '-extfile', paths.clientExt]);
    await chmod(paths.clientKey, 0o600);
    await writeFile(paths.diiPublic, diiKeys.publicKey.export({ type: 'spki', format: 'pem' }));

    const env = {
      AWS_REGION: 'eu-north-1',
      MAS_DII_AUTHORIZATION_URL: 'https://dii.internal.metadusk.example:9443/v1/mas/authorization/decision',
      MAS_DII_TENANT_ID: 'metadusk-production',
      MAS_DII_PEER_ID: 'mas-production',
      MAS_DII_CLIENT_URI_SAN: masSan,
      MAS_DII_SERVER_PEER_ID: 'dii-production',
      MAS_DII_SERVER_URI_SAN: diiSan,
      MAS_DII_SERVER_CERT_SHA256: fingerprint,
      MAS_DII_RESPONSE_KEY_ID: 'dii-mas-response-ed25519-v1',
      MAS_DII_CLIENT_TLS_CERT_FILE: paths.clientCert,
      MAS_DII_CLIENT_TLS_KEY_FILE: paths.clientKey,
      MAS_DII_SERVER_CA_FILE: paths.caCert,
      MAS_DII_RESPONSE_PUBLIC_KEY_FILE: paths.diiPublic,
      MAS_DII_REQUEST_SIGNING_KEY_ID: 'mas-dii-request-ed25519-v1',
    };
    const signer = {
      keyId: 'mas-dii-request-ed25519-v1',
      async sign(bytes) { return new Uint8Array(signEd25519(null, Buffer.from(bytes), masKeys.privateKey)); },
      async healthCheck() { return true; },
      async close() {},
    };
    const requestImpl = (url, options) => new FakeClientRequest(url, options, async (request, rawBody) => {
      const response = new EventEmitter();
      response.req = request;
      response.statusCode = 200;
      response.headers = { 'content-type': 'application/json' };
      response.socket = {
        authorized: true,
        getPeerCertificate() {
          return {
            fingerprint256: fingerprint,
            subjectaltname: 'URI:' + diiSan,
            valid_from: new Date(Date.now() - 60_000).toUTCString(),
            valid_to: new Date(Date.now() + 86_400_000).toUTCString(),
          };
        },
      };
      response.setHeader = (name, value) => { response.headers[name.toLowerCase()] = value; };
      response.getHeaders = () => response.headers;
      const body = Buffer.from(JSON.stringify({ decision: 'allow', tenantId: 'metadusk-production' }));
      response.setHeader('Content-Digest', 'sha-256=:' + createHash('sha256').update(body).digest('base64') + ':');
      await signAsRFC9421ToRequestOrResponse(response, {
        [HTTP_SIGNATURE_LABEL]: {
          key: {
            keyId: 'dii-mas-response-ed25519-v1',
            algorithm: { name: 'Ed25519' },
            signatureAlgorithm: 'ed25519',
            signer: async ({ signingString }) => new Uint8Array(
              signEd25519(null, new TextEncoder().encode(signingString), diiKeys.privateKey),
            ),
          },
          identifiers: [
            '@status',
            ['@method', { req: true }],
            ['@authority', { req: true }],
            ['@path', { req: true }],
            'content-type',
            'content-digest',
            ['content-type', { req: true }],
            ['content-digest', { req: true }],
            [CORRELATION_HEADER, { req: true }],
          ],
          created: Math.floor(Date.now() / 1000),
          expiresAfter: 30,
        },
      });
      assert.equal(rawBody.byteLength > 0, true);
      return { response, body };
    });

    const client = await createMasDiiAuthorizationHttpClient({ env, signer, requestImpl });
    const result = await client.authorize({
      contractVersion: '0.1',
      tenantId: 'metadusk-production',
      subjectRef: 'subject-123',
      clientId: 'client-123',
      audience: 'dii',
      resource: 'identity',
      requestedScopes: ['identity.read'],
    });
    assert.equal(result.response.decision, 'allow');
    assert.equal(result.verification.verified, true);
    assert.equal(result.verification.keyId, 'dii-mas-response-ed25519-v1');
    assert.equal(await client.healthCheck(), true);
    await client.close();
    await assert.rejects(client.authorize({ tenantId: 'metadusk-production' }), /closed/);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test('MAS DII HTTPS client rejects non-HTTPS endpoints before loading trust files', async () => {
  await assert.rejects(
    createMasDiiAuthorizationHttpClient({ env: { MAS_DII_AUTHORIZATION_URL: 'http://example.test/v1/mas/authorization/decision' } }),
    /exact HTTPS DII authorization endpoint/,
  );
});
