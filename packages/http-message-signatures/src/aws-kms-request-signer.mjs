import {
  KMSClient, DescribeKeyCommand, GetPublicKeyCommand, ListResourceTagsCommand,
  SignCommand, GenerateDataKeyCommand, DecryptCommand,
} from '@aws-sdk/client-kms';
import { createHash, createHmac, createPublicKey, verify as verifyEd25519 } from 'node:crypto';

const sha256 = value => createHash('sha256').update(value).digest('hex');
const hmac = (key, value, encoding) => createHmac('sha256', key).update(value).digest(encoding);

function required(value, name) {
  if (typeof value !== 'string' || !value.trim()) throw new TypeError(name + ' is required.');
  return value.trim();
}

function credentialShape(value) {
  if (!value || typeof value.AccessKeyId !== 'string' ||
      typeof value.SecretAccessKey !== 'string' || typeof value.Token !== 'string' ||
      typeof value.Expiration !== 'string') {
    throw new Error('Temporary AWS instance-role credentials are unavailable.');
  }
  const expiration = Date.parse(value.Expiration);
  if (!Number.isFinite(expiration) || expiration <= Date.now()) throw new Error('AWS instance-role credentials are expired.');
  return {
    accessKeyId: value.AccessKeyId,
    secretAccessKey: value.SecretAccessKey,
    sessionToken: value.Token,
    expiration,
  };
}

const KMS_COMMANDS = Object.freeze({
  DescribeKey: DescribeKeyCommand,
  GetPublicKey: GetPublicKeyCommand,
  ListResourceTags: ListResourceTagsCommand,
  Sign: SignCommand,
  GenerateDataKey: GenerateDataKeyCommand,
  Decrypt: DecryptCommand,
});

/**
 * AWS SDK v3 KMS client for Lambda/private dual-stack runtimes. Credentials
 * come only from the AWS SDK default provider chain (Lambda execution role);
 * no IMDS probing or static credentials are used. Dual-stack is mandatory
 * for the no-NAT MAS private-subnet egress design.
 */
export function createMasDiiKmsSdkClient({ region, client, clientFactory } = {}) {
  region = required(region, 'AWS region');
  if (region !== 'eu-north-1') throw new TypeError('MAS KMS runtime is restricted to eu-north-1.');
  if (client !== undefined && typeof client?.send !== 'function') throw new TypeError('An AWS SDK KMS client is required.');
  const sdkClient = client ?? (typeof clientFactory === 'function'
    ? clientFactory({ region, useDualstackEndpoint: true })
    : new KMSClient({ region, useDualstackEndpoint: true }));
  if (!sdkClient || typeof sdkClient.send !== 'function') throw new TypeError('AWS KMS client factory returned an invalid client.');
  return Object.freeze({
    send(commandOrOperation) {
      if (commandOrOperation && typeof commandOrOperation.operation === 'string') {
        const Command = KMS_COMMANDS[commandOrOperation.operation];
        if (!Command) throw new TypeError('Unsupported MAS KMS operation.');
        return sdkClient.send(new Command(commandOrOperation.input ?? {}));
      }
      if (!commandOrOperation || typeof commandOrOperation.resolveMiddleware !== 'function') {
        throw new TypeError('An AWS KMS command or supported operation is required.');
      }
      return sdkClient.send(commandOrOperation);
    },
    destroy() {
      if (typeof sdkClient.destroy === 'function') sdkClient.destroy();
    },
  });
}

export function createMasDiiKmsRestClient({ region, fetchImpl = fetch } = {}) {
  region = required(region, 'AWS region');
  const suffix = region.startsWith('cn-') ? 'amazonaws.com.cn' : 'amazonaws.com';
  const host = 'kms.' + region + '.' + suffix;
  let cachedCredentials = null;
  let closed = false;

  async function credentials() {
    if (closed) throw new Error('MAS KMS client is closed.');
    if (cachedCredentials && cachedCredentials.expiration - Date.now() > 60_000) return cachedCredentials;
    if (process.env.AWS_EC2_METADATA_DISABLED === 'true') {
      throw new Error('MAS KMS signer requires temporary EC2 instance-role credentials.');
    }
    const base = 'http://169.254.169.254/latest';
    const tokenResponse = await fetchImpl(base + '/api/token', {
      method: 'PUT',
      headers: { 'X-aws-ec2-metadata-token-ttl-seconds': '21600' },
      signal: AbortSignal.timeout(1500),
      redirect: 'error',
    });
    if (!tokenResponse.ok) throw new Error('AWS IMDSv2 token request failed.');
    const token = await tokenResponse.text();
    const headers = { 'X-aws-ec2-metadata-token': token };
    const roleResponse = await fetchImpl(base + '/meta-data/iam/security-credentials/', {
      headers, signal: AbortSignal.timeout(1500), redirect: 'error',
    });
    if (!roleResponse.ok) throw new Error('AWS instance role is unavailable.');
    const role = (await roleResponse.text()).trim().split('\n')[0];
    if (!/^[A-Za-z0-9+=,.@_-]{1,256}$/.test(role)) throw new Error('AWS instance role name is invalid.');
    const credentialsResponse = await fetchImpl(base + '/meta-data/iam/security-credentials/' + encodeURIComponent(role), {
      headers, signal: AbortSignal.timeout(1500), redirect: 'error',
    });
    if (!credentialsResponse.ok) throw new Error('AWS instance-role credentials are unavailable.');
    cachedCredentials = credentialShape(await credentialsResponse.json());
    return cachedCredentials;
  }

  return Object.freeze({
    async send({ operation, input = {} }) {
      if (closed) throw new Error('MAS KMS client is closed.');
      if (!/^(DescribeKey|GetPublicKey|ListResourceTags|Sign)$/.test(operation)) throw new TypeError('Unsupported MAS KMS operation.');
      const bodyObject = { ...input };
      if (bodyObject.Message instanceof Uint8Array) bodyObject.Message = Buffer.from(bodyObject.Message).toString('base64');
      const body = JSON.stringify(bodyObject);
      const payloadHash = sha256(body);
      const now = new Date();
      const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, '');
      const dateStamp = amzDate.slice(0, 8);
      const creds = await credentials();
      const headers = {
        host,
        'content-type': 'application/x-amz-json-1.1',
        'x-amz-date': amzDate,
        'x-amz-target': 'TrentService.' + operation,
        'x-amz-content-sha256': payloadHash,
        'x-amz-security-token': creds.sessionToken,
      };
      const signedHeaders = Object.keys(headers).sort().join(';');
      const canonicalHeaders = Object.keys(headers).sort()
        .map(name => name + ':' + String(headers[name]).trim() + '\n').join('');
      const canonicalRequest = 'POST\n/\n\n' + canonicalHeaders + '\n' + signedHeaders + '\n' + payloadHash;
      const scope = dateStamp + '/' + region + '/kms/aws4_request';
      const stringToSign = 'AWS4-HMAC-SHA256\n' + amzDate + '\n' + scope + '\n' + sha256(canonicalRequest);
      const kDate = hmac('AWS4' + creds.secretAccessKey, dateStamp);
      const kRegion = hmac(kDate, region);
      const kService = hmac(kRegion, 'kms');
      const kSigning = hmac(kService, 'aws4_request');
      const signature = hmac(kSigning, stringToSign, 'hex');
      headers.authorization = 'AWS4-HMAC-SHA256 Credential=' + creds.accessKeyId + '/' + scope +
        ', SignedHeaders=' + signedHeaders + ', Signature=' + signature;
      const response = await fetchImpl('https://' + host + '/', {
        method: 'POST', headers, body, signal: AbortSignal.timeout(8000), redirect: 'error',
      });
      const text = await response.text();
      if (!response.ok) throw new Error('AWS KMS ' + operation + ' request failed with HTTP ' + response.status + '.');
      return text ? JSON.parse(text) : {};
    },
    destroy() { closed = true; cachedCredentials = null; },
  });
}

/**
 * Dedicated MAS -> DII RFC 9421 Ed25519 request signer.
 * The private key remains in AWS KMS; only the public key is exported.
 */
export async function createMasDiiKmsRequestSigner({ env = process.env, client, fetchImpl = fetch } = {}) {
  const region = required(env.AWS_REGION, 'AWS_REGION');
  const kmsKeyId = required(env.MAS_DII_REQUEST_SIGNING_KMS_KEY_ID, 'MAS_DII_REQUEST_SIGNING_KMS_KEY_ID');
  const keyId = required(env.MAS_DII_REQUEST_SIGNING_KEY_ID, 'MAS_DII_REQUEST_SIGNING_KEY_ID');
  const kms = client ?? (env.AWS_LAMBDA_FUNCTION_NAME
    ? createMasDiiKmsSdkClient({ region })
    : createMasDiiKmsRestClient({ region, fetchImpl }));
  const send = (operation, input) => kms.send({ operation, input });
  const [description, publicResponse, tagResponse] = await Promise.all([
    send('DescribeKey', { KeyId: kmsKeyId }),
    send('GetPublicKey', { KeyId: kmsKeyId }),
    send('ListResourceTags', { KeyId: kmsKeyId }),
  ]);
  const metadata = description?.KeyMetadata;
  const tags = new Map((tagResponse?.Tags ?? []).map(tag => [tag.TagKey, tag.TagValue]));
  if (!metadata || metadata.KeySpec !== 'ECC_NIST_EDWARDS25519' ||
      metadata.KeyUsage !== 'SIGN_VERIFY' || metadata.Enabled !== true ||
      metadata.KeyState !== 'Enabled' || tags.get('Environment') !== 'production' ||
      tags.get('Workload') !== 'MAS-Authorization' ||
      tags.get('Purpose') !== 'MAS-to-DII RFC9421 request signing' ||
      !(publicResponse?.PublicKey instanceof Uint8Array) && typeof publicResponse?.PublicKey !== 'string') {
    throw new Error('MAS request-signing KMS key is not an enabled Ed25519 signing key.');
  }
  if (Array.isArray(publicResponse.SigningAlgorithms) &&
      !publicResponse.SigningAlgorithms.includes('ED25519_SHA_512')) {
    throw new Error('MAS request-signing KMS key does not support ED25519_SHA_512.');
  }
  const publicKeyDer = typeof publicResponse.PublicKey === 'string'
    ? Buffer.from(publicResponse.PublicKey, 'base64') : Buffer.from(publicResponse.PublicKey);
  const publicKey = createPublicKey({ key: publicKeyDer, format: 'der', type: 'spki' });
  if (publicKey.asymmetricKeyType !== 'ed25519') throw new Error('MAS request-signing KMS public key is not Ed25519.');
  let closed = false;

  return Object.freeze({
    keyId,
    algorithm: 'ed25519',
    publicKeyDer: new Uint8Array(publicKeyDer),
    async sign(signingString) {
      if (closed || !(signingString instanceof Uint8Array) ||
          signingString.byteLength < 1 || signingString.byteLength > 8192) {
        throw new TypeError('MAS RFC 9421 signing input is invalid.');
      }
      const result = await send('Sign', {
        KeyId: kmsKeyId,
        Message: Buffer.from(signingString),
        MessageType: 'RAW',
        SigningAlgorithm: 'ED25519_SHA_512',
      });
      const signature = typeof result?.Signature === 'string' ? Buffer.from(result.Signature, 'base64')
        : result?.Signature instanceof Uint8Array ? Buffer.from(result.Signature) : null;
      if (!signature || signature.byteLength !== 64 ||
          !verifyEd25519(null, Buffer.from(signingString), publicKey, signature)) {
        throw new Error('MAS KMS request signature failed local Ed25519 verification.');
      }
      return new Uint8Array(signature);
    },
    async healthCheck() {
      if (closed) return false;
      const result = await send('DescribeKey', { KeyId: kmsKeyId });
      return result?.KeyMetadata?.Enabled === true && result?.KeyMetadata?.KeyState === 'Enabled';
    },
    async close() {
      if (closed) return;
      closed = true;
      if (typeof kms.destroy === 'function') kms.destroy();
    },
  });
}
