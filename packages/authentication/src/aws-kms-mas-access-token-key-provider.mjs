import { createPublicKey } from 'node:crypto';

const KMS_KEY_SPEC = 'ECC_NIST_EDWARDS25519';
const KMS_SIGNING_ALGORITHM = 'ED25519_SHA_512';

function assert(condition, message) {
  if (!condition) throw new TypeError(message);
}

function publicKeyFromKms(result, keyArn) {
  assert(result?.KeyId === keyArn && result.KeySpec === KMS_KEY_SPEC &&
    result.KeyUsage === 'SIGN_VERIFY' &&
    Array.isArray(result.SigningAlgorithms) &&
    result.SigningAlgorithms.includes(KMS_SIGNING_ALGORITHM) &&
    result.PublicKey instanceof Uint8Array,
  'MAS access-token KMS public-key metadata is invalid.');
  const publicKey = createPublicKey({
    key: Buffer.from(result.PublicKey),
    format: 'der',
    type: 'spki',
  });
  assert(publicKey.type === 'public' && publicKey.asymmetricKeyType === 'ed25519',
    'MAS access-token KMS public key must be Ed25519.');
  return publicKey;
}

/**
 * KMS-backed RFC 9068 EdDSA key provider. Private key bytes never leave KMS.
 * keyRegistry is operator configuration, not request-controlled input:
 * [{ kid, keyArn, status: 'active' | 'verify-only' }].
 */
export function createAwsKmsMasAccessTokenKeyProvider({
  kmsClient,
  DescribeKeyCommand,
  GetPublicKeyCommand,
  SignCommand,
  keyRegistry,
} = {}) {
  assert(kmsClient && typeof kmsClient.send === 'function', 'An AWS KMS client is required.');
  assert(typeof DescribeKeyCommand === 'function' &&
    typeof GetPublicKeyCommand === 'function' && typeof SignCommand === 'function',
  'AWS KMS command constructors are required.');
  assert(Array.isArray(keyRegistry) && keyRegistry.length > 0,
    'An explicit MAS access-token KMS key registry is required.');

  const byKid = new Map();
  let active;
  for (const entry of keyRegistry) {
    assert(entry && typeof entry.kid === 'string' && /^[A-Za-z0-9._-]{1,128}$/.test(entry.kid),
      'MAS access-token key id is invalid.');
    assert(typeof entry.keyArn === 'string' &&
      /^arn:aws[a-zA-Z-]*:kms:[a-z0-9-]+:[0-9]{12}:key\/[A-Za-z0-9-]+$/.test(entry.keyArn),
    'MAS access-token KMS key ARN is invalid.');
    assert(entry.status === 'active' || entry.status === 'verify-only',
      'MAS access-token key status must be active or verify-only.');
    assert(!byKid.has(entry.kid), 'Duplicate MAS access-token key id.');
    const frozen = Object.freeze({ kid: entry.kid, keyArn: entry.keyArn, status: entry.status });
    byKid.set(entry.kid, frozen);
    if (entry.status === 'active') {
      assert(!active, 'Only one MAS access-token KMS key may be active.');
      active = frozen;
    }
  }
  assert(active, 'An active MAS access-token KMS key is required.');

  async function resolvePublicKey(entry) {
    const described = await kmsClient.send(new DescribeKeyCommand({ KeyId: entry.keyArn }));
    const metadata = described?.KeyMetadata;
    assert(metadata?.Arn === entry.keyArn && metadata.KeyState === 'Enabled' &&
      metadata.KeyUsage === 'SIGN_VERIFY' && metadata.KeySpec === KMS_KEY_SPEC,
    'MAS access-token KMS key is not an enabled Ed25519 signing key.');
    const result = await kmsClient.send(new GetPublicKeyCommand({ KeyId: entry.keyArn }));
    return publicKeyFromKms(result, entry.keyArn);
  }

  return Object.freeze({
    async getActiveSigningKey() {
      const publicKey = await resolvePublicKey(active);
      return Object.freeze({
        kid: active.kid,
        publicKey,
        async sign(signingInput) {
          assert(Buffer.isBuffer(signingInput) || signingInput instanceof Uint8Array,
            'MAS access-token signing input must be bytes.');
          assert(signingInput.length > 0 && signingInput.length <= 4096,
            'MAS access-token signing input exceeds the KMS Ed25519 message limit.');
          const signed = await kmsClient.send(new SignCommand({
            KeyId: active.keyArn,
            Message: Buffer.from(signingInput),
            MessageType: 'RAW',
            SigningAlgorithm: KMS_SIGNING_ALGORITHM,
          }));
          assert(signed?.KeyId === active.keyArn &&
            signed.SigningAlgorithm === KMS_SIGNING_ALGORITHM &&
            signed.Signature instanceof Uint8Array && signed.Signature.length === 64,
          'AWS KMS returned an invalid MAS access-token signature.');
          return Buffer.from(signed.Signature);
        },
      });
    },
    async getPublicKey(kid) {
      const entry = byKid.get(kid);
      if (!entry) throw new TypeError('Unknown MAS access-token key id.');
      return resolvePublicKey(entry);
    },
    async listPublicKeys() {
      const entries = [...byKid.values()];
      const publicKeys = await Promise.all(entries.map(async (entry) => ({
        kid: entry.kid,
        publicKey: await resolvePublicKey(entry),
      })));
      return Object.freeze(publicKeys);
    },
    async healthCheck() {
      try {
        await this.listPublicKeys();
        return true;
      } catch {
        return false;
      }
    },
  });
}
