import { createPublicKey } from 'node:crypto';

function assert(condition, message) {
  if (!condition) throw new TypeError(message);
}

function spkiBytes(value) {
  try {
    const key = createPublicKey(value);
    assert(key.type === 'public' && key.asymmetricKeyType === 'ed25519',
      'MAS evidence registry key must be public Ed25519.');
    return key.export({ type: 'spki', format: 'der' });
  } catch (error) {
    throw new TypeError('MAS evidence registry public key is invalid.', { cause: error });
  }
}

function keyArn(value) {
  assert(typeof value === 'string' &&
    /^arn:aws[a-zA-Z-]*:kms:[a-z0-9-]+:[0-9]{12}:key\/[A-Za-z0-9-]+$/.test(value),
  'Resolved MAS evidence KMS key ARN is invalid.');
  return value;
}

/**
 * AWS KMS Ed25519 signer adapter. The SDK client, command constructors and
 * logical-key-to-KMS-ARN resolver are supplied by the operator runtime.
 */
export function createAwsKmsEd25519EvidenceSigner({
  kmsClient,
  DescribeKeyCommand,
  GetPublicKeyCommand,
  SignCommand,
  resolveKeyArn,
} = {}) {
  assert(kmsClient && typeof kmsClient.send === 'function', 'An AWS KMS client is required.');
  assert(typeof DescribeKeyCommand === 'function' && typeof GetPublicKeyCommand === 'function' &&
    typeof SignCommand === 'function', 'AWS KMS command constructors are required.');
  assert(typeof resolveKeyArn === 'function', 'A trusted MAS logical-key-to-KMS-key resolver is required.');

  return Object.freeze({
    async sign({ keyId, signingInput, algorithm, serviceIdentity, tenantId, authorityId, purpose, publicKeySpkiPem }) {
      assert(algorithm === 'EDDSA', 'MAS evidence signing requires EdDSA.');
      assert(serviceIdentity === 'mas', 'MAS evidence signing service identity is invalid.');
      for (const [field, value, maximum] of [
        ['keyId', keyId, 256], ['tenantId', tenantId, 256],
        ['authorityId', authorityId, 128], ['purpose', purpose, 128],
      ]) assert(typeof value === 'string' && value.length > 0 && value.length <= maximum && value.trim() === value,
        'MAS evidence signing ' + field + ' is invalid.');
      assert(typeof signingInput === 'string' || Buffer.isBuffer(signingInput) ||
        signingInput instanceof Uint8Array, 'MAS evidence signing input must be bytes.');
      const message = Buffer.isBuffer(signingInput) ? signingInput
        : signingInput instanceof Uint8Array ? Buffer.from(signingInput)
          : Buffer.from(signingInput, 'utf8');
      assert(message.length > 0 && message.length <= 64 * 1024, 'MAS evidence signing input size is invalid.');
      const expectedPublicKey = spkiBytes(publicKeySpkiPem);
      const resolvedArn = keyArn(await resolveKeyArn({
        keyId, serviceIdentity, tenantId, authorityId, purpose,
      }));
      const described = await kmsClient.send(new DescribeKeyCommand({ KeyId: resolvedArn }));
      const metadata = described?.KeyMetadata;
      assert(metadata && metadata.Arn === resolvedArn &&
        metadata.KeyState === 'Enabled' &&
        metadata.KeyUsage === 'SIGN_VERIFY' &&
        metadata.KeySpec === 'ECC_NIST_EDWARDS25519',
      'Resolved AWS KMS key is not an enabled Ed25519 signing key.');
      const publicResult = await kmsClient.send(new GetPublicKeyCommand({ KeyId: resolvedArn }));
      assert(publicResult?.KeyId === resolvedArn &&
        publicResult.KeySpec === 'ECC_NIST_EDWARDS25519' &&
        publicResult.KeyUsage === 'SIGN_VERIFY' &&
        Array.isArray(publicResult.SigningAlgorithms) &&
        publicResult.SigningAlgorithms.includes('EDDSA') &&
        publicResult.PublicKey instanceof Uint8Array,
      'AWS KMS public key metadata is not an Ed25519 signing key.');
      assert(Buffer.from(publicResult.PublicKey).equals(expectedPublicKey),
        'AWS KMS public key does not match the active MAS evidence registry key.');
      const signed = await kmsClient.send(new SignCommand({
        KeyId: resolvedArn,
        Message: message,
        MessageType: 'RAW',
        SigningAlgorithm: 'EDDSA',
      }));
      const signature = signed?.Signature;
      assert(signature instanceof Uint8Array && signature.length === 64,
        'AWS KMS returned an invalid Ed25519 signature.');
      return Buffer.from(signature);
    },
  });
}
