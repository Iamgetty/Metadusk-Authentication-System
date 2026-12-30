import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign as cryptoSign } from 'node:crypto';
import { createAwsKmsMasAccessTokenKeyProvider } from '../src/aws-kms-mas-access-token-key-provider.mjs';
import { signMasAccessToken, verifyMasAccessToken, createMasAccessTokenJwks } from '../src/access-token-jwt-profile.mjs';

const keyArn = 'arn:aws:kms:eu-north-1:661406600284:key/11111111-2222-3333-4444-555555555555';
const kid = 'mas-access-token-ed25519-v1';

class DescribeKeyCommand { constructor(input) { this.input = input; } }
class GetPublicKeyCommand { constructor(input) { this.input = input; } }
class SignCommand { constructor(input) { this.input = input; } }

function fixture() {
  const pair = generateKeyPairSync('ed25519');
  const publicDer = pair.publicKey.export({ type: 'spki', format: 'der' });
  const kmsClient = {
    async send(command) {
      if (command instanceof DescribeKeyCommand) return { KeyMetadata: {
        Arn: keyArn, KeyState: 'Enabled', KeyUsage: 'SIGN_VERIFY', KeySpec: 'ECC_NIST_EDWARDS25519',
      } };
      if (command instanceof GetPublicKeyCommand) return {
        KeyId: keyArn, KeySpec: 'ECC_NIST_EDWARDS25519', KeyUsage: 'SIGN_VERIFY',
        SigningAlgorithms: ['ED25519_SHA_512'], PublicKey: publicDer,
      };
      if (command instanceof SignCommand) {
        assert.equal(command.input.KeyId, keyArn);
        assert.equal(command.input.MessageType, 'RAW');
        assert.equal(command.input.SigningAlgorithm, 'ED25519_SHA_512');
        return { KeyId: keyArn, SigningAlgorithm: 'ED25519_SHA_512',
          Signature: cryptoSign(null, command.input.Message, pair.privateKey) };
      }
      throw new Error('Unexpected KMS command');
    },
  };
  const provider = createAwsKmsMasAccessTokenKeyProvider({
    kmsClient, DescribeKeyCommand, GetPublicKeyCommand, SignCommand,
    keyRegistry: [{ kid, keyArn, status: 'active' }],
  });
  return { provider };
}

const claims = {
  iss: 'https://auth.metadusk.com', sub: 'subject-1', aud: 'metadusk-api',
  exp: 1900000300, iat: 1900000000, jti: 'token-1', client_id: 'client-1',
  tenant_id: 'tenant-1', sid: 'session-1',
};

test('signs RFC 9068 access tokens through KMS and verifies with the public key', async () => {
  const { provider } = fixture();
  const token = await signMasAccessToken({ claims, keyProvider: provider });
  const verified = await verifyMasAccessToken({
    token, keyProvider: provider,
    policy: { issuer: claims.iss, audience: claims.aud, clockSkewSeconds: 0, maxTokenLifetimeSeconds: 600 },
    clock: () => claims.iat + 1,
  });
  assert.equal(verified.header.kid, kid);
  assert.equal(verified.claims.sub, claims.sub);
});

test('publishes only the KMS public key in JWKS', async () => {
  const { provider } = fixture();
  const jwks = await createMasAccessTokenJwks({ keyProvider: provider });
  assert.equal(jwks.keys.length, 1);
  assert.deepEqual(Object.keys(jwks.keys[0]).sort(), ['alg', 'crv', 'kid', 'kty', 'use', 'x']);
  assert.equal(jwks.keys[0].kid, kid);
});

test('fails closed when key registry has no unique active key', () => {
  const { provider } = fixture();
  assert.ok(provider);
  assert.throws(() => createAwsKmsMasAccessTokenKeyProvider({
    kmsClient: { send() {} }, DescribeKeyCommand, GetPublicKeyCommand, SignCommand,
    keyRegistry: [{ kid, keyArn, status: 'verify-only' }],
  }), /active MAS access-token KMS key is required/);
});

test('rejects unknown key identifiers', async () => {
  const { provider } = fixture();
  await assert.rejects(() => provider.getPublicKey('unknown'), /Unknown MAS access-token key id/);
});
