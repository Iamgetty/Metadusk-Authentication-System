import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { DynamoDbDiiEvidenceKeyRegistry } from './dynamodb-dii-evidence-key-registry.mjs';
import { DynamoDbDiiEvidenceKmsKeyBindingRepository } from './dynamodb-dii-evidence-kms-key-binding-repository.mjs';

const scope = {
  serviceIdentity: 'mas', tenantId: 'tenant-a', authorityId: 'authority-a',
  purpose: 'mas-tenant-organisation-binding',
};
const { publicKey } = generateKeyPairSync('ed25519');
const publicKeySpkiPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
const now = new Date('2026-12-30T12:00:00.000Z');

function harness(handler = async () => ({})) {
  const calls = [];
  const documentClient = { async send(command) { calls.push(command); return handler(command); } };
  return { calls, documentClient };
}
const allowed = async () => true;
const denied = async () => false;

test('registers only Ed25519 public key material and writes audit atomically', async () => {
  const h = harness();
  const registry = new DynamoDbDiiEvidenceKeyRegistry({
    documentClient: h.documentClient, tableName: 'metadusk-mas-session-state', clock: () => now,
  });
  const result = await registry.registerKey({
    ...scope, keyId: 'key-a', actorIdentityId: 'operator-a', publicKeySpkiPem,
  }, { authorization: allowed });
  assert.equal(result.status, 'pending');
  const tx = h.calls[0].input.TransactItems;
  assert.equal(tx.length, 2);
  assert.equal(tx[0].Put.Item.algorithm, 'Ed25519');
  assert.equal(tx[0].Put.Item.status, 'pending');
  assert.equal(tx[0].Put.Item.publicKeySpkiPem, publicKeySpkiPem);
  assert.equal('privateKey' in tx[0].Put.Item, false);
  assert.equal(tx[1].Put.Item.action, 'registered');
});

test('denies unauthorized registration and rejects non-Ed25519 keys', async () => {
  const h = harness();
  const registry = new DynamoDbDiiEvidenceKeyRegistry({
    documentClient: h.documentClient, tableName: 'metadusk-mas-session-state', clock: () => now,
  });
  await assert.rejects(registry.registerKey({
    ...scope, keyId: 'key-a', actorIdentityId: 'operator-a', publicKeySpkiPem,
  }, { authorization: denied }), /authorization denied/);
  await assert.rejects(registry.registerKey({
    ...scope, keyId: 'key-b', actorIdentityId: 'operator-a', publicKeySpkiPem: 'not a key',
  }, { authorization: allowed }));
  assert.equal(h.calls.length, 0);
});

test('activates pending key with a conditional transaction and a single active pointer', async () => {
  const candidate = {
    entityType: 'dii_evidence_signing_key', status: 'pending',
    notBefore: now.toISOString(), notAfter: null, revokedAt: null,
  };
  const h = harness(command => {
    if (command.constructor.name !== 'GetCommand') return {};
    return command.input.Key.sk.startsWith('ACTIVE_EVIDENCE_KEY#')
      ? { Item: undefined } : { Item: candidate };
  });
  const registry = new DynamoDbDiiEvidenceKeyRegistry({
    documentClient: h.documentClient, tableName: 'metadusk-mas-session-state', clock: () => now,
  });
  const result = await registry.activateKey({
    ...scope, keyId: 'key-a', actorIdentityId: 'operator-a',
  }, { authorization: allowed });
  assert.equal(result.status, 'active');
  const tx = h.calls.find(c => c.constructor.name === 'TransactWriteCommand').input.TransactItems;
  assert.equal(tx.length, 3);
  assert.equal(tx[0].Update.ExpressionAttributeValues[':null'], null);
  assert.equal(tx[1].Put.Item.entityType, 'dii_active_evidence_key');
  assert.equal(tx[2].Put.Item.action, 'activated');
});

test('registers KMS ARN metadata only after finding a scoped public-key record', async () => {
  const key = { entityType: 'dii_evidence_signing_key', status: 'pending', revokedAt: null };
  const h = harness(command => command.constructor.name === 'GetCommand' ? { Item: key } : {});
  const repo = new DynamoDbDiiEvidenceKmsKeyBindingRepository({
    documentClient: h.documentClient, tableName: 'metadusk-mas-session-state', clock: () => now,
  });
  const result = await repo.registerBinding({
    ...scope, keyId: 'key-a', actorIdentityId: 'operator-a',
    kmsKeyArn: 'arn:aws:kms:eu-north-1:123456789012:key/abc-def',
  }, { authorization: allowed });
  assert.equal(result.status, 'pending');
  const tx = h.calls.find(c => c.constructor.name === 'TransactWriteCommand').input.TransactItems;
  assert.equal(tx[0].Put.Item.kmsKeyArn, 'arn:aws:kms:eu-north-1:123456789012:key/abc-def');
  assert.equal(tx[0].Put.Item.status, 'pending');
  assert.equal('privateKey' in tx[0].Put.Item, false);
  assert.equal(tx[1].Put.Item.action, 'registered');
});

test('resolves KMS ARN only when both binding and signing key are active', async () => {
  const h = harness(command => {
    if (command.input.Key.sk.startsWith('EVIDENCE_KMS_BINDING#')) {
      return { Item: { entityType: 'dii_evidence_kms_key_binding', status: 'active', revokedAt: null, kmsKeyArn: 'arn:aws:kms:eu-north-1:123456789012:key/abc-def' } };
    }
    return { Item: { entityType: 'dii_evidence_signing_key', status: 'active', revokedAt: null } };
  });
  const repo = new DynamoDbDiiEvidenceKmsKeyBindingRepository({
    documentClient: h.documentClient, tableName: 'metadusk-mas-session-state', clock: () => now,
  });
  assert.equal(await repo.resolveKmsKeyArn({ ...scope, keyId: 'key-a' }),
    'arn:aws:kms:eu-north-1:123456789012:key/abc-def');
});

test('fails closed on malformed KMS ARNs and unauthorized binding changes', async () => {
  const h = harness();
  const repo = new DynamoDbDiiEvidenceKmsKeyBindingRepository({
    documentClient: h.documentClient, tableName: 'metadusk-mas-session-state', clock: () => now,
  });
  await assert.rejects(repo.registerBinding({
    ...scope, keyId: 'key-a', actorIdentityId: 'operator-a', kmsKeyArn: 'not-an-arn',
  }, { authorization: allowed }), /full AWS KMS key ARN/);
  await assert.rejects(repo.registerBinding({
    ...scope, keyId: 'key-a', actorIdentityId: 'operator-a',
    kmsKeyArn: 'arn:aws:kms:eu-north-1:123456789012:key/abc-def',
  }, { authorization: denied }), /authorization denied/);
  assert.equal(h.calls.length, 0);
});
