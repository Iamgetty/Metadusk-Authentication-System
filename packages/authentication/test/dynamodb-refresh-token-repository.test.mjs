import { createHash } from 'node:crypto';
import test from 'node:test';
import assert from 'node:assert/strict';
import { DynamoDbRefreshTokenRepository } from '../src/dynamodb-refresh-token-repository.mjs';
import { encodeDynamoDbKeyPart } from '../src/dynamodb-key-encoding.mjs';
import { compactMasRecordAttributes } from '../src/dynamodb-record-attributes.mjs';

const at = '2026-12-20T10:00:00.000Z';
const later = '2027-01-01T00:00:00.000Z';
const digestA = 'sha256:v1:' + 'A'.repeat(43);
const digestB = 'sha256:v1:' + 'B'.repeat(43);

function familyRecord() {
  return {
    familyId: 'family-a', tenantId: 'tenant-a', subjectRef: 'subject-a', clientId: 'client-a',
    sessionId: 'session-a', subjectEpoch: 4, status: 'active', version: 1,
    generation: 0, createdAt: at, expiresAt: later,
    absoluteExpiresAt: later, idleExpiresAt: '2026-12-27T10:00:00.000Z',
  };
}

function epochItem(epoch = 4, overrides = {}) {
  return {
    entityType: 'subject_revocation_epoch',
    ...compactMasRecordAttributes({ tenantId: 'tenant-a', subjectRef: 'subject-a', epoch }, ['tenantId', 'subjectRef']),
    ...overrides,
  };
}

function sessionItem(subjectEpoch = 4, expiresAt = later, overrides = {}) {
  return {
    entityType: 'session',
    ...compactMasRecordAttributes({ tenantId: 'tenant-a', subjectRef: 'subject-a', sessionId: 'session-a', clientId: 'client-a', status: 'active', version: 1, subjectEpoch, createdAt: at, expiresAt }, ['tenantId', 'subjectRef']),
    ...overrides,
  };
}


test('family creation rejects a compact epoch or session identity mismatch', async () => {
  for (const [key, item] of [
    ['REVOCATION_EPOCH', epochItem(4, { tenantRef: 'wrong-tenant-ref' })],
    ['SESSION#c2Vzc2lvbi1h', sessionItem(4, later, { subjectHash: 'wrong-subject-ref' })],
  ]) {
    const repository = new DynamoDbRefreshTokenRepository({
      tableName: 'mas-test',
      documentClient: { send: async command => {
        if (command.constructor.name !== 'GetCommand') throw new Error('Identity mismatch must block writes.');
        return { Item: command.input.Key.sk === key ? item : (key === 'REVOCATION_EPOCH' ? sessionItem() : epochItem()) };
      } },
    });
    const record = familyRecord();
    const initialDigestRecord = {
      tenantId: record.tenantId, subjectRef: record.subjectRef, familyId: record.familyId,
      sessionId: record.sessionId, subjectEpoch: record.subjectEpoch, tokenDigest: digestA,
      generation: 0, status: 'active', createdAt: at, expiresAt: later,
    };
    await assert.rejects(repository.createTokenFamily({ familyRecord: record, initialDigestRecord }), /Compact identity binding mismatch/);
  }
});

test('rotation rejects compact epoch and session identity mismatches before transaction', async () => {
  for (const [badKey, badItem] of [
    ['REVOCATION_EPOCH', epochItem(4, { tenantRef: 'wrong-tenant-ref' })],
    ['SESSION#c2Vzc2lvbi1h', sessionItem(4, later, { subjectHash: 'wrong-subject-ref' })],
    ['SESSION#c2Vzc2lvbi1h', sessionItem(4, later, { sessionId: 'session-other' })],
  ]) {
    let transactionCalls = 0;
    const repository = new DynamoDbRefreshTokenRepository({
      tableName: 'mas-test',
      documentClient: { send: async command => {
        if (command.constructor.name === 'TransactWriteCommand') { transactionCalls++; return {}; }
        const key = command.input.Key.sk;
        if (key.startsWith('ROTATION#') || key.startsWith('TOKEN#')) return {};
        if (key.startsWith('FAMILY#')) return { Item: { entityType: 'refresh_family', ...familyRecord() } };
        if (key === badKey) return { Item: badItem };
        return {};
      } },
    });
    await assert.rejects(repository.rotateToken({
      tenantId: 'tenant-a', subjectRef: 'subject-a', clientId: 'client-a', familyId: 'family-a',
      currentTokenDigest: digestA, successorTokenDigest: digestB,
      expectedVersion: 1, rotatedAt: at, idempotencyRef: 'request-identity-check',
    }), /identity binding mismatch/);
    assert.equal(transactionCalls, 0);
  }
});

test('family creation rejects a refresh expiry later than its parent session', async () => {
  const repository = new DynamoDbRefreshTokenRepository({
    tableName: 'mas-test',
    documentClient: { send: async command => {
      if (command.constructor.name === 'GetCommand') {
        if (command.input.Key.sk === 'REVOCATION_EPOCH') return { Item: epochItem() };
        return { Item: sessionItem(4, '2027-01-01T00:00:00.000Z') };
      }
      throw new Error('A refresh family with an excessive expiry must not be written.');
    } },
  });
  const record = familyRecord();
  record.expiresAt = '2027-01-02T00:00:00.000Z';
  record.absoluteExpiresAt = record.expiresAt;
  const initialDigestRecord = {
    tenantId: record.tenantId, subjectRef: record.subjectRef, familyId: record.familyId,
    sessionId: record.sessionId, subjectEpoch: record.subjectEpoch, tokenDigest: digestA,
    generation: 0, status: 'active', createdAt: at, expiresAt: record.expiresAt,
  };
  await assert.rejects(
    repository.createTokenFamily({ familyRecord: record, initialDigestRecord }),
    /session or subject epoch is not active/,
  );
});

test('family creation atomically checks epoch and session and creates family plus initial digest', async () => {
  let captured;
  let preflightReads = 0;
  const repository = new DynamoDbRefreshTokenRepository({
    tableName: 'mas-test',
    documentClient: { send: async command => {
      if (command.constructor.name === 'GetCommand') {
        if (preflightReads++ === 0) return { Item: epochItem() };
        return { Item: sessionItem() };
      }
      captured = command; return {};
    } },
  });
  const record = familyRecord();
  const initialDigestRecord = {
    tenantId: record.tenantId, subjectRef: record.subjectRef, familyId: record.familyId,
    sessionId: record.sessionId, subjectEpoch: record.subjectEpoch, tokenDigest: digestA, generation: 0, status: 'active',
    createdAt: at, expiresAt: later,
  };
  const result = await repository.createTokenFamily({ familyRecord: record, initialDigestRecord });
  assert.equal(result.familyRecord.familyId, record.familyId);
  assert.equal(captured.constructor.name, 'TransactWriteCommand');
  assert.equal(captured.input.TransactItems.length, 5);
  assert.equal(captured.input.TransactItems[0].ConditionCheck.ExpressionAttributeValues[':expectedEpoch'], 4);
  assert.equal(captured.input.TransactItems[1].ConditionCheck.ExpressionAttributeValues[':zero'], 4);
  const sessionCheck = captured.input.TransactItems[1].ConditionCheck;
  assert.match(sessionCheck.ConditionExpression, /#sessionId = :sessionId/);
  assert.equal(sessionCheck.ExpressionAttributeValues[':sessionId'], record.sessionId);
  for (const check of captured.input.TransactItems.slice(0, 2)) {
    assert.match(check.ConditionCheck.ConditionExpression, /#tenantId = :tenantId/);
    assert.match(check.ConditionCheck.ConditionExpression, /#subjectRef = :subjectRef/);
    assert.match(check.ConditionCheck.ConditionExpression, /#tenantRef = :tenantRef/);
    assert.match(check.ConditionCheck.ConditionExpression, /#subjectHash = :subjectHash/);
  }
  const storedFamily = captured.input.TransactItems[2].Put.Item;
  // The adapter must recover sessionId from family reads to locate and validate the parent session.
  assert.equal(storedFamily.sessionId, record.sessionId);
  assert.equal(storedFamily.clientId, record.clientId);
  assert.equal(Object.hasOwn(storedFamily, 'sessionHash'), false);
  const locator = captured.input.TransactItems[4].Put.Item;
  assert.equal(locator.entityType, 'refresh_token_locator');
  assert.equal(locator.familyRef, encodeDynamoDbKeyPart('family-a', 'family-id'));
  assert.equal(locator.tokenDigestHash, encodeDynamoDbKeyPart(digestA, 'token-digest'));
  assert.equal(locator.clientId, record.clientId);
});

test('rotation atomically consumes predecessor, creates one successor and records exact idempotency', async () => {
  const calls = [];
  const repository = new DynamoDbRefreshTokenRepository({
    tableName: 'mas-test',
    documentClient: { send: async command => {
      calls.push(command);
      if (command.constructor.name === 'GetCommand') {
        const key = command.input.Key.sk;
        if (key.startsWith('FAMILY#')) return { Item: { entityType: 'refresh_family', ...familyRecord() } };
        if (key.startsWith('SESSION#')) return { Item: sessionItem() };
        if (key === 'REVOCATION_EPOCH') return { Item: epochItem() };
        return {};
      }
      return {};
    } },
  });
  const result = await repository.rotateToken({
    tenantId: 'tenant-a', subjectRef: 'subject-a', clientId: 'client-a', familyId: 'family-a',
    currentTokenDigest: digestA, successorTokenDigest: digestB,
    expectedVersion: 1, rotatedAt: at, idempotencyRef: 'request-rotate-001',
  });
  assert.equal(result.outcome, 'rotated');
  assert.equal(result.version, 2);
  const transaction = calls.find(command => command.constructor.name === 'TransactWriteCommand');
  assert.equal(transaction.input.TransactItems.length, 7);
  const familyUpdate = transaction.input.TransactItems[2].Update;
  const predecessorUpdate = transaction.input.TransactItems[3].Update;
  assert.match(familyUpdate.UpdateExpression, /#idleExpiresAt = :idleExpiresAt/);
  assert.match(familyUpdate.UpdateExpression, /#expiresAt = :expiresAt/);
  assert.match(familyUpdate.ConditionExpression, /#absoluteExpiresAt > :now/);
  assert.match(familyUpdate.ConditionExpression, /#idleExpiresAt > :now/);
  assert.equal(familyUpdate.ExpressionAttributeValues[':idleExpiresAt'], '2026-12-27T10:00:00.000Z');
  for (const mutation of [familyUpdate, predecessorUpdate]) {
    assert.match(mutation.ConditionExpression, /#tenantId = :tenantId/);
    assert.match(mutation.ConditionExpression, /#subjectRef = :subjectRef/);
    assert.match(mutation.ConditionExpression, /#tenantRef = :tenantRef/);
    assert.match(mutation.ConditionExpression, /#subjectHash = :subjectHash/);
  }
  assert.match(familyUpdate.ConditionExpression, /#familyRef = :familyRef/);
  assert.match(predecessorUpdate.ConditionExpression, /#tokenDigestHash = :tokenDigestHash/);
  const sessionCheck = transaction.input.TransactItems[1].ConditionCheck;
  assert.match(sessionCheck.ConditionExpression, /#sessionId = :sessionId/);
  assert.equal(sessionCheck.ExpressionAttributeValues[':sessionId'], 'session-a');
  assert.match(sessionCheck.ConditionExpression, /#clientId = :clientId/);
  assert.equal(sessionCheck.ExpressionAttributeValues[':clientId'], 'client-a');
  for (const check of transaction.input.TransactItems.slice(0, 2)) {
    assert.match(check.ConditionCheck.ConditionExpression, /#tenantId = :tenantId/);
    assert.match(check.ConditionCheck.ConditionExpression, /#subjectRef = :subjectRef/);
    assert.match(check.ConditionCheck.ConditionExpression, /#tenantRef = :tenantRef/);
    assert.match(check.ConditionCheck.ConditionExpression, /#subjectHash = :subjectHash/);
  }
  assert.match(transaction.input.TransactItems[3].Update.ConditionExpression, /#status = :active/);
  assert.match(transaction.input.TransactItems[4].Put.ConditionExpression, /attribute_not_exists/);
  const locator = transaction.input.TransactItems[5].Put.Item;
  assert.equal(locator.entityType, 'refresh_token_locator');
  assert.equal(locator.tokenDigestHash, encodeDynamoDbKeyPart(digestB, 'token-digest'));
  assert.equal(locator.clientId, 'client-a');
  const rotation = transaction.input.TransactItems[6].Put.Item;
  assert.equal(rotation.successorDigestHash, encodeDynamoDbKeyPart(digestB, 'successor-digest-ref'));
  assert.equal(Object.hasOwn(rotation, 'successorDigestRef'), false);
});

test('reused predecessor digest atomically revokes its family and session', async () => {
  let transactionCalls = 0;
  const repository = new DynamoDbRefreshTokenRepository({
    tableName: 'mas-test',
    documentClient: { send: async command => {
      if (command.constructor.name === 'GetCommand') {
        if (command.input.Key.sk.startsWith('FAMILY#')) return { Item: { entityType: 'refresh_family', ...familyRecord() } };
        if (command.input.Key.sk.startsWith('SESSION#')) return { Item: sessionItem() };
        if (command.input.Key.sk === 'REVOCATION_EPOCH') return { Item: epochItem() };
        if (command.input.Key.sk.startsWith('ROTATION#')) return {};
        if (command.input.Key.sk.startsWith('TOKEN#')) return { Item: { entityType: 'refresh_digest', ...compactMasRecordAttributes({ tenantId: 'tenant-a', subjectRef: 'subject-a', clientId: 'client-a', familyId: 'family-a', tokenDigest: digestA, status: 'consumed' }, ['tenantId', 'subjectRef', 'familyId', 'tokenDigest']) } };
      }
      if (command.constructor.name === 'TransactWriteCommand') {
        transactionCalls += 1;
        return {};
      }
      return {};
    } },
  });
  const result = await repository.rotateToken({
    tenantId: 'tenant-a', subjectRef: 'subject-a', clientId: 'client-a', familyId: 'family-a',
    currentTokenDigest: digestA, successorTokenDigest: digestB,
    expectedVersion: 1, rotatedAt: at, idempotencyRef: 'request-replay-001',
  });
  assert.equal(transactionCalls, 1);
  assert.equal(result.outcome, 'replay_revoked');
});

test('old idempotency receipt cannot return a successor after the family has rotated again', async () => {
  const repository = new DynamoDbRefreshTokenRepository({
    tableName: 'mas-test',
    documentClient: { send: async command => {
      if (command.constructor.name !== 'GetCommand') throw new Error('No write is expected.');
      const key = command.input.Key.sk;
      if (key.startsWith('ROTATION#')) return { Item: {
        entityType: 'refresh_rotation', tenantId: 'tenant-a', subjectRef: 'subject-a', clientId: 'client-a', familyId: 'family-a', idempotencyRef: 'request-old',
        predecessorDigestRef: digestA, successorDigestRef: digestB,
        expectedVersion: 1, committedVersion: 2,
      } };
      if (key.startsWith('FAMILY#')) return { Item: {
        entityType: 'refresh_family', ...familyRecord(), version: 3, generation: 2,
      } };
      throw new Error('The adapter must reject the stale receipt before any more reads.');
    } },
  });
  const result = await repository.rotateToken({
    tenantId: 'tenant-a', subjectRef: 'subject-a', clientId: 'client-a', familyId: 'family-a',
    currentTokenDigest: digestA, successorTokenDigest: digestB,
    expectedVersion: 1, rotatedAt: at, idempotencyRef: 'request-old',
  });
  assert.equal(result.outcome, 'version_conflict');
});

test('ambiguous write returns success only when exact idempotency and successor are reconciled', async () => {
  let transactionCommitted = false;
  const repository = new DynamoDbRefreshTokenRepository({
    tableName: 'mas-test',
    documentClient: { send: async command => {
      if (command.constructor.name === 'GetCommand') {
        const key = command.input.Key.sk;
        if (key.startsWith('FAMILY#')) {
          const stored = familyRecord();
          if (transactionCommitted) { stored.version = 2; stored.generation = 1; }
          return { Item: { entityType: 'refresh_family', ...compactMasRecordAttributes(stored, ['tenantId', 'subjectRef', 'familyId']) } };
        }
        if (key.startsWith('SESSION#')) return { Item: sessionItem() };
        if (key === 'REVOCATION_EPOCH') return { Item: epochItem() };
        if (key.startsWith('ROTATION#')) {
          if (!transactionCommitted) return {};
          return { Item: {
            entityType: 'refresh_rotation',
            ...compactMasRecordAttributes({
              tenantId: 'tenant-a', subjectRef: 'subject-a', clientId: 'client-a', familyId: 'family-a', idempotencyRef: 'request-rotate-002',
              predecessorDigestRef: digestA, successorDigestRef: digestB,
              expectedVersion: 1, committedVersion: 2,
            }, ['tenantId', 'subjectRef', 'familyId', 'idempotencyRef', 'predecessorDigestRef', 'successorDigestRef']),
          } };
        }
        if (key.startsWith('TOKEN#')) {
          const tokenDigest = key.endsWith(Buffer.from(digestB, 'utf8').toString('base64url')) ? digestB : digestA;
          return { Item: {
            entityType: 'refresh_digest',
            ...compactMasRecordAttributes({
              tenantId: 'tenant-a', subjectRef: 'subject-a', clientId: 'client-a', familyId: 'family-a', tokenDigest,
              status: 'active', generation: tokenDigest === digestB ? 1 : 0,
              subjectEpoch: 4, sessionId: 'session-a',
            }, ['tenantId', 'subjectRef', 'familyId', 'sessionId', 'tokenDigest']),
          } };
        }
      }
      if (command.constructor.name === 'TransactWriteCommand') {
        transactionCommitted = true;
        throw new Error('network timeout after commit');
      }
      return {};
    } },
  });
  const result = await repository.rotateToken({
    tenantId: 'tenant-a', subjectRef: 'subject-a', clientId: 'client-a', familyId: 'family-a',
    currentTokenDigest: digestA, successorTokenDigest: digestB,
    expectedVersion: 1, rotatedAt: at, idempotencyRef: 'request-rotate-002',
  });
  assert.equal(result.outcome, 'rotated');
  assert.equal(result.reconciled, true);
});


test('tenant-scoped token locator resolves only a matching digest and identity', async () => {
  const stored = compactMasRecordAttributes({
    tenantId: 'tenant-a', subjectRef: 'subject-a', clientId: 'client-a', familyId: 'family-a', tokenDigest: digestA,
  }, ['tenantId', 'subjectRef', 'familyId', 'tokenDigest']);
  const repository = new DynamoDbRefreshTokenRepository({
    tableName: 'mas-test',
    documentClient: { send: async command => ({
      Item: { pk: command.input.Key.pk, sk: command.input.Key.sk, entityType: 'refresh_token_locator', ...stored, subjectRef: 'subject-a', familyId: 'family-a' },
    }) },
  });
  const result = await repository.findTokenLocator({ tenantId: 'tenant-a', tokenDigest: digestA });
  assert.deepEqual(result, {
    tenantId: 'tenant-a', subjectRef: 'subject-a', clientId: 'client-a', familyId: 'family-a', tokenDigest: digestA,
  });
});

test('family lookup fails closed when stored tenant, subject or family bindings disagree with the key', async () => {
  const repository = new DynamoDbRefreshTokenRepository({
    tableName: 'mas-test',
    documentClient: { send: async command => {
      if (command.constructor.name !== 'GetCommand') throw new Error('No write is expected.');
      if (command.input.Key.sk.startsWith('FAMILY#')) return { Item: {
        pk: command.input.Key.pk, sk: command.input.Key.sk, entityType: 'refresh_family',
        ...familyRecord(), tenantId: 'tenant-other',
      } };
      throw new Error('Mismatched family identity must be rejected before epoch/session reads.');
    } },
  });
  assert.equal(await repository.findTokenFamily({
    tenantId: 'tenant-a', subjectRef: 'subject-a', clientId: 'client-a', familyId: 'family-a',
  }), null);
});


test('refresh-family lookup hydrates compact identity references before parent-session validation', async t => {
  // Keep the fixed fixture inside its validity window regardless of CI date.
  t.mock.timers.enable({ apis: ['Date'], now: Date.parse(at) });
  const record = familyRecord();
  const storedFamily = compactMasRecordAttributes(record, ['tenantId', 'subjectRef', 'familyId']);
  const repository = new DynamoDbRefreshTokenRepository({
    tableName: 'mas-test',
    documentClient: { send: async command => {
      const key = command.input.Key.sk;
      if (key.startsWith('FAMILY#')) {
        return { Item: { pk: command.input.Key.pk, sk: key, entityType: 'refresh_family', ...storedFamily } };
      }
      if (key === 'REVOCATION_EPOCH') {
        return { Item: epochItem(record.subjectEpoch) };
      }
      if (key.startsWith('SESSION#')) {
        return { Item: sessionItem(record.subjectEpoch) };
      }
      throw new Error('Unexpected lookup key: ' + key);
    } },
  });
  const result = await repository.findTokenFamily({
    tenantId: record.tenantId, subjectRef: record.subjectRef, familyId: record.familyId,
  });
  assert.equal(result.tenantId, record.tenantId);
  assert.equal(result.subjectRef, record.subjectRef);
  assert.equal(result.familyId, record.familyId);
  assert.equal(result.sessionId, record.sessionId);
});


test('family revocation condition-checks the tenant, subject and family identity binding', async () => {
  let captured;
  const repository = new DynamoDbRefreshTokenRepository({
    tableName: 'mas-test',
    documentClient: { send: async command => {
      captured = command;
      return { Attributes: {
        entityType: 'refresh_family',
        ...compactMasRecordAttributes({ ...familyRecord(), status: 'revoked', version: 2 }, ['tenantId', 'subjectRef', 'familyId']),
        revokedAt: later, revocationReasonCode: 'user_request',
      } };
    } },
  });
  await repository.revokeTokenFamily({
    tenantId: 'tenant-a', subjectRef: 'subject-a', clientId: 'client-a', familyId: 'family-a',
    expectedVersion: 1, revokedAt: later, reasonCode: 'user_request',
  });
  assert.equal(captured.constructor.name, 'UpdateCommand');
  assert.match(captured.input.ConditionExpression, /#tenantRef = :tenantRef/);
  assert.match(captured.input.ConditionExpression, /#subjectHash = :subjectHash/);
  assert.match(captured.input.ConditionExpression, /#familyRef = :familyRef/);
  assert.match(captured.input.ConditionExpression, /attribute_not_exists\(#tenantRef\)/);
  assert.match(captured.input.ConditionExpression, /attribute_not_exists\(#tenantId\)/);
  assert.equal(captured.input.ExpressionAttributeValues[':tenantRef'], compactMasRecordAttributes({ tenantId: 'tenant-a' }, ['tenantId']).tenantRef);
});


test('family revocation rejects a compact identity reference bound to another tenant', async () => {
  const wrongFamily = compactMasRecordAttributes({
    ...familyRecord(), tenantId: 'tenant-b',
  }, ['tenantId', 'subjectRef', 'familyId']);
  let captured;
  const repository = new DynamoDbRefreshTokenRepository({
    tableName: 'mas-test',
    documentClient: { send: async command => {
      captured = command;
      const expectedTenantRef = command.input.ExpressionAttributeValues[':tenantRef'];
      if (wrongFamily.tenantRef !== expectedTenantRef) {
        const error = new Error('Conditional identity mismatch.');
        error.name = 'ConditionalCheckFailedException';
        throw error;
      }
      throw new Error('The mismatched compact identity must never be accepted.');
    } },
  });
  await assert.rejects(repository.revokeTokenFamily({
    tenantId: 'tenant-a', subjectRef: 'subject-a', clientId: 'client-a', familyId: 'family-a',
    expectedVersion: 1, revokedAt: later, reasonCode: 'user_request',
  }), /version conflict/);
  assert.equal(captured.constructor.name, 'UpdateCommand');
  assert.equal(
    captured.input.ExpressionAttributeValues[':tenantRef'],
    compactMasRecordAttributes({ tenantId: 'tenant-a' }, ['tenantId']).tenantRef,
  );
  assert.notEqual(wrongFamily.tenantRef, captured.input.ExpressionAttributeValues[':tenantRef']);
});



test('family creation rejects a session row whose stored session id differs from its key', async () => {
  let transactionCalls = 0;
  const repository = new DynamoDbRefreshTokenRepository({
    tableName: 'mas-test',
    documentClient: { send: async command => {
      if (command.constructor.name === 'GetCommand') {
        if (command.input.Key.sk === 'REVOCATION_EPOCH') return { Item: epochItem() };
        return { Item: sessionItem(4, later, { sessionId: 'session-other' }) };
      }
      transactionCalls += 1;
      return {};
    } },
  });
  const record = familyRecord();
  const initialDigestRecord = {
    tenantId: record.tenantId, subjectRef: record.subjectRef, familyId: record.familyId,
    sessionId: record.sessionId, subjectEpoch: record.subjectEpoch, tokenDigest: digestA,
    generation: 0, status: 'active', createdAt: at, expiresAt: later,
  };
  await assert.rejects(repository.createTokenFamily({ familyRecord: record, initialDigestRecord }), /Legacy identity binding mismatch: sessionId/);
  assert.equal(transactionCalls, 0);
});


test('refresh repository rejects malformed UTF-16 identifiers before legacy key encoding', async () => {
  let sends = 0;
  const repository = new DynamoDbRefreshTokenRepository({
    tableName: 'mas-test',
    documentClient: { send: async () => { sends += 1; return {}; } },
  });
  const record = familyRecord();
  const initialDigestRecord = {
    tenantId: '\ud800', subjectRef: record.subjectRef, familyId: record.familyId,
    sessionId: record.sessionId, subjectEpoch: record.subjectEpoch, tokenDigest: digestA,
    generation: 0, status: 'active', createdAt: at, expiresAt: later,
  };
  await assert.rejects(repository.createTokenFamily({
    familyRecord: { ...record, tenantId: '\ud800' }, initialDigestRecord,
  }), /tenantId must contain well-formed Unicode/);
  await assert.rejects(repository.rotateToken({
    tenantId: 'tenant-a', subjectRef: '\udc00', clientId: 'client-a', familyId: 'family-a',
    currentTokenDigest: digestA, successorTokenDigest: digestB,
    expectedVersion: 1, rotatedAt: at, idempotencyRef: 'request-unicode',
  }), /subjectRef must contain well-formed Unicode/);
  assert.equal(sends, 0);
});


test('rejects legacy HMAC refresh digests before any DynamoDB access', async () => {
  let reads = 0;
  const repository = new DynamoDbRefreshTokenRepository({
    tableName: 'mas-test',
    documentClient: { send: async () => { reads += 1; return {}; } },
  });
  await assert.rejects(repository.rotateToken({
    tenantId: 'tenant-a', subjectRef: 'subject-a', clientId: 'client-a', familyId: 'family-a',
    currentTokenDigest: 'hmac-sha256:v1:' + 'A'.repeat(43), successorTokenDigest: digestB,
    expectedVersion: 1, rotatedAt: at, idempotencyRef: 'legacy-hmac',
  }), /versioned SHA-256 digest/);
  assert.equal(reads, 0);
});


test('replay revocation atomically disables the family and session and persists a tenant-scoped audit outbox event', async () => {
  let transaction;
  const family = familyRecord();
  const repository = new DynamoDbRefreshTokenRepository({
    tableName: 'mas-test',
    documentClient: { send: async command => {
      if (command.constructor.name === 'GetCommand') {
        const key = command.input.Key.sk;
        if (key.startsWith('FAMILY#')) return { Item: { entityType: 'refresh_family', ...compactMasRecordAttributes(family, ['tenantId', 'subjectRef', 'familyId']) } };
        if (key.startsWith('SESSION#')) return { Item: sessionItem() };
        return {};
      }
      if (command.constructor.name === 'TransactWriteCommand') { transaction = command.input; return {}; }
      throw new Error('Unexpected command');
    } },
  });
  const result = await repository.revokeFamilySessionForReplay({ tenantId: 'tenant-a', subjectRef: 'subject-a', clientId: 'client-a', familyId: 'family-a', replayedAt: at });
  assert.equal(result.outcome, 'replay_revoked');
  assert.equal(transaction.TransactItems.length, 3);
  assert.equal(transaction.TransactItems[0].Update.ExpressionAttributeValues[':reason'], 'refresh_token_replay');
  assert.equal(transaction.TransactItems[1].Update.ExpressionAttributeValues[':reason'], 'refresh_token_replay');
  const auditPut = transaction.TransactItems[2].Put;
  assert.equal(auditPut.Item.entityType, 'security_audit_outbox');
  assert.equal(auditPut.Item.eventType, 'mas.refresh_token.replay_detected');
  assert.equal(auditPut.Item.tenantRef, compactMasRecordAttributes({ tenantId: 'tenant-a' }, ['tenantId']).tenantRef);
  assert.equal(auditPut.Item.status, 'pending');
  assert.equal(JSON.stringify(auditPut.Item).includes(digestA), false);
});

test('replay revocation reconciles an already-persisted audit event without returning a second action', async () => {
  let reads = 0;
  const eventId = createHash('sha256').update(['tenant-a', 'subject-a', 'family-a', 'refresh_token_replay'].join('\\0')).digest('base64url');
  const priorEvent = { ...compactMasRecordAttributes({ tenantId: 'tenant-a', subjectRef: 'subject-a', clientId: 'client-a', familyId: 'family-a', sessionId: 'session-a', eventType: 'mas.refresh_token.replay_detected', occurredAt: at, reasonCode: 'refresh_token_replay', status: 'pending' }, ['tenantId', 'subjectRef', 'familyId', 'sessionId']), eventId };
  const repository = new DynamoDbRefreshTokenRepository({
    tableName: 'mas-test',
    documentClient: { send: async command => {
      reads += 1;
      if (command.constructor.name !== 'GetCommand') throw new Error('An existing audit event must not be rewritten.');
      if (command.input.Key.sk.startsWith('FAMILY#')) return { Item: { entityType: 'refresh_family', ...compactMasRecordAttributes({ ...familyRecord(), status: 'revoked', version: 2 }, ['tenantId', 'subjectRef', 'familyId']) } };
      if (command.input.Key.sk.startsWith('SECURITY_EVENT#')) return { Item: { entityType: 'security_audit_outbox', ...priorEvent } };
      return {};
    } },
  });
  const result = await repository.revokeFamilySessionForReplay({ tenantId: 'tenant-a', subjectRef: 'subject-a', clientId: 'client-a', familyId: 'family-a', replayedAt: at });
  assert.equal(result.outcome, 'replay_revoked');
  assert.equal(result.reconciled, true);
  assert.equal(result.sessionId, 'session-a');
  assert.equal(reads, 2);
});
