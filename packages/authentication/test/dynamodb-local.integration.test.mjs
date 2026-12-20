import test from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import {
  CreateTableCommand,
  DeleteTableCommand,
  DescribeTableCommand,
  DynamoDBClient,
} from '@aws-sdk/client-dynamodb';
import { DynamoDBDocumentClient } from '@aws-sdk/lib-dynamodb';
import { DynamoDbEnrollmentIntentRepository } from '../src/dynamodb-enrollment-intent-repository.mjs';
import { DynamoDbSessionEpochRepository } from '../src/dynamodb-session-epoch-repository.mjs';
import { DynamoDbRefreshTokenRepository } from '../src/dynamodb-refresh-token-repository.mjs';

const endpoint = process.env.DYNAMODB_LOCAL_ENDPOINT;
const at = '2026-12-18T12:00:00.000Z';
const updatedAt = '2026-12-18T12:01:00.000Z';
const verifier = '$argon2id$v=19$m=19456,t=2,p=1$' +
  Buffer.alloc(16, 1).toString('base64').replace(/=+$/, '') + '$' +
  Buffer.alloc(32, 2).toString('base64').replace(/=+$/, '');
const replacementVerifier = '$argon2id$v=19$m=19456,t=2,p=1$' +
  Buffer.alloc(16, 3).toString('base64').replace(/=+$/, '') + '$' +
  Buffer.alloc(32, 4).toString('base64').replace(/=+$/, '');

test('DynamoDB Local qualifies reservation, atomic completion, lookup and credential CAS', {
  skip: !endpoint ? 'Set DYNAMODB_LOCAL_ENDPOINT to run the local DynamoDB integration test.' : false,
}, async () => {
  const localUrl = new URL(endpoint);
  if (localUrl.protocol !== 'http:' ||
      !['127.0.0.1', 'localhost'].includes(localUrl.hostname)) {
    throw new Error('DYNAMODB_LOCAL_ENDPOINT must point to localhost; cloud endpoints are forbidden.');
  }

  const client = new DynamoDBClient({
    endpoint: localUrl.toString(),
    region: 'local',
    credentials: { accessKeyId: 'local', secretAccessKey: 'local' },
  });
  const documentClient = DynamoDBDocumentClient.from(client, {
    marshallOptions: { removeUndefinedValues: true },
  });
  const tableName = 'mas-local-' + randomUUID().replaceAll('-', '');
  try {
    await client.send(new CreateTableCommand({
      TableName: tableName,
      BillingMode: 'PROVISIONED',
      ProvisionedThroughput: { ReadCapacityUnits: 25, WriteCapacityUnits: 25 },
      AttributeDefinitions: [
        { AttributeName: 'pk', AttributeType: 'S' },
        { AttributeName: 'sk', AttributeType: 'S' },
      ],
      KeySchema: [
        { AttributeName: 'pk', KeyType: 'HASH' },
        { AttributeName: 'sk', KeyType: 'RANGE' },
      ],
    }));

    let active = false;
    for (let attempt = 0; attempt < 20; attempt += 1) {
      const described = await client.send(new DescribeTableCommand({ TableName: tableName }));
      if (described.Table?.TableStatus === 'ACTIVE') {
        active = true;
        break;
      }
      await new Promise(resolve => setTimeout(resolve, 100));
    }
    assert.equal(active, true, 'DynamoDB Local table did not become active.');

    const repository = new DynamoDbEnrollmentIntentRepository({ documentClient, tableName });
    const key = {
      tenantId: 'tenant-local',
      clientId: 'client-local',
      enrollmentRequestRef: 'request-local-001',
    };
    const reserved = {
      intentId: 'intent-local-001',
      ...key,
      identityRequestBinding: { keyVersion: 'mas-binding-v1', mac: 'a'.repeat(64) },
      verifier,
      status: 'reserved',
      version: 1,
      subjectRef: null,
      credentialId: null,
      createdAt: at,
      updatedAt: at,
    };

    const reservations = await Promise.all(
      Array.from({ length: 5 }, () => repository.reserveEnrollmentIntent(reserved)),
    );
    assert.ok(reservations.every(record => record.intentId === reserved.intentId));
    assert.equal((await repository.findEnrollmentIntent(key)).status, 'reserved');

    const credentialRecord = {
      credentialId: 'cred_local_1234567890',
      tenantId: key.tenantId,
      subjectRef: 'mdi_sub_local_1234567890',
      enrollmentRequestRef: key.enrollmentRequestRef,
      verifier,
      status: 'active',
      version: 1,
      createdAt: at,
      updatedAt: at,
    };
    const completion = {
      key,
      expectedVersion: 1,
      subjectRef: credentialRecord.subjectRef,
      credentialRecord,
      outboxEvent: {
        eventType: 'identity_registration_completed',
        tenantId: key.tenantId,
        clientId: key.clientId,
        subjectRef: credentialRecord.subjectRef,
        enrollmentRequestRef: key.enrollmentRequestRef,
        credentialId: credentialRecord.credentialId,
        occurredAt: updatedAt,
      },
      completedAt: updatedAt,
    };
    const completed = await repository.completeEnrollmentIntent(completion);
    assert.equal(completed.status, 'completed');
    assert.equal(completed.version, 2);
    assert.equal((await repository.completeEnrollmentIntent(completion)).status, 'completed');

    const bySubject = await repository.findPasswordCredential({
      tenantId: key.tenantId, subjectRef: credentialRecord.subjectRef,
    });
    const byEnrollment = await repository.findPasswordCredentialByEnrollmentRequest({
      tenantId: key.tenantId, clientId: key.clientId,
      enrollmentRequestRef: key.enrollmentRequestRef,
    });
    assert.equal(bySubject.credentialId, credentialRecord.credentialId);
    assert.equal(byEnrollment.subjectRef, credentialRecord.subjectRef);

    const changed = await repository.replacePasswordVerifier({
      tenantId: key.tenantId,
      subjectRef: credentialRecord.subjectRef,
      expectedVersion: 1,
      verifier: replacementVerifier,
      updatedAt,
    });
    assert.equal(changed.version, 2);
    assert.equal(changed.verifier, replacementVerifier);

    const disabled = await repository.setPasswordCredentialStatus({
      tenantId: key.tenantId,
      subjectRef: credentialRecord.subjectRef,
      expectedVersion: 2,
      status: 'disabled',
      updatedAt,
    });
    assert.equal(disabled.version, 3);
    assert.equal(disabled.status, 'disabled');

    const concurrentChanges = await Promise.allSettled([
      repository.setPasswordCredentialStatus({
        tenantId: key.tenantId,
        subjectRef: credentialRecord.subjectRef,
        expectedVersion: 3,
        status: 'active',
        updatedAt,
      }),
      repository.setPasswordCredentialStatus({
        tenantId: key.tenantId,
        subjectRef: credentialRecord.subjectRef,
        expectedVersion: 3,
        status: 'disabled',
        updatedAt,
      }),
    ]);
    assert.equal(concurrentChanges.filter(result => result.status === 'fulfilled').length, 1);
    assert.equal(concurrentChanges.filter(result => result.status === 'rejected').length, 1);

    
    // Exercise durable session/epoch operations against the same local table.
    const sessions = new DynamoDbSessionEpochRepository({ documentClient, tableName });
    const subject = { tenantId: 'tenant-local', subjectRef: 'subject-session-local' };
    const epoch = await sessions.initializeSubjectEpoch({ ...subject, updatedAt: at });
    assert.equal(epoch.epoch, 0);
    const session = {
      ...subject, sessionId: 'session-local-001', clientId: 'client-local',
      status: 'active', version: 1, subjectEpoch: epoch.epoch,
      createdAt: at, expiresAt: '2099-01-01T00:00:00.000Z',
    };
    assert.deepEqual(await sessions.createSession(session), session);
    assert.equal((await sessions.findSession({
      ...subject, sessionId: session.sessionId,
    })).sessionId, session.sessionId);
    const revokedSession = await sessions.revokeSession({
      ...subject, sessionId: session.sessionId, expectedVersion: 1,
      revokedAt: updatedAt, reasonCode: 'test_revocation',
    });
    assert.equal(revokedSession.status, 'revoked');
    assert.equal(await sessions.findSession({
      ...subject, sessionId: session.sessionId,
    }), null);

    const nextEpoch = await sessions.revokeSubjectSessions({
      ...subject, expectedEpoch: 0, revokedAt: updatedAt, reasonCode: 'subject_revocation',
    });
    assert.equal(nextEpoch.epoch, 1);

    
    // A first session and subject-wide revocation racing on a missing epoch
    // must never leave a session valid after the epoch increment.
    const raceSubject = { tenantId: 'tenant-local', subjectRef: 'subject-epoch-race-local' };
    const raceSession = {
      ...raceSubject, sessionId: 'session-epoch-race-local', clientId: 'client-local',
      status: 'active', version: 1, subjectEpoch: 0,
      createdAt: at, expiresAt: '2099-01-01T00:00:00.000Z',
    };
    const epochRace = await Promise.allSettled([
      sessions.createSession(raceSession),
      sessions.revokeSubjectSessions({
        ...raceSubject, expectedEpoch: 0, revokedAt: updatedAt, reasonCode: 'race_test',
      }),
    ]);
    assert.equal(epochRace[1].status, 'fulfilled');
    assert.equal(epochRace[1].value.epoch, 1);
    assert.equal(await sessions.findSession({
      ...raceSubject, sessionId: raceSession.sessionId,
    }), null);

    
    const refreshSubject = { tenantId: 'tenant-local', subjectRef: 'subject-refresh-local' };
    const refreshEpoch = await sessions.initializeSubjectEpoch({ ...refreshSubject, updatedAt: at });
    const refreshSession = {
      ...refreshSubject, sessionId: 'session-refresh-local', clientId: 'client-local',
      status: 'active', version: 1, subjectEpoch: refreshEpoch.epoch,
      createdAt: at, expiresAt: '2099-01-01T00:00:00.000Z',
    };
    await sessions.createSession(refreshSession);
    const refresh = new DynamoDbRefreshTokenRepository({ documentClient, tableName });
    const familyRecord = {
      familyId: 'family-refresh-local', ...refreshSubject,
      sessionId: refreshSession.sessionId, subjectEpoch: refreshEpoch.epoch,
      status: 'active', version: 1, generation: 0,
      createdAt: at, expiresAt: '2099-01-01T00:00:00.000Z',
    };
    const firstDigest = 'hmac-sha256:v1:' + 'A'.repeat(43);
    const secondDigest = 'hmac-sha256:v1:' + 'B'.repeat(43);
    await refresh.createTokenFamily({
      familyRecord,
      initialDigestRecord: {
        ...refreshSubject, familyId: familyRecord.familyId,
        sessionId: familyRecord.sessionId, subjectEpoch: familyRecord.subjectEpoch,
        tokenDigest: firstDigest, generation: 0, status: 'active',
        createdAt: at, expiresAt: familyRecord.expiresAt,
      },
    });
    const rotated = await refresh.rotateToken({
      ...refreshSubject, familyId: familyRecord.familyId,
      currentTokenDigest: firstDigest, successorTokenDigest: secondDigest,
      expectedVersion: 1, rotatedAt: updatedAt, idempotencyRef: 'rotate-local-001',
    });
    assert.equal(rotated.outcome, 'rotated');
    assert.equal(rotated.version, 2);
    assert.equal((await refresh.findTokenFamily({
      ...refreshSubject, familyId: familyRecord.familyId,
    })).version, 2);

    
    const raceFamily = {
      ...familyRecord, familyId: 'family-refresh-race-local',
    };
    const raceFirst = 'hmac-sha256:v1:' + 'C'.repeat(43);
    const raceSecondA = 'hmac-sha256:v1:' + 'D'.repeat(43);
    const raceSecondB = 'hmac-sha256:v1:' + 'E'.repeat(43);
    await refresh.createTokenFamily({
      familyRecord: raceFamily,
      initialDigestRecord: {
        ...refreshSubject, familyId: raceFamily.familyId,
        sessionId: raceFamily.sessionId, subjectEpoch: raceFamily.subjectEpoch,
        tokenDigest: raceFirst, generation: 0, status: 'active',
        createdAt: at, expiresAt: raceFamily.expiresAt,
      },
    });
    const concurrentRotations = await Promise.all([
      refresh.rotateToken({
        ...refreshSubject, familyId: raceFamily.familyId,
        currentTokenDigest: raceFirst, successorTokenDigest: raceSecondA,
        expectedVersion: 1, rotatedAt: updatedAt, idempotencyRef: 'race-rotation-a',
      }),
      refresh.rotateToken({
        ...refreshSubject, familyId: raceFamily.familyId,
        currentTokenDigest: raceFirst, successorTokenDigest: raceSecondB,
        expectedVersion: 1, rotatedAt: updatedAt, idempotencyRef: 'race-rotation-b',
      }),
    ]);
    assert.equal(concurrentRotations.filter(result => result.outcome === 'rotated').length, 1);
    assert.equal(concurrentRotations.filter(result => result.outcome === 'replay_detected').length, 1);
  } finally {
    try {
      await client.send(new DeleteTableCommand({ TableName: tableName }));
    } catch {
      // The local table may not have been created if setup failed.
    }
    client.destroy();
  }
});
