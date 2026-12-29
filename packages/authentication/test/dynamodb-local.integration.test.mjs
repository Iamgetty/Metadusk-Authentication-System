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
  } finally {
    try {
      await client.send(new DeleteTableCommand({ TableName: tableName }));
    } catch {
      // The local table may not have been created if setup failed.
    }
    client.destroy();
  }

test('DynamoDB Local isolates identical subject and session identifiers across tenants', {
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
  const tableName = 'mas-tenant-isolation-' + randomUUID().replaceAll('-', '');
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

    const repository = new DynamoDbSessionEpochRepository({ documentClient, tableName });
    const session = tenantId => ({
      tenantId,
      subjectRef: 'same-subject-reference',
      sessionId: 'same-session-reference',
      clientId: 'same-client-reference',
      status: 'active',
      version: 1,
      subjectEpoch: 0,
      createdAt: '2026-12-30T12:00:00.000Z',
      expiresAt: '2099-01-01T00:00:00.000Z',
    });

    await Promise.all([
      repository.createSession(session('tenant-alpha')),
      repository.createSession(session('tenant-beta')),
    ]);

    const [alpha, beta] = await Promise.all([
      repository.findSession({
        tenantId: 'tenant-alpha',
        subjectRef: 'same-subject-reference',
        sessionId: 'same-session-reference',
      }),
      repository.findSession({
        tenantId: 'tenant-beta',
        subjectRef: 'same-subject-reference',
        sessionId: 'same-session-reference',
      }),
    ]);
    assert.equal(alpha?.tenantId, 'tenant-alpha');
    assert.equal(beta?.tenantId, 'tenant-beta');

    assert.equal(await repository.findSession({
      tenantId: 'tenant-alpha',
      subjectRef: 'same-subject-reference',
      sessionId: 'not-created-in-alpha',
    }), null);
    assert.equal(await repository.findSession({
      tenantId: 'tenant-beta',
      subjectRef: 'same-subject-reference',
      sessionId: 'not-created-in-beta',
    }), null);

    const [alphaEpoch, betaEpoch] = await Promise.all([
      repository.findSubjectEpoch({ tenantId: 'tenant-alpha', subjectRef: 'same-subject-reference' }),
      repository.findSubjectEpoch({ tenantId: 'tenant-beta', subjectRef: 'same-subject-reference' }),
    ]);
    assert.equal(alphaEpoch.epoch, 0);
    assert.equal(betaEpoch.epoch, 0);

    await repository.revokeSubjectSessions({
      tenantId: 'tenant-alpha',
      subjectRef: 'same-subject-reference',
      expectedEpoch: 0,
      revokedAt: '2026-12-30T12:05:00.000Z',
      reasonCode: 'tenant-isolation-test',
    });

    assert.equal(await repository.findSession({
      tenantId: 'tenant-alpha',
      subjectRef: 'same-subject-reference',
      sessionId: 'same-session-reference',
    }), null);
    assert.equal((await repository.findSession({
      tenantId: 'tenant-beta',
      subjectRef: 'same-subject-reference',
      sessionId: 'same-session-reference',
    }))?.status, 'active');
    assert.equal((await repository.findSubjectEpoch({
      tenantId: 'tenant-beta',
      subjectRef: 'same-subject-reference',
    })).epoch, 0);
  } finally {
    try {
      await client.send(new DeleteTableCommand({ TableName: tableName }));
    } catch {
      // The local table may not have been created if setup failed.
    }
    client.destroy();
  }
});

});
