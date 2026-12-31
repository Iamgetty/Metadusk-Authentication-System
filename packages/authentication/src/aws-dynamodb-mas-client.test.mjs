import test from 'node:test';
import assert from 'node:assert/strict';
import { DynamoDBClient } from '@aws-sdk/client-dynamodb';
import { DynamoDBDocumentClient } from '@aws-sdk/lib-dynamodb';
import { createMasDynamoDbDocumentClient } from './aws-dynamodb-mas-client.mjs';

test('MAS DynamoDB document client requires eu-north-1 and dual-stack endpoint resolution', () => {
  let config;
  const documentClient = createMasDynamoDbDocumentClient({
    clientFactory(value) {
      config = value;
      return new DynamoDBClient({
        ...value,
        credentials: { accessKeyId: 'test-only', secretAccessKey: 'test-only' },
      });
    },
  });
  assert.equal(documentClient instanceof DynamoDBDocumentClient, true);
  assert.deepEqual(config, { region: 'eu-north-1', useDualstackEndpoint: true });
  assert.equal(Object.hasOwn(config, 'credentials'), false);
  assert.equal(Object.hasOwn(config, 'endpoint'), false);
  documentClient.destroy();
});

test('MAS DynamoDB document client rejects other AWS regions and malformed marshalling policy', () => {
  assert.throws(() => createMasDynamoDbDocumentClient({ region: 'us-east-1' }), /eu-north-1/);
  assert.throws(() => createMasDynamoDbDocumentClient({ marshallOptions: null }), /marshalling options/);
});
