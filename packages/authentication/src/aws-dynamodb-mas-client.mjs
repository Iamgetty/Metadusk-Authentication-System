import { DynamoDBClient } from '@aws-sdk/client-dynamodb';
import { DynamoDBDocumentClient } from '@aws-sdk/lib-dynamodb';

/**
 * Lambda/private-subnet DynamoDB document client. The AWS SDK default
 * credential chain supplies the Lambda execution role; dual-stack endpoint
 * resolution is mandatory for the MAS no-NAT IPv6 egress path.
 */
export function createMasDynamoDbDocumentClient({
  region = 'eu-north-1',
  client,
  clientFactory,
  marshallOptions = { removeUndefinedValues: true },
} = {}) {
  if (region !== 'eu-north-1') throw new TypeError('MAS DynamoDB runtime is restricted to eu-north-1.');
  if (client !== undefined && typeof client?.send !== 'function') throw new TypeError('An AWS SDK DynamoDB client is required.');
  if (!marshallOptions || typeof marshallOptions !== 'object' || Array.isArray(marshallOptions)) {
    throw new TypeError('Explicit DynamoDB document marshalling options are required.');
  }
  const sdkClient = client ?? (typeof clientFactory === 'function'
    ? clientFactory({ region, useDualstackEndpoint: true })
    : new DynamoDBClient({ region, useDualstackEndpoint: true }));
  if (!sdkClient || typeof sdkClient.send !== 'function') throw new TypeError('AWS DynamoDB client factory returned an invalid client.');
  return DynamoDBDocumentClient.from(sdkClient, { marshallOptions: { ...marshallOptions } });
}
