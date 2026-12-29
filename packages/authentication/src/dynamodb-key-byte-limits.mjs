const MAX_PARTITION_KEY_BYTES = 2048;
const MAX_SORT_KEY_BYTES = 1024;

/** Reject keys outside DynamoDB's UTF-8 byte limits before any request is sent. */
export function assertDynamoDbKeyByteLimits(key) {
  if (!key || typeof key !== 'object' || typeof key.pk !== 'string' || typeof key.sk !== 'string') {
    throw new TypeError('A DynamoDB string partition and sort key are required.');
  }
  const partitionBytes = Buffer.byteLength(key.pk, 'utf8');
  const sortBytes = Buffer.byteLength(key.sk, 'utf8');
  if (partitionBytes > MAX_PARTITION_KEY_BYTES) {
    throw new RangeError('MAS DynamoDB partition key exceeds the 2,048-byte limit.');
  }
  if (sortBytes > MAX_SORT_KEY_BYTES) {
    throw new RangeError('MAS DynamoDB sort key exceeds the 1,024-byte limit.');
  }
  return key;
}
