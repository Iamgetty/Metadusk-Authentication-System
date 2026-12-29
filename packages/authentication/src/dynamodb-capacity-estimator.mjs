/**
 * Conservative DynamoDB item-size and provisioned-capacity estimator.
 * Number sizing follows AWS's documented approximation (one byte per two
 * significant digits, plus one byte). It is intended for supported scalar
 * records used by MAS; unsupported JS values fail rather than undercount.
 */
const utf8 = value => Buffer.byteLength(value, 'utf8');

function numberBytes(value) {
  if (!Number.isFinite(value)) throw new TypeError('DynamoDB numbers must be finite.');
  const text = String(value).replace(/^-/, '');
  const digits = text.replace(/[.eE+\-]/g, '').replace(/^0+/, '').replace(/0+$/, '');
  return Math.ceil((digits.length || 1) / 2) + 1;
}

function valueBytes(value) {
  if (typeof value === 'string') return utf8(value);
  if (typeof value === 'number') return numberBytes(value);
  if (typeof value === 'boolean' || value === null) return 1;
  if (value instanceof Uint8Array) return value.byteLength;
  if (Array.isArray(value)) return 3 + value.reduce((sum, entry) => sum + 1 + valueBytes(entry), 0);
  if (value && typeof value === 'object') {
    return 3 + Object.entries(value).reduce((sum, [name, entry]) => sum + 1 + utf8(name) + valueBytes(entry), 0);
  }
  throw new TypeError('Unsupported DynamoDB attribute value.');
}

export function estimateDynamoDbItemBytes(item) {
  if (!item || typeof item !== 'object' || Array.isArray(item)) throw new TypeError('A DynamoDB item object is required.');
  return Object.entries(item).reduce((sum, [name, value]) => sum + utf8(name) + valueBytes(value), 0);
}

export function estimateRefreshRotationCapacity({ writeItems, conditionCheckItems, strongReadItems }) {
  if (!Array.isArray(writeItems) || !Array.isArray(conditionCheckItems) || !Array.isArray(strongReadItems)) {
    throw new TypeError('Write, condition-check and strong-read item arrays are required.');
  }
  const writes = writeItems.map((item, index) => {
    const bytes = estimateDynamoDbItemBytes(item);
    return Object.freeze({ index, bytes, transactionalWcu: 2 * Math.ceil(bytes / 1024) });
  });
  const checks = conditionCheckItems.map((item, index) => {
    const bytes = estimateDynamoDbItemBytes(item);
    return Object.freeze({ index, bytes, transactionalRcu: 2 * Math.ceil(bytes / 4096) });
  });
  const reads = strongReadItems.map((item, index) => {
    const bytes = estimateDynamoDbItemBytes(item);
    return Object.freeze({ index, bytes, strongRcu: Math.ceil(bytes / 4096) });
  });
  return Object.freeze({
    writes: Object.freeze(writes),
    conditionChecks: Object.freeze(checks),
    strongReads: Object.freeze(reads),
    totalTransactionalWcu: writes.reduce((sum, item) => sum + item.transactionalWcu, 0),
    totalTransactionalRcu: checks.reduce((sum, item) => sum + item.transactionalRcu, 0),
    totalStrongReadRcu: reads.reduce((sum, item) => sum + item.strongRcu, 0),
  });
}
