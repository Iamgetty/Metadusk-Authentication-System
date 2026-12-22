function required(value, field, maximum) {
  if (typeof value !== 'string' || value.length < 1 || value.length > maximum || value.trim() !== value) {
    throw new TypeError(field + ' is invalid.');
  }
  return value;
}

function expiryDate(value) {
  if (!Number.isSafeInteger(value) || value < 1) {
    throw new TypeError('expiresAt must be Unix epoch seconds.');
  }
  const result = new Date(value * 1000);
  if (!Number.isFinite(result.getTime())) throw new TypeError('expiresAt is outside the supported date range.');
  return result;
}

/**
 * MAS-owned PostgreSQL replay ledger for verified DII RFC 9421 responses.
 * A nonce is consumed atomically across MAS instances. This adapter never
 * creates a pool, database, migration or alternative persistence authority.
 */
export class PostgresDiiResponseReplayLedger {
  constructor({ pool, clock = () => new Date() } = {}) {
    if (!pool || typeof pool.query !== 'function') {
      throw new TypeError('An operator-owned MAS PostgreSQL pool is required.');
    }
    if (typeof clock !== 'function') throw new TypeError('A clock function is required.');
    this.pool = pool;
    this.clock = clock;
  }

  async healthCheck() {
    try {
      await this.pool.query('SELECT 1 FROM mas_auth.dii_response_replay_markers LIMIT 1');
      return true;
    } catch { return false; }
  }

  async consume({ scope, keyId, nonce, expiresAt, correlationId } = {}) {
    required(scope, 'scope', 512);
    required(keyId, 'keyId', 256);
    required(nonce, 'nonce', 128);
    required(correlationId, 'correlationId', 128);
    if (!/^[A-Za-z0-9_-]{32,128}$/.test(nonce)) throw new TypeError('DII response nonce is invalid.');
    if (!/^[A-Za-z0-9_-]{24,128}$/.test(correlationId)) throw new TypeError('DII response correlation ID is invalid.');
    const expiry = expiryDate(expiresAt);
    const consumedAt = this.clock();
    if (!(consumedAt instanceof Date) || !Number.isFinite(consumedAt.getTime())) {
      throw new TypeError('Clock returned an invalid date.');
    }
    if (expiry <= consumedAt) return false;
    const result = await this.pool.query(
      `INSERT INTO mas_auth.dii_response_replay_markers
       (scope,key_id,nonce,correlation_id,expires_at,consumed_at)
       VALUES ($1,$2,$3,$4,$5,$6)
       ON CONFLICT (scope,key_id,nonce) DO NOTHING
       RETURNING nonce`,
      [scope,keyId,nonce,correlationId,expiry,consumedAt],
    );
    return result.rowCount === 1;
  }

  async pruneExpired({ safeBefore } = {}) {
    if (!(safeBefore instanceof Date) || !Number.isFinite(safeBefore.getTime())) {
      throw new TypeError('A policy-approved safeBefore Date is required.');
    }
    const result = await this.pool.query(
      'DELETE FROM mas_auth.dii_response_replay_markers WHERE expires_at < $1',
      [safeBefore],
    );
    return result.rowCount ?? 0;
  }
}

export function createPostgresDiiResponseReplayLedger(options) {
  return new PostgresDiiResponseReplayLedger(options);
}
