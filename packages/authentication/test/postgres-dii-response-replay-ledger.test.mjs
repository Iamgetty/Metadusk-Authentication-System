import test from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import pg from 'pg';
import { createPostgresDiiResponseReplayLedger } from '../src/postgres-dii-response-replay-ledger.mjs';

const connectionString = process.env.MAS_POSTGRES_TEST_URL;

test('PostgreSQL DII response replay ledger consumes nonces once across scopes and supports explicit expiry pruning',
  { skip: !connectionString && 'MAS_POSTGRES_TEST_URL is not configured' },
  async () => {
    const { Pool } = pg;
    const pool = new Pool({ connectionString, max: 2 });
    const scope = 'test:dii-response:' + randomUUID();
    const keyId = 'dii-key-' + randomUUID();
    const nonce = 'abcdefghijklmnopqrstuvwx12345678';
    const correlationId = 'abcdefghijklmnopqrstuvwx12345678';
    let now = new Date('2026-12-22T10:00:00.000Z');
    const ledger = createPostgresDiiResponseReplayLedger({ pool, clock: () => now });
    try {
      assert.equal(await ledger.healthCheck(), true);
      const input = { scope, keyId, nonce, correlationId, expiresAt: Math.floor(now.getTime() / 1000) + 60 };
      assert.equal(await ledger.consume(input), true);
      assert.equal(await ledger.consume(input), false);
      assert.equal(await ledger.consume({ ...input, scope: scope + ':different' }), true);
      assert.equal(await ledger.consume({ ...input, keyId: keyId + ':different' }), true);
      assert.equal(await ledger.consume({ ...input, nonce: 'zyxwvutsrqponmlkjihgfedcba987654' }), true);
      assert.equal(await ledger.consume({ ...input, expiresAt: Math.floor(now.getTime() / 1000) - 1 }), false);
      await assert.rejects(ledger.consume({ ...input, nonce: 'short' }), /nonce is invalid/);
      await assert.rejects(ledger.pruneExpired({ safeBefore: 'not-a-date' }), /safeBefore/);
      now = new Date('2026-12-22T10:02:00.000Z');
      assert.equal(await ledger.pruneExpired({ safeBefore: now }), 4);
      assert.equal(await ledger.consume(input), false);
    } finally {
      await pool.query('DELETE FROM mas_auth.dii_response_replay_markers WHERE scope LIKE $1', [scope + '%']);
      await pool.end();
    }
  });
