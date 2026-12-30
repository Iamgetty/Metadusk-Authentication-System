import test from 'node:test';
import assert from 'node:assert/strict';
import { createMasTotpChallengeService } from './mas-totp-challenge-service.mjs';

const input={contractVersion:'0.1',authenticationRequestRef:'request-a',tenantId:'tenant-a',
  subjectRef:'subject-a',clientId:'client-a',factorType:'totp'};

test('creates a durable tenant and subject bound TOTP challenge with explicit expiry',async()=>{
  const records=[];
  const service=createMasTotpChallengeService({
    challengeRepository:{async createChallenge(record){records.push(record);}},
    challengeTtlSeconds:120,clock:()=>new Date('2026-12-30T00:00:00.000Z'),createId:()=>'challenge-a',
  });
  const result=await service.createChallenge(input);
  assert.equal(result.challengeRef,'challenge-a');
  assert.equal(result.expiresAt,'2026-12-30T00:02:00.000Z');
  assert.deepEqual(records[0],{
    tenantId:'tenant-a',challengeId:'challenge-a',subjectRef:'subject-a',clientId:'client-a',
    authenticationRequestRef:'request-a',factorType:'totp',purpose:'mfa-step-up',status:'pending',
    createdAt:'2026-12-30T00:00:00.000Z',expiresAt:'2026-12-30T00:02:00.000Z',
  });
});

test('rejects unsupported factor types, extra caller fields and invalid TTL without writes',async()=>{
  let writes=0;
  const repository={async createChallenge(){writes+=1;}};
  assert.throws(()=>createMasTotpChallengeService({challengeRepository:repository}),/TTL/);
  const service=createMasTotpChallengeService({challengeRepository:repository,challengeTtlSeconds:90});
  await assert.rejects(service.createChallenge({...input,factorType:'webauthn'}),/Only the configured TOTP/);
  await assert.rejects(service.createChallenge({...input,subjectRef:'subject-a',extra:'no'}),/unsupported fields/);
  assert.equal(writes,0);
});

test('fails closed when durable challenge persistence fails',async()=>{
  const service=createMasTotpChallengeService({
    challengeRepository:{async createChallenge(){throw new Error('unavailable');}},
    challengeTtlSeconds:90,
  });
  await assert.rejects(service.createChallenge(input),/unavailable/);
});
