import {
  EnrollmentIntentRepository, validateEnrollmentIntentCompletion,
  validateEnrollmentIntentKey, validateEnrollmentIntentRecord,
} from './enrollment-intent-repository.mjs';
import {
  validateCredentialLookupKey, validateEnrollmentRequestLookupKey,
  validatePasswordCredentialRecord, validatePasswordCredentialStatusChange,
  validatePasswordVerifierReplacement,
} from '@metadusk/mas-credentials/credential-repository';

function json(value, field) { try { return JSON.parse(value); } catch { throw new Error('Corrupt MAS ' + field + '.'); } }
function intent(row) {
  if (!row) return null;
  return validateEnrollmentIntentRecord({
    intentId: row.intent_id, tenantId: row.tenant_id, clientId: row.client_id,
    enrollmentRequestRef: row.enrollment_request_ref,
    identityRequestBinding: json(row.identity_request_binding_json, 'identity binding'),
    verifier: json(row.verifier_json, 'password verifier'), status: row.status,
    version: row.version, subjectRef: row.subject_ref, credentialId: row.credential_id,
    createdAt: row.created_at, updatedAt: row.updated_at,
  });
}
function credential(row) {
  if (!row) return null;
  return validatePasswordCredentialRecord({
    credentialId: row.credential_id, tenantId: row.tenant_id,
    subjectRef: row.subject_ref, enrollmentRequestRef: row.enrollment_request_ref,
    verifier: json(row.verifier_json, 'password verifier'), status: row.status,
    version: row.version, createdAt: row.created_at, updatedAt: row.updated_at,
  });
}
function changed(result) { return Number(result?.meta?.changes ?? 0); }

export class CloudflareD1EnrollmentIntentRepository extends EnrollmentIntentRepository {
  constructor({ database }) {
    super();
    if (!database || typeof database.prepare !== 'function' || typeof database.batch !== 'function')
      throw new TypeError('A Cloudflare D1 database binding is required.');
    this.database = database;
  }

  async reserveEnrollmentIntent(input) {
    const r = validateEnrollmentIntentRecord(input);
    await this.database.prepare('INSERT OR IGNORE INTO mas_enrollment_intents (intent_id,tenant_id,client_id,enrollment_request_ref,identity_request_binding_json,verifier_json,status,version,subject_ref,credential_id,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)')
      .bind(r.intentId,r.tenantId,r.clientId,r.enrollmentRequestRef,JSON.stringify(r.identityRequestBinding),JSON.stringify(r.verifier),r.status,r.version,r.subjectRef,r.credentialId,r.createdAt,r.updatedAt).run();
    const stored = await this.findEnrollmentIntent({tenantId:r.tenantId,clientId:r.clientId,enrollmentRequestRef:r.enrollmentRequestRef});
    if (!stored || stored.identityRequestBinding.keyVersion !== r.identityRequestBinding.keyVersion ||
        stored.identityRequestBinding.mac !== r.identityRequestBinding.mac ||
        JSON.stringify(stored.verifier) !== JSON.stringify(r.verifier))
      throw new Error('MAS enrollment reservation uniqueness conflict.');
    return stored;
  }

  async findEnrollmentIntent(input) {
    const k = validateEnrollmentIntentKey(input);
    return intent(await this.database.prepare('SELECT * FROM mas_enrollment_intents WHERE tenant_id=? AND client_id=? AND enrollment_request_ref=?')
      .bind(k.tenantId,k.clientId,k.enrollmentRequestRef).first());
  }

  async completeEnrollmentIntent(input) {
    const c = validateEnrollmentIntentCompletion(input), k = c.key, r = c.credentialRecord;
    const guard = 'EXISTS (SELECT 1 FROM mas_enrollment_intents WHERE tenant_id=? AND client_id=? AND enrollment_request_ref=? AND status=\'completed\' AND subject_ref=? AND credential_id=? AND version>=?)';
    const update = this.database.prepare('UPDATE mas_enrollment_intents SET status=\'completed\',version=version+1,subject_ref=?,credential_id=?,updated_at=? WHERE tenant_id=? AND client_id=? AND enrollment_request_ref=? AND status=\'reserved\' AND version=?')
      .bind(c.subjectRef,r.credentialId,c.completedAt,k.tenantId,k.clientId,k.enrollmentRequestRef,c.expectedVersion);
    const putCredential = this.database.prepare('INSERT OR IGNORE INTO mas_password_credentials (credential_id,tenant_id,subject_ref,enrollment_request_ref,verifier_json,status,version,created_at,updated_at) SELECT ?,?,?,?,?,?,?,?,? WHERE ' + guard)
      .bind(r.credentialId,r.tenantId,r.subjectRef,r.enrollmentRequestRef,JSON.stringify(r.verifier),r.status,r.version,r.createdAt,r.updatedAt,k.tenantId,k.clientId,k.enrollmentRequestRef,c.subjectRef,r.credentialId,c.expectedVersion+1);
    const eventId = k.tenantId + ':' + k.clientId + ':' + k.enrollmentRequestRef;
    const putOutbox = this.database.prepare('INSERT OR IGNORE INTO mas_registration_outbox (event_id,tenant_id,client_id,subject_ref,enrollment_request_ref,event_type,occurred_at,delivered_at) SELECT ?,?,?,?,?,?,?,NULL WHERE ' + guard)
      .bind(eventId,c.outboxEvent.tenantId,c.outboxEvent.clientId,c.outboxEvent.subjectRef,c.outboxEvent.enrollmentRequestRef,c.outboxEvent.eventType,c.outboxEvent.occurredAt,k.tenantId,k.clientId,k.enrollmentRequestRef,c.subjectRef,r.credentialId,c.expectedVersion+1);
    await this.database.batch([update,putCredential,putOutbox]);
    const [stored,storedCredential] = await Promise.all([
      this.findEnrollmentIntent(k),
      this.findPasswordCredentialByEnrollmentRequest({tenantId:r.tenantId,enrollmentRequestRef:r.enrollmentRequestRef}),
    ]);
    if (!stored || stored.status !== 'completed' || stored.subjectRef !== c.subjectRef ||
        stored.credentialId !== r.credentialId || stored.version < c.expectedVersion+1 ||
        !storedCredential || storedCredential.credentialId !== r.credentialId ||
        storedCredential.subjectRef !== r.subjectRef ||
        JSON.stringify(storedCredential.verifier) !== JSON.stringify(r.verifier))
      throw new Error('MAS enrollment completion conflict.');
    return stored;
  }

  async createPasswordCredential(input) {
    const r = validatePasswordCredentialRecord(input);
    await this.database.prepare('INSERT OR IGNORE INTO mas_password_credentials (credential_id,tenant_id,subject_ref,enrollment_request_ref,verifier_json,status,version,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?)')
      .bind(r.credentialId,r.tenantId,r.subjectRef,r.enrollmentRequestRef,JSON.stringify(r.verifier),r.status,r.version,r.createdAt,r.updatedAt).run();
    const stored = await this.findPasswordCredentialByEnrollmentRequest({tenantId:r.tenantId,enrollmentRequestRef:r.enrollmentRequestRef});
    if (!stored || stored.credentialId !== r.credentialId || stored.subjectRef !== r.subjectRef ||
        JSON.stringify(stored.verifier) !== JSON.stringify(r.verifier))
      throw new Error('MAS credential uniqueness conflict.');
    return stored;
  }

  async findPasswordCredential(input) {
    const k = validateCredentialLookupKey(input);
    return credential(await this.database.prepare('SELECT * FROM mas_password_credentials WHERE tenant_id=? AND subject_ref=?')
      .bind(k.tenantId,k.subjectRef).first());
  }

  async findPasswordCredentialByEnrollmentRequest(input) {
    const k = validateEnrollmentRequestLookupKey(input);
    return credential(await this.database.prepare('SELECT * FROM mas_password_credentials WHERE tenant_id=? AND enrollment_request_ref=?')
      .bind(k.tenantId,k.enrollmentRequestRef).first());
  }

  async replacePasswordVerifier(input) {
    const c = validatePasswordVerifierReplacement(input);
    const result = await this.database.prepare('UPDATE mas_password_credentials SET verifier_json=?,version=version+1,updated_at=? WHERE tenant_id=? AND subject_ref=? AND version=? AND status=\'active\'')
      .bind(JSON.stringify(c.verifier),c.updatedAt,c.tenantId,c.subjectRef,c.expectedVersion).run();
    if (changed(result) !== 1) throw new Error('MAS credential verifier version conflict.');
    return this.findPasswordCredential({tenantId:c.tenantId,subjectRef:c.subjectRef});
  }

  async setPasswordCredentialStatus(input) {
    const c = validatePasswordCredentialStatusChange(input);
    const result = await this.database.prepare('UPDATE mas_password_credentials SET status=?,version=version+1,updated_at=? WHERE tenant_id=? AND subject_ref=? AND version=?')
      .bind(c.status,c.updatedAt,c.tenantId,c.subjectRef,c.expectedVersion).run();
    if (changed(result) !== 1) throw new Error('MAS credential status version conflict.');
    return this.findPasswordCredential({tenantId:c.tenantId,subjectRef:c.subjectRef});
  }
}
