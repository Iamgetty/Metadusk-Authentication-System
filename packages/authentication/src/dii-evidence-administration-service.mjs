import { createHash, randomUUID } from 'node:crypto';

const PURPOSES = Object.freeze({
  tenantBinding: 'mas-tenant-organisation-binding',
  subjectLink: 'mas-subject-link',
});

function required(value, field, maximum = 512) {
  if (typeof value !== 'string' || value.length < 1 || value.length > maximum || value.trim() !== value) {
    throw new TypeError(field + ' is invalid.');
  }
  return value;
}

function canonicalJson(value) {
  return JSON.stringify(Object.fromEntries(Object.entries(value).sort(([a], [b]) => a.localeCompare(b))));
}

function signatureText(value) {
  const bytes = Buffer.isBuffer(value) ? value : value instanceof Uint8Array ? Buffer.from(value) : null;
  if (!bytes || bytes.length !== 64) throw new TypeError('Evidence signer must return a 64-byte Ed25519 signature.');
  return bytes.toString('base64url');
}

function assertActiveKey(key, scope) {
  if (!key || key.status !== 'active' || key.algorithm !== 'Ed25519' ||
      key.serviceIdentity !== 'mas' || key.tenantId !== scope.tenantId ||
      key.authorityId !== scope.authorityId || key.purpose !== scope.purpose ||
      typeof key.keyId !== 'string' || !key.keyId.trim()) {
    throw new Error('No independently trusted active MAS evidence key is available for this scope.');
  }
  return key.keyId;
}

/**
 * Privileged MAS evidence administration. The authorization callback must
 * consult an authoritative MAS tenant-owner/operator approval source. The
 * signer must be a separately managed Ed25519 evidence key provider.
 */
export class DiiEvidenceAdministrationService {
  constructor({ repository, authorization, signer, clock = () => new Date(), idFactory = randomUUID } = {}) {
    if (!repository || typeof repository.issueTenantBinding !== 'function' ||
        typeof repository.issueSubjectLink !== 'function' || typeof repository.revokeEvidence !== 'function') {
      throw new TypeError('A transactional MAS evidence administration repository is required.');
    }
    if (typeof authorization !== 'function') throw new TypeError('An authoritative MAS operator authorization function is required.');
    if (!signer || typeof signer.getActiveKey !== 'function' || typeof signer.sign !== 'function') {
      throw new TypeError('A dedicated MAS evidence signing provider is required.');
    }
    if (typeof clock !== 'function' || typeof idFactory !== 'function') throw new TypeError('Clock and evidence ID providers are required.');
    this.repository = repository;
    this.authorization = authorization;
    this.signer = signer;
    this.clock = clock;
    this.idFactory = idFactory;
  }

  async #authorize(action, actorIdentityId, scope) {
    const decision = await this.authorization(Object.freeze({
      action, actorIdentityId, tenantId: scope.tenantId, authorityId: scope.authorityId,
      organisationId: scope.organisationId,
    }));
    if (decision !== true) throw new Error('MAS operator authorization denied.');
  }

  async #signedRecord({ action, actorIdentityId, scope, payload }) {
    await this.#authorize(action, actorIdentityId, scope);
    const keyScope = Object.freeze({
      serviceIdentity: 'mas', tenantId: scope.tenantId,
      authorityId: scope.authorityId, purpose: scope.purpose,
    });
    const key = await this.signer.getActiveKey(keyScope);
    const keyId = assertActiveKey(key, keyScope);
    const signingInput = Buffer.from(canonicalJson(payload), 'utf8');
    const signature = signatureText(await this.signer.sign({
      ...keyScope, keyId, signingInput,
    }));
    return Object.freeze({
      keyId, payload: Object.freeze(payload), signature,
      payloadSha256: createHash('sha256').update(signingInput).digest('hex'),
    });
  }

  async issueTenantBinding(input) {
    const tenantId = required(input?.tenantId, 'tenantId', 256);
    const authorityId = required(input?.authorityId, 'authorityId', 128);
    const organisationId = required(input?.organisationId, 'organisationId', 256);
    const actorIdentityId = required(input?.actorIdentityId, 'actorIdentityId', 256);
    const evidenceRef = required(input?.evidenceRef ?? this.idFactory(), 'evidenceRef', 512);
    const issuedAt = this.clock();
    if (!(issuedAt instanceof Date) || !Number.isFinite(issuedAt.getTime())) throw new TypeError('Clock returned an invalid date.');
    const payload = {
      contractVersion: '1', type: 'mas.tenant-organisation-binding',
      tenantId, authorityId, organisationId, actorIdentityId, evidenceRef,
      issuedAt: issuedAt.toISOString(),
      ...(input.expiresAt === undefined ? {} : { expiresAt: required(input.expiresAt, 'expiresAt', 64) }),
    };
    if (payload.expiresAt !== undefined &&
        (!Number.isFinite(Date.parse(payload.expiresAt)) || new Date(payload.expiresAt).toISOString() !== payload.expiresAt ||
         Date.parse(payload.expiresAt) <= issuedAt.getTime())) throw new TypeError('expiresAt must be a future canonical ISO-8601 timestamp.');
    const scope = { tenantId, authorityId, organisationId, purpose: PURPOSES.tenantBinding };
    const signed = await this.#signedRecord({ action: 'dii.evidence.tenant-binding.issue', actorIdentityId, scope, payload });
    await this.repository.issueTenantBinding({ ...scope, actorIdentityId, evidenceRef, ...signed });
    return Object.freeze({ evidenceRef, tenantId, authorityId, organisationId, keyId: signed.keyId, issuedAt: payload.issuedAt });
  }

  async issueSubjectLink(input) {
    const tenantId = required(input?.tenantId, 'tenantId', 256);
    const authorityId = required(input?.authorityId, 'authorityId', 128);
    const subjectRef = required(input?.subjectRef, 'subjectRef', 512);
    const organisationId = required(input?.organisationId, 'organisationId', 256);
    const actorIdentityId = required(input?.actorIdentityId, 'actorIdentityId', 256);
    const identityId = input.identityId === undefined ? undefined : required(input.identityId, 'identityId', 256);
    const serviceIdentityId = input.serviceIdentityId === undefined ? undefined : required(input.serviceIdentityId, 'serviceIdentityId', 256);
    if ((identityId === undefined) === (serviceIdentityId === undefined)) throw new TypeError('Exactly one DII identityId or serviceIdentityId is required.');
    const evidenceRef = required(input?.evidenceRef ?? this.idFactory(), 'evidenceRef', 512);
    const issuedAt = this.clock();
    if (!(issuedAt instanceof Date) || !Number.isFinite(issuedAt.getTime())) throw new TypeError('Clock returned an invalid date.');
    const payload = {
      contractVersion: '1', type: 'mas.subject-link', tenantId, authorityId, subjectRef,
      ...(identityId === undefined ? {} : { identityId }),
      ...(serviceIdentityId === undefined ? {} : { serviceIdentityId }),
      actorIdentityId, evidenceRef, organisationId, issuedAt: issuedAt.toISOString(),
      ...(input.expiresAt === undefined ? {} : { expiresAt: required(input.expiresAt, 'expiresAt', 64) }),
    };
    if (payload.expiresAt !== undefined &&
        (!Number.isFinite(Date.parse(payload.expiresAt)) || new Date(payload.expiresAt).toISOString() !== payload.expiresAt ||
         Date.parse(payload.expiresAt) <= issuedAt.getTime())) throw new TypeError('expiresAt must be a future canonical ISO-8601 timestamp.');
    const scope = { tenantId, authorityId, organisationId, purpose: PURPOSES.subjectLink };
    const signed = await this.#signedRecord({ action: 'dii.evidence.subject-link.issue', actorIdentityId, scope, payload });
    await this.repository.issueSubjectLink({ ...scope, subjectRef, actorIdentityId, evidenceRef, ...signed });
    return Object.freeze({ evidenceRef, tenantId, authorityId, subjectRef, keyId: signed.keyId, issuedAt: payload.issuedAt });
  }

  async revokeEvidence(input) {
    const tenantId = required(input?.tenantId, 'tenantId', 256);
    const authorityId = required(input?.authorityId, 'authorityId', 128);
    const evidenceRef = required(input?.evidenceRef, 'evidenceRef', 512);
    const actorIdentityId = required(input?.actorIdentityId, 'actorIdentityId', 256);
    const evidenceType = input.evidenceType;
    if (evidenceType !== 'tenant-binding' && evidenceType !== 'subject-link') throw new TypeError('evidenceType is invalid.');
    const subjectRef = evidenceType === 'subject-link' ? required(input.subjectRef, 'subjectRef', 512) : undefined;
    const organisationId = required(input.organisationId, 'organisationId', 256);\n    const scope = { tenantId, authorityId, organisationId };
    await this.#authorize('dii.evidence.' + evidenceType + '.revoke', actorIdentityId, scope);
    const revokedAt = this.clock();
    if (!(revokedAt instanceof Date) || !Number.isFinite(revokedAt.getTime())) throw new TypeError('Clock returned an invalid date.');
    const result = await this.repository.revokeEvidence({
      evidenceType, tenantId, authorityId, evidenceRef, subjectRef, organisationId, actorIdentityId,
      revokedAt: revokedAt.toISOString(),
    });
    if (result !== true) throw new Error('Evidence was not active or could not be revoked.');
    return Object.freeze({ evidenceRef, evidenceType, revokedAt: revokedAt.toISOString() });
  }
}

export function createDiiEvidenceAdministrationService(options) {
  return new DiiEvidenceAdministrationService(options);
}
