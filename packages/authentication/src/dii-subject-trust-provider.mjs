import { createPublicKey, verify as verifyEd25519 } from 'node:crypto';

const TENANT_BINDING_PURPOSE = 'mas-tenant-organisation-binding';
const SUBJECT_LINK_PURPOSE = 'mas-subject-link';

function boundedString(value, field, maximum = 512) {
  if (typeof value !== 'string' || value.length < 1 || value.length > maximum ||
      value.trim() !== value) throw new TypeError(field + ' is invalid.');
  return value;
}

function canonicalJson(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new TypeError('Signed MAS evidence payload must be an object.');
  }
  const entries = Object.entries(value).sort(([left], [right]) => left.localeCompare(right));
  return JSON.stringify(Object.fromEntries(entries));
}

function canonicalTimestamp(value) {
  if (typeof value !== 'string' || !Number.isFinite(Date.parse(value))) return false;
  return new Date(value).toISOString() === value;
}

function validSignature(value) {
  if (typeof value !== 'string' || !/^[A-Za-z0-9_-]{86}$/.test(value)) return null;
  try {
    const bytes = Buffer.from(value, 'base64url');
    return bytes.length === 64 && bytes.toString('base64url') === value ? bytes : null;
  } catch {
    return null;
  }
}

function exactPayload(actual, expected) {
  if (!actual || typeof actual !== 'object' || Array.isArray(actual)) return false;
  const actualKeys = Object.keys(actual).sort();
  const expectedKeys = Object.keys(expected).sort();
  if (actualKeys.length !== expectedKeys.length ||
      actualKeys.some((key, index) => key !== expectedKeys[index])) return false;
  return expectedKeys.every(key => actual[key] === expected[key]);
}

function publicEd25519Key(value) {
  try {
    const key = value?.type === 'public' && value?.asymmetricKeyType === 'ed25519'
      ? value : createPublicKey(value);
    return key.type === 'public' && key.asymmetricKeyType === 'ed25519' ? key : null;
  } catch {
    return null;
  }
}

function validProviderHealth(value) {
  return value === true || value?.status === 'ready';
}

/**
 * Independent MAS evidence verifier consumed by DII's operator trust module.
 * Evidence is read from MAS-owned durable storage and signatures are checked
 * against a separate trusted key registry. No DII database is consulted.
 *
 * This module deliberately does not issue or create tenant bindings or subject
 * links. Those records must be created by the separately authorized MAS
 * administration workflow; a caller assertion is never accepted as evidence.
 */
export function createDiiMasSubjectTrustProvider({
  evidenceRepository,
  keyResolver,
  clock = () => new Date(),
} = {}) {
  if (!evidenceRepository ||
      typeof evidenceRepository.findActiveTenantBindingEvidence !== 'function' ||
      typeof evidenceRepository.findActiveMasSubjectLinkEvidence !== 'function' ||
      typeof evidenceRepository.healthCheck !== 'function') {
    throw new TypeError('A MAS-owned durable evidence repository is required.');
  }
  if (!keyResolver || typeof keyResolver.resolvePublicKey !== 'function' ||
      typeof keyResolver.healthCheck !== 'function') {
    throw new TypeError('An independently trusted MAS signing-key resolver is required.');
  }
  if (typeof clock !== 'function') throw new TypeError('A clock function is required.');

  async function verifySignedEvidence(record, expected, purpose) {
    if (!record || typeof record !== 'object' || Array.isArray(record) ||
        record.status !== 'active' || record.revokedAt != null ||
        !canonicalTimestamp(record.payload?.issuedAt)) return false;
    const now = clock();
    if (!(now instanceof Date) || !Number.isFinite(now.getTime()) ||
        Date.parse(record.payload.issuedAt) > now.getTime() + 60_000) return false;
    if (record.payload.expiresAt !== undefined &&
        (!canonicalTimestamp(record.payload.expiresAt) || Date.parse(record.payload.expiresAt) <= now.getTime())) {
      return false;
    }
    if (!exactPayload(record.payload, expected)) return false;
    const signature = validSignature(record.signature);
    if (!signature) return false;
    const keyId = boundedString(record.keyId, 'keyId', 256);
    let trusted;
    try {
      trusted = await keyResolver.resolvePublicKey({
        keyId,
        serviceIdentity: 'mas',
        tenantId: expected.tenantId,
        authorityId: expected.authorityId,
        purpose,
      });
    } catch {
      return false;
    }
    if (!trusted || !['active', 'retired'].includes(trusted.status) || trusted.keyId !== keyId ||
        trusted.algorithm !== 'Ed25519' || trusted.serviceIdentity !== 'mas' ||
        trusted.tenantId !== expected.tenantId || trusted.authorityId !== expected.authorityId ||
        trusted.purpose !== purpose) return false;
    const publicKey = publicEd25519Key(trusted.publicKey);
    if (!publicKey) return false;
    try {
      return verifyEd25519(null, Buffer.from(canonicalJson(expected), 'utf8'), publicKey, signature);
    } catch {
      return false;
    }
  }

  async function verifyTenantBindingEvidence(input) {
    try {
      const tenantId = boundedString(input?.tenantId, 'tenantId', 256);
      const authorityId = boundedString(input?.authorityId, 'authorityId', 128);
      const organisationId = boundedString(input?.organisationId, 'organisationId', 256);
      const actorIdentityId = boundedString(input?.actorIdentityId, 'actorIdentityId', 256);
      const evidenceRef = boundedString(input?.evidenceRef, 'evidenceRef', 512);
      if (input.operation !== 'resolve') return { verified: false };
      const record = await evidenceRepository.findActiveTenantBindingEvidence({
        tenantId, authorityId, evidenceRef,
      });
      const expected = {
        contractVersion: '1',
        type: 'mas.tenant-organisation-binding',
        tenantId, authorityId, organisationId, actorIdentityId, evidenceRef,
        issuedAt: record?.payload?.issuedAt,
        ...(record?.payload?.expiresAt === undefined ? {} : { expiresAt: record.payload.expiresAt }),
      };
      const verified = await verifySignedEvidence(record, expected, TENANT_BINDING_PURPOSE);
      return verified ? Object.freeze({
        verified: true, tenantId, authorityId, organisationId, actorIdentityId, evidenceRef,
      }) : Object.freeze({ verified: false });
    } catch {
      return Object.freeze({ verified: false });
    }
  }

  async function verifyMasSubjectLink(input) {
    try {
      const tenantId = boundedString(input?.tenantId, 'tenantId', 256);
      const authorityId = boundedString(input?.authorityId, 'authorityId', 128);
      const subjectRef = boundedString(input?.subjectRef, 'subjectRef', 512);
      const actorIdentityId = boundedString(input?.actorIdentityId, 'actorIdentityId', 256);
      const evidenceRef = boundedString(input?.evidenceRef, 'evidenceRef', 512);
      const organisationId = boundedString(input?.organisationId, 'organisationId', 256);
      const identityId = input.identityId === undefined
        ? undefined : boundedString(input.identityId, 'identityId', 256);
      const serviceIdentityId = input.serviceIdentityId === undefined
        ? undefined : boundedString(input.serviceIdentityId, 'serviceIdentityId', 256);
      if ((identityId === undefined) === (serviceIdentityId === undefined)) return { verified: false };
      const record = await evidenceRepository.findActiveMasSubjectLinkEvidence({
        tenantId, authorityId, subjectRef, evidenceRef,
      });
      const expected = {
        contractVersion: '1',
        type: 'mas.subject-link',
        tenantId, authorityId, subjectRef,
        ...(identityId === undefined ? {} : { identityId }),
        ...(serviceIdentityId === undefined ? {} : { serviceIdentityId }),
        actorIdentityId, evidenceRef, organisationId,
        issuedAt: record?.payload?.issuedAt,
        ...(record?.payload?.expiresAt === undefined ? {} : { expiresAt: record.payload.expiresAt }),
      };
      const verified = await verifySignedEvidence(record, expected, SUBJECT_LINK_PURPOSE);
      return verified ? Object.freeze({
        verified: true, tenantId, authorityId, subjectRef,
        ...(identityId === undefined ? {} : { identityId }),
        ...(serviceIdentityId === undefined ? {} : { serviceIdentityId }),
        actorIdentityId, evidenceRef, organisationId,
      }) : Object.freeze({ verified: false });
    } catch {
      return Object.freeze({ verified: false });
    }
  }

  const healthCheck = async () => {
    try {
      const [repositoryReady, keysReady] = await Promise.all([
        evidenceRepository.healthCheck(),
        keyResolver.healthCheck(),
      ]);
      return validProviderHealth(repositoryReady) && validProviderHealth(keysReady);
    } catch {
      return false;
    }
  };
  const evidenceVerifier = Object.freeze({
    verifyMasSubjectLink,
    healthCheck,
  });
  return Object.freeze({
    verifyTenantBindingEvidence,
    verifyTenantBindingEvidenceHealthCheck: healthCheck,
    evidenceVerifier,
    healthCheck,
  });
}
