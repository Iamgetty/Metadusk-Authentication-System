PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS mas_enrollment_intents (
 intent_id TEXT NOT NULL UNIQUE, tenant_id TEXT NOT NULL, client_id TEXT NOT NULL,
 enrollment_request_ref TEXT NOT NULL, identity_request_binding_json TEXT NOT NULL,
 verifier_json TEXT NOT NULL, status TEXT NOT NULL CHECK(status IN ('reserved','completed')),
 version INTEGER NOT NULL CHECK(version>=1), subject_ref TEXT, credential_id TEXT,
 created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
 PRIMARY KEY(tenant_id,client_id,enrollment_request_ref),
 CHECK((status='reserved' AND subject_ref IS NULL AND credential_id IS NULL) OR
       (status='completed' AND subject_ref IS NOT NULL AND credential_id IS NOT NULL))
);
CREATE TABLE IF NOT EXISTS mas_password_credentials (
 credential_id TEXT NOT NULL UNIQUE, tenant_id TEXT NOT NULL, subject_ref TEXT NOT NULL,
 enrollment_request_ref TEXT NOT NULL, verifier_json TEXT NOT NULL,
 status TEXT NOT NULL CHECK(status IN ('active','disabled')),
 version INTEGER NOT NULL CHECK(version>=1), created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
 PRIMARY KEY(tenant_id,subject_ref), UNIQUE(tenant_id,enrollment_request_ref)
);
CREATE TABLE IF NOT EXISTS mas_registration_outbox (
 event_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, client_id TEXT NOT NULL,
 subject_ref TEXT NOT NULL, enrollment_request_ref TEXT NOT NULL,
 event_type TEXT NOT NULL CHECK(event_type='identity_registration_completed'),
 occurred_at TEXT NOT NULL, delivered_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_mas_outbox_pending ON mas_registration_outbox(occurred_at) WHERE delivered_at IS NULL;
