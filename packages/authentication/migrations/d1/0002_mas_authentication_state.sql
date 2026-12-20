CREATE TABLE IF NOT EXISTS mas_subject_epochs (
 tenant_id TEXT NOT NULL, subject_ref TEXT NOT NULL, epoch INTEGER NOT NULL CHECK(epoch>=0),
 updated_at TEXT NOT NULL, last_revocation_reason TEXT,
 PRIMARY KEY(tenant_id,subject_ref)
);
CREATE TABLE IF NOT EXISTS mas_sessions (
 tenant_id TEXT NOT NULL, subject_ref TEXT NOT NULL, session_id TEXT NOT NULL,
 client_id TEXT NOT NULL, status TEXT NOT NULL CHECK(status IN ('active','revoked')),
 version INTEGER NOT NULL CHECK(version>=1), subject_epoch INTEGER NOT NULL CHECK(subject_epoch>=0),
 created_at TEXT NOT NULL, expires_at TEXT NOT NULL, revoked_at TEXT, revocation_reason_code TEXT,
 PRIMARY KEY(tenant_id,subject_ref,session_id),
 FOREIGN KEY(tenant_id,subject_ref) REFERENCES mas_subject_epochs(tenant_id,subject_ref)
);
CREATE TABLE IF NOT EXISTS mas_refresh_families (
 tenant_id TEXT NOT NULL, subject_ref TEXT NOT NULL, family_id TEXT NOT NULL,
 session_id TEXT NOT NULL, subject_epoch INTEGER NOT NULL CHECK(subject_epoch>=0),
 status TEXT NOT NULL CHECK(status IN ('active','revoked')),
 version INTEGER NOT NULL CHECK(version>=1), generation INTEGER NOT NULL CHECK(generation>=0),
 created_at TEXT NOT NULL, expires_at TEXT NOT NULL, updated_at TEXT,
 revoked_at TEXT, revocation_reason_code TEXT,
 PRIMARY KEY(tenant_id,subject_ref,family_id),
 FOREIGN KEY(tenant_id,subject_ref,session_id) REFERENCES mas_sessions(tenant_id,subject_ref,session_id)
);
CREATE TABLE IF NOT EXISTS mas_refresh_digests (
 tenant_id TEXT NOT NULL, subject_ref TEXT NOT NULL, family_id TEXT NOT NULL,
 token_digest TEXT NOT NULL, session_id TEXT NOT NULL, subject_epoch INTEGER NOT NULL,
 generation INTEGER NOT NULL CHECK(generation>=0),
 status TEXT NOT NULL CHECK(status IN ('active','consumed')),
 created_at TEXT NOT NULL, expires_at TEXT NOT NULL, consumed_at TEXT,
 PRIMARY KEY(tenant_id,subject_ref,family_id,token_digest),
 FOREIGN KEY(tenant_id,subject_ref,family_id) REFERENCES mas_refresh_families(tenant_id,subject_ref,family_id)
);
CREATE TABLE IF NOT EXISTS mas_refresh_rotations (
 tenant_id TEXT NOT NULL, subject_ref TEXT NOT NULL, family_id TEXT NOT NULL,
 idempotency_ref TEXT NOT NULL, predecessor_digest_ref TEXT NOT NULL,
 successor_digest_ref TEXT NOT NULL, expected_version INTEGER NOT NULL,
 committed_version INTEGER NOT NULL, committed_at TEXT NOT NULL,
 PRIMARY KEY(tenant_id,subject_ref,family_id,idempotency_ref),
 UNIQUE(tenant_id,subject_ref,family_id,successor_digest_ref),
 FOREIGN KEY(tenant_id,subject_ref,family_id) REFERENCES mas_refresh_families(tenant_id,subject_ref,family_id)
);
CREATE TRIGGER IF NOT EXISTS mas_session_epoch_guard BEFORE INSERT ON mas_sessions
BEGIN
 SELECT CASE WHEN NOT EXISTS (SELECT 1 FROM mas_subject_epochs e WHERE e.tenant_id=NEW.tenant_id AND e.subject_ref=NEW.subject_ref AND e.epoch=NEW.subject_epoch)
 THEN RAISE(ABORT,'MAS_D1_SESSION_EPOCH_CONFLICT') END;
END;
CREATE TRIGGER IF NOT EXISTS mas_family_parent_guard BEFORE INSERT ON mas_refresh_families
BEGIN
 SELECT CASE WHEN NOT EXISTS (
  SELECT 1 FROM mas_subject_epochs e JOIN mas_sessions s ON s.tenant_id=e.tenant_id AND s.subject_ref=e.subject_ref
  WHERE e.tenant_id=NEW.tenant_id AND e.subject_ref=NEW.subject_ref AND e.epoch=NEW.subject_epoch
   AND s.session_id=NEW.session_id AND s.status='active' AND s.subject_epoch=NEW.subject_epoch
   AND s.expires_at>NEW.created_at AND s.expires_at>=NEW.expires_at
 ) THEN RAISE(ABORT,'MAS_D1_FAMILY_PARENT_CONFLICT') END;
END;
CREATE TRIGGER IF NOT EXISTS mas_initial_digest_guard BEFORE INSERT ON mas_refresh_digests
BEGIN
 SELECT CASE WHEN NOT EXISTS (
  SELECT 1 FROM mas_refresh_families f WHERE f.tenant_id=NEW.tenant_id AND f.subject_ref=NEW.subject_ref
   AND f.family_id=NEW.family_id AND f.session_id=NEW.session_id AND f.subject_epoch=NEW.subject_epoch
   AND f.status='active' AND NEW.status='active' AND f.generation=NEW.generation AND f.expires_at=NEW.expires_at
 ) THEN RAISE(ABORT,'MAS_D1_DIGEST_FAMILY_CONFLICT') END;
END;
CREATE TRIGGER IF NOT EXISTS mas_rotation_guard BEFORE INSERT ON mas_refresh_rotations
BEGIN
 SELECT CASE WHEN NEW.successor_digest_ref=NEW.predecessor_digest_ref
  THEN RAISE(ABORT,'MAS_D1_ROTATION_CONFLICT') END;
 SELECT CASE WHEN NOT EXISTS (
  SELECT 1 FROM mas_refresh_families f
  JOIN mas_subject_epochs e ON e.tenant_id=f.tenant_id AND e.subject_ref=f.subject_ref
  JOIN mas_sessions s ON s.tenant_id=f.tenant_id AND s.subject_ref=f.subject_ref AND s.session_id=f.session_id
  JOIN mas_refresh_digests d ON d.tenant_id=f.tenant_id AND d.subject_ref=f.subject_ref AND d.family_id=f.family_id
  WHERE f.tenant_id=NEW.tenant_id AND f.subject_ref=NEW.subject_ref AND f.family_id=NEW.family_id
   AND f.status='active' AND f.version=NEW.expected_version AND f.generation=NEW.expected_version-1
   AND f.expires_at>NEW.committed_at AND e.epoch=f.subject_epoch
   AND s.status='active' AND s.subject_epoch=f.subject_epoch AND s.expires_at>NEW.committed_at
   AND d.token_digest=NEW.predecessor_digest_ref AND d.status='active' AND d.generation=NEW.expected_version-1
 ) THEN RAISE(ABORT,'MAS_D1_ROTATION_CONFLICT') END;
END;
CREATE TRIGGER IF NOT EXISTS mas_rotation_apply AFTER INSERT ON mas_refresh_rotations
BEGIN
 UPDATE mas_refresh_families SET version=NEW.committed_version,generation=NEW.expected_version,updated_at=NEW.committed_at
 WHERE tenant_id=NEW.tenant_id AND subject_ref=NEW.subject_ref AND family_id=NEW.family_id;
 UPDATE mas_refresh_digests SET status='consumed',consumed_at=NEW.committed_at
 WHERE tenant_id=NEW.tenant_id AND subject_ref=NEW.subject_ref AND family_id=NEW.family_id AND token_digest=NEW.predecessor_digest_ref;
 INSERT INTO mas_refresh_digests (tenant_id,subject_ref,family_id,token_digest,session_id,subject_epoch,generation,status,created_at,expires_at)
 SELECT tenant_id,subject_ref,family_id,NEW.successor_digest_ref,session_id,subject_epoch,NEW.expected_version,'active',NEW.committed_at,expires_at
 FROM mas_refresh_families WHERE tenant_id=NEW.tenant_id AND subject_ref=NEW.subject_ref AND family_id=NEW.family_id;
END;
