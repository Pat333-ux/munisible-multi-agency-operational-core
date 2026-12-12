-- Munisible Multi-Agency Operational Core — PostgreSQL Production Schema
-- Supports resident PII isolation, 42 CFR Part 2 granular consent grants,
-- referral lifecycle tracking, transactional outbox dispatch, and append-only audit logs.

BEGIN;

-- 1. Participating Agency Registry (Division 02)
CREATE TABLE IF NOT EXISTS agencies (
  agency_id TEXT PRIMARY KEY,
  legal_name TEXT NOT NULL,
  jurisdiction TEXT NOT NULL,
  participation_status TEXT NOT NULL CHECK (
    participation_status IN ('PROSPECTIVE', 'MOU_PENDING', 'ACTIVE', 'SUSPENDED')
  ),
  mou_executed_at TIMESTAMPTZ,
  dsa_executed_at TIMESTAMPTZ,
  supported_categories TEXT[] NOT NULL DEFAULT '{}',
  max_authorized_sensitivity TEXT NOT NULL CHECK (
    max_authorized_sensitivity IN ('STANDARD', 'PROTECTED_HEALTH', 'SENSITIVE_SUD')
  ),
  integration_channel TEXT NOT NULL CHECK (
    integration_channel IN (
      'WEBHOOK_JSON',
      'MAGIC_LINK_PORTAL',
      'BATCH_SFTP',
      'MANUAL_COORDINATOR_HANDOFF'
    )
  ),
  webhook_endpoint_url TEXT,
  primary_contact_role TEXT NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  CONSTRAINT active_agency_requires_agreements CHECK (
    participation_status <> 'ACTIVE'
    OR (mou_executed_at IS NOT NULL AND dsa_executed_at IS NOT NULL)
  ),
  CONSTRAINT webhook_channel_requires_url CHECK (
    integration_channel <> 'WEBHOOK_JSON'
    OR webhook_endpoint_url IS NOT NULL
  )
);

-- 2. Isolated Resident Vault (Separated from cross-agency operational tables)
CREATE TABLE IF NOT EXISTS resident_vault (
  resident_pseudonym_ref TEXT PRIMARY KEY,
  encrypted_identity_blob BYTEA NOT NULL,
  jurisdiction_county TEXT NOT NULL,
  jurisdiction_state CHAR(2) NOT NULL,
  zip_prefix_three CHAR(3) NOT NULL,
  age_bracket TEXT NOT NULL CHECK (
    age_bracket IN ('MINOR_UNDER_18', 'ADULT_18_64', 'OLDER_ADULT_65_PLUS')
  ),
  household_size INTEGER NOT NULL CHECK (household_size >= 1),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 3. Consumed EIP-712 Intake Nonces (Replay Protection)
CREATE TABLE IF NOT EXISTS eip712_consumed_nonces (
  signer_address TEXT NOT NULL,
  nonce BIGINT NOT NULL,
  submission_id TEXT NOT NULL UNIQUE,
  resident_pseudonym_ref TEXT NOT NULL REFERENCES resident_vault(resident_pseudonym_ref),
  consumed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (signer_address, nonce)
);

-- 4. Purpose-Bound, Revocable Consent Grants (Division 08 / 42 CFR Part 2)
CREATE TABLE IF NOT EXISTS consent_grants (
  grant_id TEXT PRIMARY KEY,
  resident_pseudonym_ref TEXT NOT NULL REFERENCES resident_vault(resident_pseudonym_ref),
  agency_id TEXT NOT NULL REFERENCES agencies(agency_id),
  purpose TEXT NOT NULL,
  sensitivity_level TEXT NOT NULL CHECK (
    sensitivity_level IN ('STANDARD', 'PROTECTED_HEALTH', 'SENSITIVE_SUD')
  ),
  granted_at TIMESTAMPTZ NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  revoked_at TIMESTAMPTZ,
  CONSTRAINT consent_expiry_after_grant CHECK (expires_at > granted_at)
);

CREATE INDEX IF NOT EXISTS idx_consent_grants_lookup
  ON consent_grants (resident_pseudonym_ref, agency_id, purpose)
  WHERE revoked_at IS NULL;

-- 5. Multi-Agency Referral Lifecycle (Division 03 & Division 04)
CREATE TABLE IF NOT EXISTS referrals (
  referral_id TEXT PRIMARY KEY,
  resident_pseudonym_ref TEXT NOT NULL REFERENCES resident_vault(resident_pseudonym_ref),
  target_agency_id TEXT NOT NULL REFERENCES agencies(agency_id),
  consent_grant_id TEXT REFERENCES consent_grants(grant_id),
  service_category TEXT NOT NULL,
  sensitivity_level TEXT NOT NULL CHECK (
    sensitivity_level IN ('STANDARD', 'PROTECTED_HEALTH', 'SENSITIVE_SUD')
  ),
  urgency TEXT NOT NULL CHECK (urgency IN ('ROUTINE', 'PRIORITY', 'URGENT')),
  state TEXT NOT NULL CHECK (
    state IN (
      'CREATED',
      'CONSENT_VERIFIED',
      'DISPATCHED',
      'ACCEPTED',
      'DECLINED',
      'SERVICE_DELIVERED',
      'OUTCOME_VERIFIED',
      'CLOSED_UNRESOLVED'
    )
  ),
  redacted_narrative_summary TEXT NOT NULL DEFAULT '',
  outcome_notes TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  acknowledged_at TIMESTAMPTZ,
  resolved_at TIMESTAMPTZ,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_referrals_agency_state
  ON referrals (target_agency_id, state);

CREATE INDEX IF NOT EXISTS idx_referrals_resident
  ON referrals (resident_pseudonym_ref);

-- 6. Human-in-the-Loop Escalation & Oversight Queue (Divisions 06, 07, 11)
CREATE TABLE IF NOT EXISTS human_review_tasks (
  task_id TEXT PRIMARY KEY,
  referral_id TEXT NOT NULL REFERENCES referrals(referral_id),
  trigger_reason TEXT NOT NULL CHECK (
    trigger_reason IN (
      'CRISIS_URGENCY_ESCALATION',
      'SENSITIVE_SUD_DISCLOSURE',
      'OUTBOX_DEAD_LETTER_FALLBACK',
      'AGENCY_DECLINED_REASSIGNMENT',
      'RESIDENT_APPEAL_OR_COMPLAINT'
    )
  ),
  summary_note TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('OPEN', 'APPROVED', 'REJECTED', 'ESCALATED')),
  assigned_reviewer_id TEXT,
  resolution_decision_note TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  resolved_at TIMESTAMPTZ,
  CONSTRAINT resolved_task_requires_note CHECK (
    status = 'OPEN'
    OR (
      assigned_reviewer_id IS NOT NULL
      AND resolution_decision_note IS NOT NULL
      AND LENGTH(TRIM(resolution_decision_note)) > 0
    )
  )
);

CREATE INDEX IF NOT EXISTS idx_human_review_open
  ON human_review_tasks (status, created_at)
  WHERE status = 'OPEN';

-- 7. Transactional Outbox for Guaranteed Partner Webhook Dispatch
CREATE TABLE IF NOT EXISTS outbox_messages (
  outbox_id TEXT PRIMARY KEY,
  referral_id TEXT NOT NULL REFERENCES referrals(referral_id),
  target_agency_id TEXT NOT NULL REFERENCES agencies(agency_id),
  destination_url TEXT NOT NULL,
  payload_json JSONB NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('PENDING', 'DELIVERED', 'DEAD_LETTER')),
  attempt_count INTEGER NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
  max_attempts INTEGER NOT NULL DEFAULT 5 CHECK (max_attempts >= 1),
  next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  last_error TEXT,
  delivered_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_outbox_pending_due
  ON outbox_messages (next_attempt_at)
  WHERE status = 'PENDING';

-- 8. Single-Use Magic-Link Token Tracking
CREATE TABLE IF NOT EXISTS magic_link_tokens (
  token_id TEXT PRIMARY KEY,
  referral_id TEXT NOT NULL REFERENCES referrals(referral_id),
  target_agency_id TEXT NOT NULL REFERENCES agencies(agency_id),
  allowed_actions TEXT[] NOT NULL,
  issued_at TIMESTAMPTZ NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  consumed_at TIMESTAMPTZ,
  consumed_by_responder TEXT
);

-- 9. Append-Only Tamper-Evident Audit Ledger (Division 12)
CREATE TABLE IF NOT EXISTS audit_log (
  entry_index BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  actor_id TEXT NOT NULL,
  action TEXT NOT NULL,
  entity_id TEXT NOT NULL,
  previous_hash TEXT NOT NULL,
  entry_hash TEXT NOT NULL UNIQUE
);

CREATE OR REPLACE FUNCTION prevent_audit_log_mutation()
RETURNS TRIGGER AS $$
BEGIN
  RAISE EXCEPTION 'audit_log is append-only; UPDATE and DELETE operations are prohibited';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_audit_log_immutable ON audit_log;
CREATE TRIGGER trg_audit_log_immutable
  BEFORE UPDATE OR DELETE ON audit_log
  FOR EACH ROW
  EXECUTE FUNCTION prevent_audit_log_mutation();

COMMIT;
