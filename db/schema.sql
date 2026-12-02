BEGIN;

CREATE TABLE IF NOT EXISTS jobs (
  id BIGSERIAL PRIMARY KEY,
  external_id TEXT NOT NULL,
  source_key TEXT NOT NULL,
  source_name TEXT NOT NULL,
  source_url TEXT NOT NULL,
  title TEXT NOT NULL,
  company_name TEXT NOT NULL,
  company_url TEXT,
  apply_url TEXT NOT NULL,
  location TEXT NOT NULL DEFAULT 'Location not specified',
  work_mode TEXT NOT NULL DEFAULT 'Not specified',
  employment_type TEXT NOT NULL DEFAULT 'Not specified',
  category TEXT,
  salary TEXT,
  description TEXT NOT NULL,
  published_at TIMESTAMPTZ,
  first_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  career_level TEXT NOT NULL DEFAULT 'unspecified',
  company_type TEXT NOT NULL DEFAULT 'Employer',
  is_verified BOOLEAN NOT NULL DEFAULT FALSE,
  status TEXT NOT NULL DEFAULT 'pending',
  expires_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  CONSTRAINT jobs_source_external_unique UNIQUE (source_key, external_id),
  CONSTRAINT jobs_work_mode_check CHECK (work_mode IN ('Remote', 'Hybrid', 'On-site', 'Not specified')),
  CONSTRAINT jobs_employment_type_check CHECK (employment_type IN ('Full-time', 'Internship', 'Part-time', 'Contract', 'Freelance', 'Not specified')),
  CONSTRAINT jobs_career_level_check CHECK (career_level IN ('internship', 'fresher', 'early_career', 'experienced', 'unspecified')),
  CONSTRAINT jobs_status_check CHECK (status IN ('pending', 'published', 'rejected', 'expired'))
);

ALTER TABLE jobs ADD COLUMN IF NOT EXISTS source_name TEXT NOT NULL DEFAULT 'Legacy source';
ALTER TABLE jobs ADD COLUMN IF NOT EXISTS source_url TEXT NOT NULL DEFAULT '';
ALTER TABLE jobs ADD COLUMN IF NOT EXISTS company_url TEXT;
ALTER TABLE jobs ADD COLUMN IF NOT EXISTS career_level TEXT NOT NULL DEFAULT 'unspecified';
ALTER TABLE jobs ADD COLUMN IF NOT EXISTS company_type TEXT NOT NULL DEFAULT 'Employer';
ALTER TABLE jobs ADD COLUMN IF NOT EXISTS is_verified BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE jobs ADD COLUMN IF NOT EXISTS expires_at TIMESTAMPTZ;

CREATE INDEX IF NOT EXISTS jobs_public_listing_idx
  ON jobs (published_at DESC NULLS LAST, created_at DESC)
  WHERE status = 'published';
CREATE INDEX IF NOT EXISTS jobs_source_status_idx
  ON jobs (source_key, status);
CREATE INDEX IF NOT EXISTS jobs_career_mode_type_idx
  ON jobs (career_level, work_mode, employment_type)
  WHERE status = 'published';

CREATE TABLE IF NOT EXISTS employer_submissions (
  id BIGSERIAL PRIMARY KEY,
  job_id BIGINT NOT NULL UNIQUE REFERENCES jobs(id) ON DELETE CASCADE,
  contact_email TEXT NOT NULL,
  review_status TEXT NOT NULL DEFAULT 'pending',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  reviewed_at TIMESTAMPTZ,
  CONSTRAINT employer_submissions_review_status_check CHECK (review_status IN ('pending', 'approved', 'rejected'))
);
CREATE INDEX IF NOT EXISTS employer_submissions_queue_idx
  ON employer_submissions (created_at)
  WHERE review_status = 'pending';

CREATE TABLE IF NOT EXISTS listing_reports (
  id BIGSERIAL PRIMARY KEY,
  job_id BIGINT NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
  reason TEXT NOT NULL,
  details TEXT,
  status TEXT NOT NULL DEFAULT 'open',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  reviewed_at TIMESTAMPTZ,
  CONSTRAINT listing_reports_reason_check CHECK (reason IN ('expired', 'misleading', 'duplicate', 'suspicious', 'wrong_apply_link', 'other')),
  CONSTRAINT listing_reports_status_check CHECK (status IN ('open', 'resolved', 'dismissed'))
);
CREATE INDEX IF NOT EXISTS listing_reports_queue_idx
  ON listing_reports (created_at)
  WHERE status = 'open';

CREATE TABLE IF NOT EXISTS source_syncs (
  id BIGSERIAL PRIMARY KEY,
  source_key TEXT NOT NULL,
  source_name TEXT NOT NULL,
  status TEXT NOT NULL,
  fetched_count INTEGER NOT NULL DEFAULT 0,
  error_message TEXT,
  started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  completed_at TIMESTAMPTZ,
  CONSTRAINT source_syncs_status_check CHECK (status IN ('success', 'failed'))
);
CREATE INDEX IF NOT EXISTS source_syncs_success_idx
  ON source_syncs (completed_at DESC)
  WHERE status = 'success';

CREATE TABLE IF NOT EXISTS candidate_accounts (
  id BIGSERIAL PRIMARY KEY,
  email TEXT NOT NULL UNIQUE,
  password_hash TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE candidate_accounts ALTER COLUMN password_hash DROP NOT NULL;

CREATE TABLE IF NOT EXISTS candidate_profiles (
  account_id BIGINT PRIMARY KEY REFERENCES candidate_accounts(id) ON DELETE CASCADE,
  full_name TEXT NOT NULL DEFAULT '',
  location TEXT NOT NULL DEFAULT '',
  desired_role TEXT NOT NULL DEFAULT '',
  skills TEXT[] NOT NULL DEFAULT '{}',
  resume_text TEXT NOT NULL DEFAULT '',
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS candidate_sessions (
  token_hash CHAR(64) PRIMARY KEY,
  account_id BIGINT NOT NULL REFERENCES candidate_accounts(id) ON DELETE CASCADE,
  expires_at TIMESTAMPTZ NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS candidate_sessions_account_idx
  ON candidate_sessions (account_id);
CREATE INDEX IF NOT EXISTS candidate_sessions_expiry_idx
  ON candidate_sessions (expires_at);

CREATE TABLE IF NOT EXISTS candidate_oauth_identities (
  id BIGSERIAL PRIMARY KEY,
  account_id BIGINT NOT NULL REFERENCES candidate_accounts(id) ON DELETE CASCADE,
  provider TEXT NOT NULL,
  provider_user_id TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  CONSTRAINT candidate_oauth_provider_check CHECK (provider IN ('github', 'google')),
  CONSTRAINT candidate_oauth_identity_unique UNIQUE (provider, provider_user_id),
  CONSTRAINT candidate_oauth_account_provider_unique UNIQUE (account_id, provider)
);

CREATE TABLE IF NOT EXISTS candidate_oauth_states (
  state_hash CHAR(64) PRIMARY KEY,
  provider TEXT NOT NULL,
  code_verifier TEXT NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  CONSTRAINT candidate_oauth_state_provider_check CHECK (provider IN ('github', 'google'))
);
CREATE INDEX IF NOT EXISTS candidate_oauth_states_expiry_idx
  ON candidate_oauth_states (expires_at);

CREATE TABLE IF NOT EXISTS candidate_saved_jobs (
  account_id BIGINT NOT NULL REFERENCES candidate_accounts(id) ON DELETE CASCADE,
  job_id BIGINT NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (account_id, job_id)
);

CREATE TABLE IF NOT EXISTS contact_messages (
  id BIGSERIAL PRIMARY KEY,
  name TEXT NOT NULL,
  email TEXT NOT NULL,
  category TEXT NOT NULL,
  message TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'open',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  CONSTRAINT contact_messages_category_check CHECK (category IN ('support', 'press', 'sales', 'partnership', 'enterprise', 'other')),
  CONSTRAINT contact_messages_status_check CHECK (status IN ('open', 'resolved'))
);
CREATE INDEX IF NOT EXISTS contact_messages_queue_idx
  ON contact_messages (created_at)
  WHERE status = 'open';

COMMIT;
