-- Each account row is a permanent reservation of its original canonical signup key.
CREATE TABLE accounts (
    account_id text PRIMARY KEY,
    username text,
    integrated boolean NOT NULL,
    service_user text UNIQUE,
    state text NOT NULL CHECK (state IN ('creating','active','pending','locked','deactivated','abandoned')),
    admission_mode text NOT NULL CHECK (admission_mode IN ('open','issuer','approval')),
    admission_ref text,
    admission_issuer text
);
CREATE UNIQUE INDEX reserved_service_name ON accounts (username)
    WHERE integrated AND state <> 'abandoned';

CREATE TABLE enrollments (
    enrollment_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    generation bigint GENERATED ALWAYS AS IDENTITY UNIQUE,
    account_id text NOT NULL REFERENCES accounts,
    did text NOT NULL,
    device_id text UNIQUE,
    service_session text UNIQUE,
    state text NOT NULL CHECK (state IN ('adding','active','removing','removed','abandoned'))
);
CREATE UNIQUE INDEX one_live_enrollment ON enrollments (did)
    WHERE state IN ('adding','active','removing');
CREATE INDEX account_keys ON enrollments (account_id, state);

CREATE TABLE nonce_claims (
    did text NOT NULL,
    nonce text NOT NULL,
    retain_through bigint NOT NULL,
    PRIMARY KEY (did, nonce)
);
CREATE INDEX nonce_retention ON nonce_claims (retain_through);

CREATE TABLE enrollment_codes (
    verifier text PRIMARY KEY,
    account_id text NOT NULL REFERENCES accounts,
    bound_did text,
    display_name text,
    expires_at bigint NOT NULL
);
CREATE TABLE operations (
    operation_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    kind text NOT NULL CHECK (kind IN ('signup','enroll','remove')),
    enrollment_id uuid NOT NULL REFERENCES enrollments,
    code_verifier text UNIQUE REFERENCES enrollment_codes(verifier),
    step text NOT NULL,
    updated_at bigint NOT NULL,
    UNIQUE (enrollment_id, kind),
    CHECK ((kind = 'enroll') = (code_verifier IS NOT NULL)),
    CHECK ((kind = 'signup' AND step IN ('reserved','account_created','session_created','completed','abandoning','abandoned'))
        OR (kind = 'enroll' AND step IN ('reserved','session_created','completed','abandoning','abandoned'))
        OR (kind = 'remove' AND step IN ('revoking','session_revoked','device_removed','completed')))
);
CREATE INDEX operations_reconcile ON operations (updated_at)
    WHERE step NOT IN ('completed','abandoned');

CREATE TABLE admission_uses (
    issuer text NOT NULL,
    jti text NOT NULL,
    account_id text NOT NULL REFERENCES accounts,
    PRIMARY KEY (issuer,jti)
);
CREATE TABLE signup_counters (
    kind text NOT NULL CHECK (kind IN ('issuer','subject')),
    identity text NOT NULL,
    used bigint NOT NULL CHECK (used > 0),
    PRIMARY KEY (kind,identity)
);
CREATE TABLE signup_policy (
    name text PRIMARY KEY,
    value jsonb NOT NULL
);

-- A session is scoped to one registration and one enrollment lifetime.
CREATE TABLE enrollment_sessions (
    client_id text NOT NULL,
    enrollment_id uuid NOT NULL REFERENCES enrollments,
    sid uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
    PRIMARY KEY (client_id,enrollment_id)
);
