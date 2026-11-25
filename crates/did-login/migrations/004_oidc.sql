CREATE TABLE oidc_clients (
    client_id text PRIMARY KEY,
    registration jsonb NOT NULL,
    sector text NOT NULL,
    secret_hash text,
    instance uuid NOT NULL UNIQUE DEFAULT gen_random_uuid()
);
CREATE TABLE oidc_subjects (
    account_id text NOT NULL REFERENCES accounts,
    namespace text NOT NULL CHECK (namespace IN ('public','pairwise')),
    sector text NOT NULL,
    subject text NOT NULL CHECK (subject ~ '^[0-9a-f]{64}$'),
    PRIMARY KEY (account_id,namespace,sector),
    UNIQUE(namespace,sector,subject)
);
CREATE TABLE oidc_keys (
    kid text PRIMARY KEY,
    algorithm text NOT NULL CHECK (algorithm IN ('RS256','ES256')),
    jwk jsonb NOT NULL,
    state text NOT NULL CHECK (state IN ('published','active','retired')),
    last_exp bigint NOT NULL DEFAULT 0
);
CREATE UNIQUE INDEX oidc_active_algorithm ON oidc_keys(algorithm) WHERE state='active';
CREATE TABLE oidc_requests (
    request_hash text PRIMARY KEY,
    client_instance uuid NOT NULL REFERENCES oidc_clients(instance) ON DELETE CASCADE,
    redirect_uri text NOT NULL,
    state text,
    nonce text,
    profile boolean NOT NULL,
    challenge text NOT NULL,
    expires_at bigint NOT NULL,
    code_hash text UNIQUE,
    code_exp bigint,
    enrollment_id uuid REFERENCES enrollments,
    auth_time bigint
);
CREATE INDEX oidc_request_expiry ON oidc_requests(expires_at);
CREATE TABLE oidc_assertions (
    client_instance uuid NOT NULL REFERENCES oidc_clients(instance) ON DELETE CASCADE,
    jti text NOT NULL,
    expires_at bigint NOT NULL,
    PRIMARY KEY(client_instance,jti)
);
CREATE TABLE oidc_userinfo (
    token_hash text PRIMARY KEY,
    client_instance uuid NOT NULL REFERENCES oidc_clients(instance) ON DELETE CASCADE,
    claims jsonb NOT NULL,
    expires_at bigint NOT NULL
);
