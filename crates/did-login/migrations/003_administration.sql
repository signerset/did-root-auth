ALTER TABLE accounts ADD COLUMN approval_code text;
CREATE UNIQUE INDEX approval_codes ON accounts(approval_code) WHERE approval_code IS NOT NULL;
CREATE TABLE admin_transitions (
    account_id text PRIMARY KEY REFERENCES accounts,
    desired text NOT NULL CHECK (desired IN ('active','locked','deactivated'))
);
