ALTER TABLE accounts DROP CONSTRAINT accounts_admission_mode_check;
ALTER TABLE accounts ADD COLUMN admission_evaluated_at bigint;
ALTER TABLE accounts ADD CHECK (admission_mode IN ('open','issuer','approval','evaluation'));
ALTER TABLE accounts ADD CHECK ((admission_mode = 'evaluation') = (admission_evaluated_at IS NOT NULL));

-- Fixed cardinality bounds decisions across replicas; expired claims can be reused.
CREATE TABLE signup_evaluation_slots (
    slot smallint PRIMARY KEY,
    did text,
    ticket uuid,
    expires_at timestamptz
);
INSERT INTO signup_evaluation_slots (slot) SELECT generate_series(1, 4);
