-- Only a relying party that actually received tokens for this enrollment has a session to end.
CREATE TABLE oidc_signins (
    client_instance uuid NOT NULL REFERENCES oidc_clients(instance) ON DELETE CASCADE,
    enrollment_id uuid NOT NULL REFERENCES enrollments,
    subject text NOT NULL,
    sid text NOT NULL,
    PRIMARY KEY(client_instance,enrollment_id)
);
CREATE TABLE oidc_logout (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    client_instance uuid NOT NULL REFERENCES oidc_clients(instance) ON DELETE CASCADE,
    subject text,
    sid text,
    created_at bigint NOT NULL DEFAULT extract(epoch FROM now())::bigint,
    next_attempt bigint NOT NULL DEFAULT 0,
    CHECK ((subject IS NULL) <> (sid IS NULL))
);
CREATE INDEX oidc_logout_pending ON oidc_logout(next_attempt);
CREATE FUNCTION enqueue_device_logout() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.state='active' AND NEW.state IN ('removed','removing') THEN
        INSERT INTO oidc_logout(client_instance,sid)
            SELECT s.client_instance,s.sid FROM oidc_signins s
            JOIN oidc_clients c ON c.instance=s.client_instance
            WHERE s.enrollment_id=NEW.enrollment_id AND c.registration->>'backchannel_logout_uri' IS NOT NULL;
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER end_device_signin AFTER UPDATE OF state ON enrollments
    FOR EACH ROW EXECUTE FUNCTION enqueue_device_logout();
CREATE FUNCTION enqueue_account_logout() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.state<>NEW.state AND NEW.state IN ('locked','deactivated') THEN
        INSERT INTO oidc_logout(client_instance,subject)
            SELECT DISTINCT s.client_instance,s.subject FROM oidc_signins s
            JOIN enrollments e USING(enrollment_id) JOIN oidc_clients c ON c.instance=s.client_instance
            WHERE e.account_id=NEW.account_id AND c.registration->>'backchannel_logout_uri' IS NOT NULL;
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER end_account_signin AFTER UPDATE OF state ON accounts
    FOR EACH ROW EXECUTE FUNCTION enqueue_account_logout();
