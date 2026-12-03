ALTER TABLE security_events DROP CONSTRAINT security_events_event_type_check;
ALTER TABLE security_events ADD CONSTRAINT security_events_event_type_check CHECK (event_type IN (
  'AUTH_LOGIN_SUCCESS','AUTH_LOGIN_FAILED','AUTH_LOGOUT','AUTH_ACCOUNT_BLOCKED',
  'SESSION_INVALID','SESSION_EXPIRED','SESSION_CONTEXT_ANOMALY','UNAUTHENTICATED_ACCESS','AUTHORIZATION_DENIED',
  'CSRF_REJECTED','ORIGIN_REJECTED','METHOD_REJECTED','CONTENT_TYPE_REJECTED','REQUEST_TOO_LARGE',
  'REQUEST_REJECTED','RATE_LIMITED','SUSPICIOUS_INPUT','RESOURCE_NOT_ACCESSIBLE','PRIVILEGED_CHANGE',
  'ALERT_STATUS_CHANGED','RECOVERY_EMAIL_CHANGED','PASSWORD_CHANGED'
));

CREATE TABLE security_session_contexts (
  correlation_key text PRIMARY KEY CHECK (correlation_key ~ '^[a-f0-9]{64}$'),
  network_prefix cidr NOT NULL CHECK (masklen(network_prefix) = CASE family(network_prefix) WHEN 4 THEN 24 ELSE 48 END),
  client_class text NOT NULL CHECK (length(client_class) <= 32),
  ip_source text NOT NULL CHECK (ip_source IN ('socket','vercel')),
  observed_at timestamptz NOT NULL
);
CREATE INDEX security_session_contexts_expiry ON security_session_contexts(observed_at);
REVOKE ALL ON security_session_contexts FROM PUBLIC;
ALTER TABLE security_session_contexts ENABLE ROW LEVEL SECURITY;
DO $$ BEGIN
  IF EXISTS(SELECT 1 FROM pg_roles WHERE rolname='lumina_app') THEN
    GRANT SELECT, INSERT, UPDATE ON security_session_contexts TO lumina_app;
    CREATE POLICY server_only ON security_session_contexts TO lumina_app USING (true) WITH CHECK (true);
  END IF;
END $$;
