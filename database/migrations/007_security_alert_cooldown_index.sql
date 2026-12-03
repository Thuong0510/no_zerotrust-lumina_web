CREATE INDEX security_alerts_rule_subject_cooldown
  ON security_alerts(rule_id, rule_version, subject_kind, subject_key, severity, detected_at DESC);
