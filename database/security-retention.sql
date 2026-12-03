-- MANUAL maintenance, ADMIN connection only. Not a migration and never called by the app.
-- Review counts/backup first. Replace lumina if DATABASE_SCHEMA differs. Repeat batches as needed.
BEGIN;
SET LOCAL search_path TO lumina;
SET LOCAL statement_timeout='10s';
-- Small state is needed for up to 24h cooldown; keep 2 days for safety.
DELETE FROM security_detection_state WHERE (category,subject_key,bucket_start) IN (
  SELECT category,subject_key,bucket_start FROM security_detection_state
  WHERE bucket_start < now()-CASE WHEN category='volume' THEN interval '30 days' ELSE interval '2 days' END ORDER BY bucket_start LIMIT 5000
);
DELETE FROM security_session_contexts
WHERE correlation_key IN (
  SELECT correlation_key FROM security_session_contexts
  WHERE observed_at < now()-interval '1 day' ORDER BY observed_at LIMIT 5000 FOR UPDATE SKIP LOCKED
);
-- First purge old closed alerts and their history/outbox in a controlled batch.
CREATE TEMP TABLE monitoring_retention_ids ON COMMIT DROP AS
  SELECT id FROM security_alerts WHERE status IN ('RESOLVED','FALSE_POSITIVE')
    AND last_seen_at<now()-interval '180 days' ORDER BY id LIMIT 500;
DELETE FROM security_email_outbox WHERE alert_id IN (SELECT id FROM monitoring_retention_ids);
DELETE FROM security_alert_history WHERE alert_id IN (SELECT id FROM monitoring_retention_ids);
DELETE FROM security_alerts WHERE id IN (SELECT id FROM monitoring_retention_ids);
-- Preserve referenced evidence for every remaining alert, including open investigations.
DELETE FROM security_events WHERE event_id IN (
  SELECT e.event_id FROM security_events e WHERE occurred_at<now()-interval '30 days'
    AND NOT EXISTS(SELECT 1 FROM security_alerts a WHERE a.first_event_id=e.event_id OR a.last_event_id=e.event_id)
    ORDER BY occurred_at LIMIT 5000
);
COMMIT;
-- Capacity review (read-only): SELECT relname,pg_size_pretty(pg_total_relation_size(relid))
-- FROM pg_stat_user_tables WHERE schemaname='lumina' AND relname LIKE 'security_%';
