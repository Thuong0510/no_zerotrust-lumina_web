import { createHash } from 'node:crypto';
import { all, one, run, monitoringTransaction } from './database.js';
import { monitoringConfig } from '../config/securityMonitoring.js';
import { securityObservation, type Observation, type SecurityContext } from '../middleware/securityContext.js';
import { bucketStart, detectionCandidates, sessionContextReason, shouldPersistEvent } from '../services/securityDetectionService.js';

export async function incrementState(category: string, key: string, bucket: string, occurred: string) {
  return one(`INSERT INTO security_detection_state(category,subject_key,bucket_start,first_seen_at,last_seen_at)
    VALUES(?,?,?,?,?) ON CONFLICT(category,subject_key,bucket_start) DO UPDATE SET
    count=LEAST(security_detection_state.count+1,2147483647),
    first_seen_at=LEAST(security_detection_state.first_seen_at,excluded.first_seen_at),
    last_seen_at=GREATEST(security_detection_state.last_seen_at,excluded.last_seen_at) RETURNING *`,category,key,bucket,occurred,occurred);
}
export async function persistObservation(observation: Observation) {
  return withMonitoringWrite(() => persistObservationInTransaction(observation, monitoringConfig()));
}
function withMonitoringWrite<T>(write: () => Promise<T>) {
  return monitoringTransaction(async () => {
    await run("SET LOCAL statement_timeout='3000ms'");
    await run("SET LOCAL lock_timeout='1000ms'");
    return write();
  });
}
export async function persistSessionContext(context: SecurityContext, status: number) {
  const sample = context.sessionSample;
  const ip = context.ip;
  if (!sample || !context.actor || !ip) return;
  if (status < 200 || status >= 300) return 'INELIGIBLE_HTTP_STATUS';
  const c = monitoringConfig();
  const rule = c.rules.find(rule => rule.id === 'session_context_change')!;
  const { key, client, observedAt } = sample;
  return withMonitoringWrite(async () => {
    await run('SELECT pg_advisory_xact_lock(hashtext(?))', 'session-context:' + key);
    const { prefix } = await one('SELECT network(set_masklen(?::inet, ?)) AS prefix', ip, ip.includes(':') ? 48 : 24);
    const previous = await one(`SELECT observed_at, network_prefix <> ?::cidr AS network_changed, client_class <> ? AS client_changed,
      ip_source = ? AS same_source FROM security_session_contexts WHERE correlation_key=?`, prefix, client, context.ipSource, key);
    const elapsed = previous ? Date.parse(observedAt) - new Date(previous.observed_at).getTime() : Infinity;
    if (elapsed < 0) return 'OUT_OF_ORDER';
    await run(`INSERT INTO security_session_contexts(correlation_key,network_prefix,client_class,ip_source,observed_at)
      VALUES(?,?,?,?,?) ON CONFLICT(correlation_key) DO UPDATE SET network_prefix=excluded.network_prefix,
      client_class=excluded.client_class, ip_source=excluded.ip_source, observed_at=excluded.observed_at`,
    key, prefix, client, context.ipSource, observedAt);
    if (!previous) return 'BASELINE_CREATED';
    if (elapsed > rule.windowSeconds * 1000) return 'OUTSIDE_WINDOW';
    if (!previous.same_source) return 'IP_SOURCE_CHANGED';
    const reason = sessionContextReason(previous.network_changed, previous.client_changed);
    if (!reason) return 'CONTEXT_UNCHANGED';
    const observation = securityObservation(context, {
      type: 'SESSION_CONTEXT_ANOMALY', reason, result: 'SUCCESS',
      severity: reason === 'NETWORK_AND_CLIENT_CHANGED' ? 'HIGH' : 'MEDIUM',
    }, observedAt);
    observation.event.http_status = status;
    await persistObservationInTransaction(observation, c);
    return 'ANOMALY_PERSISTED';
  });
}
async function persistObservationInTransaction(observation: Observation, c: ReturnType<typeof monitoringConfig>) {
    const e = observation.event;
    if (await one('SELECT 1 FROM security_events WHERE request_id=? AND event_type=? AND reason_code=?', e.request_id,e.event_type,e.reason_code)) return;
    const minute = bucketStart(e.occurred_at,60);
    const volume = await incrementState('volume','global',minute,e.occurred_at);
    // Cardinality bound: new per-subject and rule keys stop after the global minute budget.
    const bounded = volume.count <= c.perMinute;
    const subjectKey = e.user_id ? 'user:'+e.user_id : e.source_ip ? 'ip:'+e.source_ip : 'unattributed';
    const subject = bounded ? await incrementState('subject',subjectKey,minute,e.occurred_at) : {count:c.perSubject+1};
    const persist = shouldPersistEvent(e,volume.count,subject.count,c);
    if (persist) {
      const keys = Object.keys(e);
      await run(`INSERT INTO security_events(${keys.join(',')}) VALUES(${keys.map(()=>'?').join(',')}) ON CONFLICT DO NOTHING`,
        ...keys.map(k => k === 'metadata' ? JSON.stringify(e.metadata) : e[k as keyof typeof e]));
      await run("UPDATE security_detection_state SET persisted_count=persisted_count+1 WHERE category='volume' AND subject_key='global' AND bucket_start=?",minute);
    }
    // Persisted essential events still have their invariant checked during overload.
    const candidates = detectionCandidates(observation,c.rules).filter(candidate =>
      bounded || ['privilege_invariant','session_context_change'].includes(candidate.rule.id));
    if (!bounded) candidates.push({kind:'global',key:'global',rule:c.rules.find(rule=>rule.id==='monitoring_pressure')!});
    for (const { rule,kind,key } of candidates) {
      const sessionRule = rule.id === 'session_context_change';
      const identity = rule.id+':'+rule.version+':'+kind+':'+key+(sessionRule ? ':'+rule.severity : '');
      await run('SELECT pg_advisory_xact_lock(hashtext(?))',identity);
      const state = await incrementState('rule',identity,bucketStart(e.occurred_at,rule.windowSeconds),e.occurred_at);
      // Let stronger session evidence surface immediately, with a separate cooldown for each severity.
      const existing = await one(`SELECT id FROM security_alerts WHERE rule_id=? AND rule_version=? AND subject_kind=? AND subject_key=?
        ${sessionRule ? 'AND severity=?' : ''}
        AND detected_at > ?::timestamptz - (? * interval '1 second') ORDER BY detected_at DESC LIMIT 1`,
      rule.id,rule.version,kind,key,...(sessionRule ? [rule.severity] : []),e.occurred_at,rule.cooldownSeconds);
      if (existing) {
        await run(`UPDATE security_alerts SET first_seen_at=LEAST(first_seen_at,?),last_seen_at=GREATEST(last_seen_at,?),
          last_event_id=CASE WHEN ?::timestamptz>=last_seen_at THEN COALESCE(?,last_event_id) ELSE last_event_id END,
          occurrence_count=LEAST(occurrence_count+1,2147483647) WHERE id=?`,e.occurred_at,e.occurred_at,e.occurred_at,persist?e.event_id:null,existing.id);
        continue;
      }
      if (state.count < rule.threshold && rule.id !== 'monitoring_pressure') continue;
      const fingerprint = createHash('sha256').update(identity+':'+e.event_id).digest('hex');
      const inserted = await one(`INSERT INTO security_alerts(fingerprint,rule_id,rule_version,severity,subject_kind,subject_key,first_seen_at,last_seen_at,detected_at,occurrence_count,first_event_id,last_event_id,explanation,threshold,window_seconds)
        VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(fingerprint) DO NOTHING RETURNING id`,fingerprint,rule.id,rule.version,rule.severity,kind,key,state.first_seen_at,state.last_seen_at,new Date().toISOString(),state.count,persist?e.event_id:null,persist?e.event_id:null,rule.description,rule.threshold,rule.windowSeconds);
      if (!inserted) continue;
      await run("INSERT INTO security_alert_history(alert_id,from_status,to_status,request_id,reason_code,revision) VALUES(?,NULL,'NEW',?,'RULE_TRIGGERED',0)",inserted.id,e.request_id);
      if (sessionRule || ['HIGH','CRITICAL'].includes(rule.severity)) {
        await notifySecurityAlert(inserted.id, rule, c.emailEnabled);
      }
    }
}

async function notifySecurityAlert(id: number, rule: ReturnType<typeof monitoringConfig>['rules'][number], emailEnabled: boolean) {
  await run("INSERT INTO notifications(title,message,audience) VALUES(?,?,'Admin')",`Security ${rule.severity} · #${id}`,`${rule.id}: ${rule.description} Mở Security Monitoring để điều tra.`);
  if (emailEnabled && ['HIGH','CRITICAL'].includes(rule.severity)) {
    await run('INSERT INTO security_email_outbox(alert_id) VALUES(?) ON CONFLICT DO NOTHING',id);
  }
}

// Query helpers receive only validated filters, never arbitrary SQL identifiers.
export { all, one, run };
