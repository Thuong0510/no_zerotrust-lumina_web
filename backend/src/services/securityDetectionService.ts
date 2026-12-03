import type { DetectionRule, SecurityEvent } from '../../../shared/securityMonitoring.js';
import type { Observation } from '../middleware/securityContext.js';

export type RuleCandidate = { rule: DetectionRule; kind: 'user' | 'target' | 'ip' | 'global'; key: string };
export function sessionContextReason(networkChanged: boolean, clientChanged: boolean) {
  if (networkChanged && clientChanged) return 'NETWORK_AND_CLIENT_CHANGED';
  if (networkChanged) return 'NETWORK_CHANGED';
  if (clientChanged) return 'CLIENT_CHANGED';
}
export function detectionCandidates(observation: Observation, rules: DetectionRule[]): RuleCandidate[] {
  const e = observation.event;
  const candidates: RuleCandidate[] = [];
  const add = (id: string, kind: RuleCandidate['kind'], key: string | undefined) => {
    const rule = rules.find(r => r.id === id);
    if (rule && key) candidates.push({ rule, kind, key });
  };
  const subject = e.user_id ? { kind:'user' as const, key:String(e.user_id) }
    : e.source_ip ? { kind:'ip' as const, key:e.source_ip } : undefined;
  if (e.event_type === 'AUTH_LOGIN_FAILED' || e.event_type === 'AUTH_ACCOUNT_BLOCKED' && e.reason_code === 'ACCOUNT_LOCKED') {
    add('authentication_burst', 'target', e.target_user_id ? 'user:' + e.target_user_id : observation.subjectKey);
    add('authentication_ip_burst', 'ip', e.source_ip || undefined);
  }
  if (e.event_type === 'AUTHORIZATION_DENIED' && e.user_id) {
    add('authorization_burst','user',String(e.user_id));
    if (e.user_role === 'Employee' && e.metadata.admin_only === true) add('employee_admin_probe','user',String(e.user_id));
  }
  if (e.event_type === 'SUSPICIOUS_INPUT' && subject) add('exploit_signals', subject.kind, subject.key);
  if (e.event_type === 'SESSION_CONTEXT_ANOMALY' && e.user_id) {
    const rule = rules.find(r => r.id === 'session_context_change');
    if (rule) candidates.push({ rule: { ...rule, severity: e.severity }, kind: 'user', key: String(e.user_id) });
  }
  if (e.result === 'BLOCKED' && subject && !e.endpoint_template.startsWith('/api/security-monitoring/')) add('rejection_burst',subject.kind,subject.key);
  // An internal, committed audit hook is the evidence. HTTP 200 alone is insufficient.
  if (e.event_type === 'PRIVILEGED_CHANGE' && e.result === 'SUCCESS' && e.user_id && e.user_role !== 'Admin' && e.metadata.admin_only === true)
    add('privilege_invariant','user',String(e.user_id));
  return candidates;
}
export const bucketStart = (time: string, seconds: number) => new Date(Math.floor(Date.parse(time) / (seconds * 1000)) * seconds * 1000).toISOString();
export function shouldPersistEvent(e: SecurityEvent, globalCount: number, subjectCount: number, limits: { perMinute: number; perSubject: number }) {
  const essential = ['PRIVILEGED_CHANGE','ALERT_STATUS_CHANGED','RECOVERY_EMAIL_CHANGED','PASSWORD_CHANGED','SESSION_CONTEXT_ANOMALY'].includes(e.event_type) || e.severity === 'CRITICAL';
  return essential || globalCount <= limits.perMinute && subjectCount <= limits.perSubject;
}
