export const severities = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'] as const;
export type Severity = typeof severities[number];
export const alertStatuses = ['NEW', 'ACKNOWLEDGED', 'RESOLVED', 'FALSE_POSITIVE'] as const;
export type AlertStatus = typeof alertStatuses[number];
export const openAlertStatuses = ['NEW', 'ACKNOWLEDGED'] as const satisfies readonly AlertStatus[];
export const eventTypes = [
  'AUTH_LOGIN_SUCCESS', 'AUTH_LOGIN_FAILED', 'AUTH_LOGOUT', 'AUTH_ACCOUNT_BLOCKED',
  'SESSION_INVALID', 'SESSION_EXPIRED', 'SESSION_CONTEXT_ANOMALY', 'UNAUTHENTICATED_ACCESS', 'AUTHORIZATION_DENIED',
  'CSRF_REJECTED', 'ORIGIN_REJECTED', 'METHOD_REJECTED', 'CONTENT_TYPE_REJECTED',
  'REQUEST_TOO_LARGE', 'REQUEST_REJECTED', 'RATE_LIMITED', 'SUSPICIOUS_INPUT', 'RESOURCE_NOT_ACCESSIBLE',
  'PRIVILEGED_CHANGE', 'ALERT_STATUS_CHANGED', 'RECOVERY_EMAIL_CHANGED', 'PASSWORD_CHANGED',
] as const;
export type SecurityEventType = typeof eventTypes[number];
export type EventResult = 'SUCCESS' | 'FAILURE' | 'BLOCKED';
export type UserRole = 'Admin' | 'Employee' | 'Guest';
export type IpSource = 'socket' | 'vercel' | 'unknown';
export type SecurityEvent = {
  event_id: string; occurred_at: string; event_type: SecurityEventType; severity: Severity;
  user_id: number | null; user_role: UserRole | null; target_user_id: number | null;
  source_ip: string | null; ip_source: IpSource; ip_confidence: 'PEER' | 'PLATFORM' | 'UNKNOWN';
  http_method: string; endpoint_template: string; http_status: number; request_id: string;
  event_source: 'backend'; enforcement_layer: 'BACKEND' | 'APPLICATION';
  action: string; result: EventResult; reason_code: string; risk_score: number;
  metadata: Record<string, string | number | boolean>; schema_version: 1;
};
export type SecurityAlert = {
  id: number; rule_id: string; rule_version: number; severity: Severity; status: AlertStatus;
  subject_kind: 'user' | 'target' | 'ip' | 'global'; subject_key: string;
  first_seen_at: string; last_seen_at: string; detected_at: string; occurrence_count: number;
  first_event_id: string | null; last_event_id: string | null;
  explanation: string; threshold: number; window_seconds: number; revision: number;
};
export type AlertHistory = {
  id: number; alert_id: number; from_status: AlertStatus | null; to_status: AlertStatus;
  actor_id: number | null; changed_at: string; request_id: string; reason_code: string;
};
export type PageResult<T> = { items: T[]; nextCursor: string | null; asOf: string };
export type DetectionRule = {
  id: string; version: number; severity: Severity; threshold: number;
  windowSeconds: number; cooldownSeconds: number; description: string;
};
export type MonitoringOverview = {
  from: string; to: string; asOf: string; source: 'backend';
  counts: { events: number; alerts: number; blocked: number; failedAuthentication: number; unauthorized: number; highCritical: number; newAlerts: number };
  volume: { observed: number; persisted: number; suppressed: number };
  timeline: { time: string; count: number }[];
  distribution: { severity: Severity; count: number }[];
  eventDistribution: { severity: Severity; count: number }[];
  suspiciousUsers: { user_id: number; count: number }[];
  suspiciousEndpoints: { endpoint: string; count: number }[];
};
