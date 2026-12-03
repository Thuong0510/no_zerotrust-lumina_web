import { AsyncLocalStorage } from 'node:async_hooks';
import { createHmac, randomUUID } from 'node:crypto';
import { isIP } from 'node:net';
import { apiPath } from '../config/apiPath.js';
import type { EventResult, IpSource, SecurityEvent, SecurityEventType, Severity, UserRole } from '../../../shared/securityMonitoring.js';

type Draft = {
  type: SecurityEventType; reason: string; result: EventResult; severity?: Severity;
  action?: string; targetUserId?: number; subjectKey?: string;
  metadata?: Record<string, unknown>; committedOnly?: boolean;
};
export type Observation = { event: SecurityEvent; subjectKey?: string; committedOnly: boolean };
export type SessionContextSample = { key: string; client: string; observedAt: string };
export type SessionSampleSkip = 'MONITORING_DISABLED' | 'MISSING_IP' | 'UNTRUSTED_IP' | 'MISSING_CORRELATION_KEY' | 'UNRECOGNIZED_CLIENT' | 'MISSING_SESSION_TOKEN';
export type SecurityContext = {
  requestId: string; method: string; endpoint: string; ip: string | null; ipSource: IpSource;
  actor: { id: number; role: UserRole } | null; observations: Observation[];
  sessionSample?: SessionContextSample;
  sessionSampleSkip?: SessionSampleSkip;
};
export const securityContext = new AsyncLocalStorage<SecurityContext>();
const roles: UserRole[] = ['Admin', 'Employee', 'Guest'];
const metadataKeys = new Set(['permission', 'admin_only', 'signature', 'field', 'alert_id', 'target_id', 'previous_status', 'status', 'revision']);
const safeCodes = /^[a-zA-Z0-9_.:-]{1,80}$/;
export function sanitizeMetadata(input?: Record<string, unknown>): SecurityEvent['metadata'] {
  const out: SecurityEvent['metadata'] = {};
  for (const [key, value] of Object.entries(input || {})) {
    if (!metadataKeys.has(key)) continue;
    if (typeof value === 'boolean' || typeof value === 'number' && Number.isSafeInteger(value)) out[key] = value;
    else if (typeof value === 'string' && safeCodes.test(value)) out[key] = value;
  }
  return out;
}
export function endpointTemplate(pathname: string) {
  const parts = apiPath(pathname);
  if (!parts) return '/api/:invalid';
  return '/api/' + parts.map((part, i) => {
    if (i === 0 || i === 1 && ['auth', 'store', 'security-monitoring'].includes(parts[0])) return part;
    if (/^\d+$/.test(part) || /^[a-f0-9-]{32,}\.(png|jpg)$/.test(part) || /^[a-f0-9-]{36}$/.test(part)) return ':id';
    return ['variants','read','items','cancel','history','address','quote','products','media'].includes(part) ? part : ':id';
  }).join('/');
}
export function newSecurityContext(request: Request, trustedIp: string, ipSource: IpSource): SecurityContext {
  const normalized = trustedIp.replace(/^::ffff:(?=\d+\.)/, '');
  return { requestId: randomUUID(), method: ['GET','HEAD','POST','PUT','DELETE','PATCH','OPTIONS','TRACE','CONNECT'].includes(request.method)?request.method:'OTHER', endpoint: endpointTemplate(new URL(request.url).pathname),
    ip: isIP(normalized) && ipSource!=='unknown' ? normalized : null, ipSource: isIP(normalized) ? ipSource : 'unknown', actor: null, observations: [] };
}
export function setSecurityActor(user: { id?: number; role?: string } | null) {
  const context = securityContext.getStore();
  if (context) context.actor = user && Number.isSafeInteger(user.id) && roles.includes(user.role as UserRole) ? { id: user.id!, role: user.role as UserRole } : null;
  if(context?.actor) for(const observation of context.observations) if(observation.event.event_type==='SUSPICIOUS_INPUT') {
    observation.event.user_id=context.actor.id; observation.event.user_role=context.actor.role;
  }
}
export function loginSubject(login: string, key: string): string | undefined {
  return key ? 'identifier:' + createHmac('sha256', key).update(login.trim().toLowerCase().slice(0,150)).digest('hex') : undefined;
}
export function observeSecurity(draft: Draft) {
  const context = securityContext.getStore();
  if (!context || context.observations.length >= 12 || !safeCodes.test(draft.reason)) return;
  // One semantic event per type/reason per request. Do not log permission probes.
  if (context.observations.some(o => o.event.event_type === draft.type && o.event.reason_code === draft.reason)) return;
  context.observations.push(securityObservation(context, draft));
}
export function securityObservation(context: SecurityContext, draft: Draft, occurredAt = new Date().toISOString()): Observation {
  const severity = draft.severity || 'LOW';
  return { subjectKey: draft.subjectKey, committedOnly: Boolean(draft.committedOnly), event: {
    event_id: randomUUID(), occurred_at: occurredAt, event_type: draft.type, severity,
    user_id: context.actor?.id ?? null, user_role: context.actor?.role ?? null,
    target_user_id: draft.targetUserId ?? null, source_ip: context.ip, ip_source: context.ipSource,
    ip_confidence: context.ipSource === 'socket' ? 'PEER' : context.ipSource === 'vercel' ? 'PLATFORM' : 'UNKNOWN',
    http_method: context.method, endpoint_template: context.endpoint, http_status: 0, request_id: context.requestId,
    event_source: 'backend', enforcement_layer: ['AUTHORIZATION_DENIED', 'RESOURCE_NOT_ACCESSIBLE', 'PRIVILEGED_CHANGE'].includes(draft.type) ? 'APPLICATION' : 'BACKEND',
    action: draft.action && safeCodes.test(draft.action) ? draft.action : draft.type,
    result: draft.result, reason_code: draft.reason, risk_score: { LOW:10, MEDIUM:40, HIGH:75, CRITICAL:100 }[severity],
    metadata: sanitizeMetadata(draft.metadata), schema_version: 1,
  } };
}
export function inspectSecurityInput(request: Request, body?: Uint8Array) {
  const url = new URL(request.url);
  const candidates: [string, string][] = [['path', url.pathname.slice(0,1024)]];
  // Query/body values never leave this function. Auth, free text and file content are excluded.
  if (!url.pathname.startsWith('/api/auth/') && url.searchParams.has('q')) candidates.push(['q', url.searchParams.get('q')!.slice(0,256)]);
  if (body && body.length <= 32768 && request.headers.get('content-type')?.startsWith('application/json') && !url.pathname.startsWith('/api/auth/')) {
    try { const data: unknown = JSON.parse(Buffer.from(body).toString('utf8'));
      if (data && typeof data === 'object') for (const field of ['name','sku']) {
        const value = (data as Record<string, unknown>)[field];
        if (typeof value === 'string') candidates.push([field, value.slice(0,256)]);
      }
    } catch { /* Malformed JSON is handled by the existing controller. */ }
  }
  for (const [field, value] of candidates) {
    const signature = /\bunion\s+(?:all\s+)?select\b|;\s*(?:drop|alter|truncate)\s+table\b/i.test(value) ? 'SQL_PATTERN'
      : /<script\b|<\w+[^>]{0,150}\bon\w+\s*=/i.test(value) ? 'XSS_PATTERN'
      : /(?:\.\.|%2e%2e)(?:\/|%2f|%5c)/i.test(value) ? 'TRAVERSAL_PATTERN' : undefined;
    if (signature) observeSecurity({ type:'SUSPICIOUS_INPUT', reason:'PATTERN_OBSERVED', result:'SUCCESS', severity:'MEDIUM', metadata:{signature,field} });
  }
}
