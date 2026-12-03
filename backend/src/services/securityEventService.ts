import { monitoringConfig } from '../config/securityMonitoring.js';
import { persistObservation, persistSessionContext } from '../models/securityMonitoringModel.js';
import type { SecurityContext } from '../middleware/securityContext.js';
let lastFallback = 0;
function fallback(context:SecurityContext,eventType:string,reason:string) {
  if(Date.now()-lastFallback>60000) {
    lastFallback=Date.now();
    console.error('SECURITY_MONITORING_WRITE_FAILED',{requestId:context.requestId,eventType,reason});
  }
}
export async function flushSecurityEvents(context: SecurityContext, status: number) {
  const config = monitoringConfig();
  const diagnostics = process.env.SECURITY_SESSION_CONTEXT_DIAGNOSTICS === 'true';
  const sessionEvent = diagnostics && context.observations.find(({event}) =>
    event.event_type === 'SESSION_INVALID' || event.event_type === 'SESSION_EXPIRED');
  const eligibleForDiagnostics = context.sessionSample || context.sessionSampleSkip || sessionEvent;
  const logDecision = (decision: string) => {
    if (diagnostics && eligibleForDiagnostics) console.info('SECURITY_SESSION_CONTEXT_DECISION', {
      requestId: context.requestId, status, ipSource: context.ipSource, decision,
    });
  };
  if (!config.enabled) {
    logDecision('MONITORING_DISABLED');
    return;
  }
  const started=Date.now();
  try {
    const decision = await persistSessionContext(context, status);
    if (decision) logDecision(decision);
    else if (context.sessionSampleSkip) logDecision(context.sessionSampleSkip);
    else if (sessionEvent) logDecision(sessionEvent.event.event_type);
  }
  catch (error) {
    const code = (error as { code?: string } | null)?.code;
    const decision = code === '42P01' || code === '42703' ? 'DB_SCHEMA_UNAVAILABLE'
      : code === '42501' ? 'DB_PERMISSION_DENIED'
      : code === '23514' ? 'DB_CONSTRAINT_REJECTED' : 'PERSISTENCE_UNAVAILABLE';
    logDecision(decision);
    fallback(context, 'SESSION_CONTEXT_ANOMALY', 'PERSISTENCE_UNAVAILABLE');
  }
  const observations=[...context.observations].sort((a,b)=>Number(b.committedOnly)-Number(a.committedOnly));
  for (const observation of observations) {
    if(Date.now()-started>10000){fallback(context,observation.event.event_type,'COLLECTOR_DEADLINE');break;}
    if (observation.committedOnly && status >= 400) continue;
    observation.event.http_status = status;
    if (observation.event.event_type === 'SUSPICIOUS_INPUT') observation.event.result = status >= 400 ? 'BLOCKED' : 'SUCCESS';
    try { await persistObservation(observation); }
    catch {
      // No raw exception, request, actor object or input reaches the fallback sink.
      // Rate-limited per process; this is an availability fallback, not durable storage.
      fallback(context,observation.event.event_type,'PERSISTENCE_UNAVAILABLE');
    }
  }
}
