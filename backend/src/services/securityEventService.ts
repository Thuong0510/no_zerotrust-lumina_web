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
  if (!monitoringConfig().enabled) return;
  const started=Date.now();
  try { await persistSessionContext(context, status); }
  catch { fallback(context, 'SESSION_CONTEXT_ANOMALY', 'PERSISTENCE_UNAVAILABLE'); }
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
