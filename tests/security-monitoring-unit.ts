import assert from 'node:assert/strict';
import { mock } from 'node:test';
import { PGlite } from '@electric-sql/pglite';
import { mkdir,writeFile } from 'node:fs/promises';
import { newSecurityContext,securityContext,observeSecurity,inspectSecurityInput,sanitizeMetadata,endpointTemplate,loginSubject } from '../backend/src/middleware/securityContext';
import { bucketStart,detectionCandidates,sessionContextReason,shouldPersistEvent } from '../backend/src/services/securityDetectionService';
import { monitoringConfig } from '../backend/src/config/securityMonitoring';
import { pollingDelay } from '../frontend/src/lib/security-monitoring';
const checks:{name:string;expected:unknown;actual:unknown;status:string}[]=[];
function check(name:string,expected:unknown,actual:unknown){checks.push({name,expected,actual,status:'FAIL'});assert.deepEqual(actual,expected,name);checks.at(-1)!.status='PASS';}
try {
  const sensitive='CANARY_NEVER_PERSIST_SECRET';
  check('Metadata allowlist excludes sensitive/nested/arbitrary values',{permission:'role.manage',admin_only:true},sanitizeMetadata({password:sensitive,cookie:sensitive,authorization:sensitive,metadata:{token:sensitive},permission:'role.manage',admin_only:true,field:'bad\r\nInjected'}));
  check('Parameterized endpoint', '/api/users/:id',endpointTemplate('/api/users/42'));
  check('Unknown path is never retained','/api/:invalid',endpointTemplate('/api/'+sensitive));
  check('Unknown IP is never used as a shared identity',null,newSecurityContext(new Request('https://lumina.test/api/roles'),'unknown','vercel').ip);
  check('Untrusted dispatcher IP is not restored',null,newSecurityContext(new Request('https://lumina.test/api/roles'),'203.0.113.1','unknown').ip);
  check('Mapped IPv4 is normalized','127.0.0.1',newSecurityContext(new Request('https://lumina.test/api/roles'),'::ffff:127.0.0.1','socket').ip);
  check('Window lower boundary','2026-11-30T00:00:00.000Z',bucketStart('2026-11-30T00:04:59.999Z',300));
  check('Window upper boundary','2026-11-30T00:05:00.000Z',bucketStart('2026-11-30T00:05:00.000Z',300));
  check('No identifier retained without HMAC key',undefined,loginSubject('secret@example.test',''));
  check('HMAC correlation normalized',true,loginSubject(' Person@Example.Test ','k'.repeat(32))===loginSubject('person@example.test','k'.repeat(32)));
  const request=new Request('https://lumina.test/api/search?q=UNION%20SELECT%201');
  const context=newSecurityContext(request,'198.51.100.10','socket');
  await securityContext.run(context,async()=>{
    inspectSecurityInput(request);
    observeSecurity({type:'SUSPICIOUS_INPUT',reason:'PATTERN_OBSERVED',result:'SUCCESS'});
    check('One semantic signal per request',1,context.observations.length);
    const observation=context.observations[0],c=monitoringConfig();
    check('SQL signal is not CRITICAL',['exploit_signals'],detectionCandidates(observation,c.rules).map(r=>r.rule.id));
    check('Single signature is MEDIUM event','MEDIUM',observation.event.severity);
    check('Raw query is absent',false,JSON.stringify(observation).includes('UNION SELECT'));
    check('Ordinary log over subject budget suppressed',false,shouldPersistEvent(observation.event,5,c.perSubject+1,c));
    check('Essential audit remains recorded',true,shouldPersistEvent({...observation.event,event_type:'PRIVILEGED_CHANGE'},999999,999999,c));
    check('HTTP success alone does not prove privilege bypass',false,detectionCandidates({...observation,event:{...observation.event,http_status:200}},c.rules).some(r=>r.rule.severity==='CRITICAL'));
    const critical={...observation,event:{...observation.event,event_type:'PRIVILEGED_CHANGE' as const,user_id:2,user_role:'Employee' as const,result:'SUCCESS' as const,metadata:{admin_only:true}}};
    check('Independent committed privilege evidence activates invariant',true,detectionCandidates(critical,c.rules).some(r=>r.rule.id==='privilege_invariant'));
    check('AT09 reason codes cover each signal combination',
      [undefined,'NETWORK_CHANGED','CLIENT_CHANGED','NETWORK_AND_CLIENT_CHANGED'],
      [sessionContextReason(false,false),sessionContextReason(true,false),sessionContextReason(false,true),sessionContextReason(true,true)]);
    for (const severity of ['MEDIUM','HIGH'] as const) {
      const session = {...critical,event:{...critical.event,event_type:'SESSION_CONTEXT_ANOMALY' as const,severity}};
      const candidate = detectionCandidates(session,c.rules).find(r=>r.rule.id==='session_context_change');
      check('AT09 candidate '+severity,[severity,300],[candidate?.rule.severity,candidate?.rule.windowSeconds]);
      check('Invalid session cannot create AT09 candidate '+severity,false,
        detectionCandidates({...session,event:{...session.event,event_type:'SESSION_INVALID'}},c.rules).some(r=>r.rule.id==='session_context_change'));
    }
  });
  const authRequest=new Request('https://lumina.test/api/auth/login',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'});
  const authContext=newSecurityContext(authRequest,'198.51.100.11','socket');
  securityContext.run(authContext,()=>inspectSecurityInput(authRequest,Buffer.from(JSON.stringify({login:'UNION SELECT',password:'<script>secret</script>',token:sensitive}))));
  check('Authentication fields excluded from scanner',0,authContext.observations.length);
  check('Normal polling interval',10000,pollingDelay(0));
  check('Failure uses backoff',120000,pollingDelay(2));
  check('Retry-After respected',900000,pollingDelay(1,900));
  // Execute the production read queries against VALUES relations only.
  process.env.DOTENV_CONFIG_PATH = '.lumina-monitoring-unit-env-disabled';
  process.env.DATABASE_URL = 'postgresql://unused@127.0.0.1/lumina_test';
  process.env.NODE_ENV = 'test';
  const { pool } = await import('../backend/src/models/database');
  const { monitoringFilters, monitoringAlertFilters, monitoringOverview, securityAlerts } =
    await import('../backend/src/services/securityMonitoringService');
  const database = await PGlite.create();
  const relations = `WITH security_events(occurred_at,severity,event_type,result,request_id,user_id,endpoint_template) AS (VALUES
    ('2026-11-29T00:00:00Z'::timestamptz,'CRITICAL','AUTH_LOGIN_FAILED','FAILURE',1,23,'/api/auth/login'),
    ('2026-11-30T00:00:00Z'::timestamptz,'LOW','AUTH_LOGIN_FAILED','FAILURE',2,23,'/api/auth/login'),
    ('2026-11-30T00:01:00Z'::timestamptz,'HIGH','AUTHORIZATION_DENIED','BLOCKED',2,23,'/api/roles'),
    ('2026-12-01T00:00:00Z'::timestamptz,'CRITICAL','AUTH_LOGIN_FAILED','FAILURE',3,23,'/api/auth/login')),
  security_alerts(id,detected_at,first_seen_at,last_seen_at,severity,status) AS (VALUES
    (1,'2026-11-27T00:00:00Z'::timestamptz,'2026-11-27T00:00:00Z'::timestamptz,'2026-11-27T00:01:00Z'::timestamptz,'HIGH','NEW'),
    (2,'2026-11-30T00:00:00Z'::timestamptz,'2026-11-29T23:59:00Z'::timestamptz,'2026-11-30T00:00:00Z'::timestamptz,'MEDIUM','ACKNOWLEDGED'),
    (3,'2026-11-30T01:00:00Z'::timestamptz,'2026-11-30T01:00:00Z'::timestamptz,'2026-11-30T01:00:00Z'::timestamptz,'MEDIUM','RESOLVED'),
    (4,'2026-11-28T00:00:00Z'::timestamptz,'2026-11-28T00:00:00Z'::timestamptz,'2026-11-28T00:00:00Z'::timestamptz,'LOW','FALSE_POSITIVE')),
  security_detection_state(count,persisted_count,category,bucket_start) AS (
    SELECT 0,0,'volume',CURRENT_TIMESTAMP WHERE FALSE)`;
  let selects = 0;
  const connect = mock.method(pool, 'connect', async () => ({
    release() {},
    async query(sql: string, args: unknown[]) {
      if (!/^(SELECT|WITH) /.test(sql)) return { rows: [] };
      selects++;
      return database.query(relations + (sql.startsWith('WITH ') ? ', ' + sql.slice(5) : ' ' + sql), args);
    },
  }));
  try {
    const now = new Date('2026-12-01T00:00:00Z');
    const filters = (query: string) => monitoringAlertFilters(new URLSearchParams(query), now);
    const custom = monitoringFilters(new URLSearchParams({
      from: '2026-11-30T07:00:00+07:00', to: '2026-11-30T07:01:00+07:00',
    }), now);
    check('Custom bounds are normalized to UTC', ['2026-11-30T00:00:00.000Z','2026-11-30T00:01:00.000Z'], [custom.from, custom.to]);
    const overview = await monitoringOverview(monitoringFilters(new URLSearchParams(), now));
    check('Overview uses a single read', 1, selects);
    check('Events use a half-open interval and count rows', 2, overview.counts.events);
    check('Severity order is stable', ['LOW','MEDIUM','HIGH','CRITICAL'], overview.eventDistribution.map(d=>d.severity));
    check('Event severity totals include zero counts', [1,0,1,0], overview.eventDistribution.map(d=>d.count));
    check('Alert severity totals use detected_at and include zero counts', [0,2,0,0], overview.distribution.map(d=>d.count));
    const open = await securityAlerts(filters('period=all&scope=open&limit=1'));
    check('Open alerts are paginated', [2], open.items.map(a=>a.id));
    assert.ok(open.nextCursor);
    const older = await securityAlerts(filters('period=all&scope=open&cursor='+encodeURIComponent(open.nextCursor)));
    check('Old open alert survives the Overview window', [1], older.items.map(a=>a.id));
    check('Explicit Alert time filter', [2], (await securityAlerts(filters('period=24h&scope=open'))).items.map(a=>a.id));
    check('All alerts include both closed statuses', [3,2,4,1], (await securityAlerts(filters('period=all'))).items.map(a=>a.id));
    check('Individual closed status filter', [4], (await securityAlerts(filters('period=all&status=FALSE_POSITIVE'))).items.map(a=>a.id));
    assert.throws(()=>monitoringFilters(new URLSearchParams('period=all'),now), {status:422});
    assert.throws(()=>filters('period=all&from=2026-11-30T00:00:00Z'), {status:422});
    assert.throws(()=>filters('from=2026-12-02T00:00:00Z'), {status:422});
  } finally {
    connect.mock.restore();
    await database.close();
  }
} finally {
  const result={suite:'Security monitoring unit',environment:'Pure functions and read-only SQL with PGlite VALUES; no network',timestamp:new Date().toISOString(),checks};
  if(process.env.MONITORING_EVIDENCE_DIR){await mkdir(process.env.MONITORING_EVIDENCE_DIR,{recursive:true});await writeFile(process.env.MONITORING_EVIDENCE_DIR+'/monitoring-unit.json',JSON.stringify(result,null,2));}
  console.log(JSON.stringify({suite:result.suite,passed:checks.filter(c=>c.status==='PASS').length,failed:checks.filter(c=>c.status==='FAIL').length}));
}
