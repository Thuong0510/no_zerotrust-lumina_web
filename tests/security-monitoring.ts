// Runs through the disposable PGlite harness. No .env/cloud/SMTP access.
import assert from 'node:assert/strict';
import {mkdir,writeFile,readFile} from 'node:fs/promises';
import {createHmac,randomUUID} from 'node:crypto';
import {Pool} from 'pg';
import {openAlertStatuses} from '../shared/securityMonitoring';
if(!process.env.TEST_DATABASE_URL||new URL(process.env.TEST_DATABASE_URL).hostname!=='127.0.0.1'||new URL(process.env.TEST_DATABASE_URL).pathname!=='/lumina_test')throw new Error('Disposable loopback database required');
Object.assign(process.env,{DEMO_MODE:'true',DEMO_PASSWORD:'Monitoring-Fixture!123',DATABASE_SCHEMA:'lumina',APP_ORIGIN:'http://localhost:3000',
  SECURITY_MONITORING_ENABLED:'true',SECURITY_CORRELATION_KEY:'test-correlation-key-not-a-real-secret-123',SECURITY_EVENTS_PER_MINUTE:'600',SECURITY_EVENTS_PER_SUBJECT_MINUTE:'60',
  SECURITY_AUTH_THRESHOLD:'5',SECURITY_AUTH_IP_THRESHOLD:'15',SECURITY_DENIAL_THRESHOLD:'5',SECURITY_ADMIN_THRESHOLD:'5',SECURITY_SIGNATURE_THRESHOLD:'3',SECURITY_RATE_THRESHOLD:'30',
  SECURITY_WINDOW_SECONDS:'300',SECURITY_COOLDOWN_SECONDS:'900',SECURITY_ALERT_EMAIL_ENABLED:'true',SECURITY_ALERT_EMAIL_TO:'admin@example.test'});
const {pool,monitoringPool,one,all,run,transaction}=await import('../backend/src/models/database');
const {migrate}=await import('../backend/src/models/migrate');
const {initialize}=await import('../backend/src/services/initializeService');
const {dispatch,createDispatcher}=await import('../backend/src/app');
const {default:vercelFunction}=await import('../api/index');
const {newSecurityContext,securityContext,observeSecurity,setSecurityActor}=await import('../backend/src/middleware/securityContext');
const {flushSecurityEvents}=await import('../backend/src/services/securityEventService');
const {deliverSecurityAlertEmails}=await import('../backend/src/services/securityAlertEmailService');
const checks:{id:string;expected:unknown;actual:unknown;status:string}[]=[];
function evidence(id:string,expected:unknown,actual:unknown){checks.push({id,expected,actual,status:'FAIL'});assert.deepEqual(actual,expected,id);checks.at(-1)!.status='PASS';}
type Session={cookie:string;csrf:string;user:{id:number;role:string}};
let sequence=1;
async function call(path:string,method='GET',body?:unknown,s?:Session,ip='198.51.100.'+(sequence++%200+1),headers:Record<string,string>={}) {
  const response=await dispatch(new Request('http://localhost:3000/api/'+path,{method,headers:{'Content-Type':'application/json',...(s?{Cookie:s.cookie,'X-CSRF-Token':s.csrf}:{}),...headers},...(body===undefined?{}:{body:JSON.stringify(body)})}),ip,'socket');
  const data=await response.json();return {response,data,id:response.headers.get('X-Request-ID')!};
}
async function login(name:string):Promise<Session>{const r=await call('auth/login','POST',{login:name,password:process.env.DEMO_PASSWORD});assert.equal(r.response.status,200);const cookie=r.response.headers.get('Set-Cookie')!.split(';')[0];const boot=await call('bootstrap','GET',undefined,{cookie,csrf:'',user:{id:0,role:''}});return {cookie,csrf:boot.data.user.csrf,user:boot.data.user};}
let roleSetup=false;
let completed=false;
let evaluation:Record<string,unknown>|undefined;
try {
  await migrate();await initialize();
  const before=(await one('SELECT COUNT(*) AS count FROM users')).count;await migrate();
  evidence('MIGRATION-PRESERVES-DATA',before,(await one('SELECT COUNT(*) AS count FROM users')).count);
  const admin=await login('admin'),employee=await login('employee01'),guest=await login('guest02');
  const failed=await call('auth/login','POST',{login:'guest02',password:'CANARY_BAD_PASSWORD!'});
  const authEvent=await one('SELECT * FROM security_events WHERE request_id=? AND event_type=?',failed.id,'AUTH_LOGIN_FAILED');
  evidence('TC-MON-01',{http:401,type:'AUTH_LOGIN_FAILED',actor:null,target:guest.user.id},{http:failed.response.status,type:authEvent?.event_type,actor:authEvent?.user_id,target:authEvent?.target_user_id});
  const denied=await call('roles','GET',undefined,employee);
  const denial=await one("SELECT * FROM security_events WHERE request_id=? AND event_type='AUTHORIZATION_DENIED'",denied.id);
  evidence('TC-MON-02',{http:403,user:employee.user.id,adminOnly:true},{http:denied.response.status,user:denial?.user_id,adminOnly:denial?.metadata.admin_only});
  checks.push({id:'TC-MON-03',expected:'Outside approved scope',actual:'Cloudflare/JWT integration excluded by user',status:'SKIPPED'});
  const target=await one("SELECT id FROM users WHERE username='guest01'");
  for(let i=0;i<5;i++)await call('auth/login','POST',{login:'guest01',password:'wrong-fixture-password'});
  const burst=await one("SELECT * FROM security_alerts WHERE rule_id='authentication_burst' AND subject_key=?",'user:'+target.id);
  evidence('TC-MON-04',{severity:'MEDIUM',count:5},{severity:burst?.severity,count:burst?.occurrence_count});
  for(let i=0;i<3;i++)await call('search?q='+encodeURIComponent('UNION SELECT fixture'), 'GET',undefined,employee);
  const high=await one("SELECT * FROM security_alerts WHERE rule_id='exploit_signals' AND subject_key=?",String(employee.user.id));
  evidence('TC-MON-05',{severity:'HIGH',count:3,critical:0},{severity:high?.severity,count:high?.occurrence_count,critical:(await one("SELECT COUNT(*) count FROM security_alerts WHERE severity='CRITICAL'")).count});
  const throughVercel=(path:string)=>vercelFunction.fetch(new Request('http://localhost:3000/api/'+path,{headers:{Cookie:admin.cookie}}));
  for(const [section,query] of [['overview','period=24h'],['events','period=24h'],['alerts','period=all&scope=open'],['rules','']]) {
    const route='security-monitoring/'+section;
    const selector='path='+encodeURIComponent(route);
    const queryWithSelector=[selector,query].filter(Boolean).join('&');
    for(const [format,path] of [['original',route+(query?'?'+query:'')],['original-with-capture',route+'?'+queryWithSelector],['rewrite-destination','index?'+queryWithSelector]]) {
      const response=await throughVercel(path);
      evidence(`VERCEL-MONITORING-${section}-${format}`,200,response.status);
      if(section==='alerts') {
        const {items}=await response.json();
        const open=items.every((row:{status:typeof openAlertStatuses[number]})=>openAlertStatuses.includes(row.status));
        evidence(`VERCEL-MONITORING-OPEN-ALERTS-${format}`,true,open&&items.some((row:{id:number})=>row.id===high.id));
      }
    }
  }
  for(const [path,status] of [
    ['security-monitoring/rules?path=security-monitoring/rules&unexpected=1',422],
    ['security-monitoring/rules?path=security-monitoring/events',422],
    ['security-monitoring/rules?path=security-monitoring/rules&path=security-monitoring/rules',422],
    ['index?path=security-monitoring/rules&path=security-monitoring/events',400],
    ['index?path=security-monitoring/events&period=24h&period=7d',422],
    ['index?path=security-monitoring/alerts&period=all&scope=invalid',422],
  ] as const) {
    evidence(`VERCEL-MONITORING-INVALID-${path}`,status,(await throughVercel(path)).status);
  }
  const overview=await call('security-monitoring/overview','GET',undefined,admin);
  evidence('TC-MON-06',{http:200,source:'backend',hasTimeline:true},{http:overview.response.status,source:overview.data.source,hasTimeline:Array.isArray(overview.data.timeline)});
  const noRole=await call('security-monitoring/events','GET',undefined,employee),guestRole=await call('security-monitoring/overview','GET',undefined,guest),anonymous=await call('security-monitoring/alerts');
  evidence('TC-MON-07',[403,403,401],[noRole.response.status,guestRole.response.status,anonymous.response.status]);
  const noCsrf=await call('security-monitoring/alerts/'+high.id,'PUT',{status:'ACKNOWLEDGED',revision:0,reason:'INVESTIGATING'},admin,undefined,{'X-CSRF-Token':'wrong'});
  evidence('CSRF-PROTECTION',403,noCsrf.response.status);
  const changed=await call('security-monitoring/alerts/'+high.id,'PUT',{status:'ACKNOWLEDGED',revision:0,reason:'INVESTIGATING'},admin);
  const history=await one('SELECT * FROM security_alert_history WHERE alert_id=? ORDER BY id DESC LIMIT 1',high.id);
  evidence('TC-MON-08',{http:200,status:'ACKNOWLEDGED',actor:admin.user.id,from:'NEW',to:'ACKNOWLEDGED'},{http:changed.response.status,status:changed.data.status,actor:history?.actor_id,from:history?.from_status,to:history?.to_status});
  const conflict=await call('security-monitoring/alerts/'+high.id,'PUT',{status:'RESOLVED',revision:0,reason:'CONFIRMED'},admin);
  evidence('OPTIMISTIC-CONCURRENCY',409,conflict.response.status);
  const wrongTransition=await call('security-monitoring/alerts/'+high.id,'PUT',{status:'FALSE_POSITIVE',revision:1,reason:'CONFIRMED'},admin);
  evidence('STATUS-REASON-VALIDATION',422,wrongTransition.response.status);
  const logs=JSON.stringify(await all('SELECT * FROM security_events'))+JSON.stringify(await all('SELECT * FROM security_alerts'));
  evidence('TC-MON-09',false,['CANARY_BAD_PASSWORD!',process.env.DEMO_PASSWORD!,admin.cookie,admin.csrf,'UNION SELECT fixture'].some(secret=>logs.includes(secret)));
  const nowOverview=await call('security-monitoring/overview','GET',undefined,admin);
  const exact=await one(`SELECT COUNT(*) AS events,COUNT(DISTINCT request_id) FILTER(WHERE result='BLOCKED') AS blocked,
    COUNT(DISTINCT request_id) FILTER(WHERE event_type IN ('AUTHORIZATION_DENIED','UNAUTHENTICATED_ACCESS')) AS unauthorized FROM security_events WHERE occurred_at>=? AND occurred_at<?`,nowOverview.data.from,nowOverview.data.to);
  evidence('TC-MON-10',{events:exact.events,blocked:exact.blocked,unauthorized:exact.unauthorized,timeline:exact.events},{events:nowOverview.data.counts.events,blocked:nowOverview.data.counts.blocked,unauthorized:nowOverview.data.counts.unauthorized,timeline:nowOverview.data.timeline.reduce((sum:number,p:{count:number})=>sum+p.count,0)});
  for(let i=0;i<8;i++)await call('roles','GET',undefined,employee);
  const alertsBefore=(await one("SELECT COUNT(*) count FROM security_alerts WHERE rule_id='employee_admin_probe' AND subject_key=?",String(employee.user.id))).count;
  const parallel=await Promise.all(Array.from({length:8},()=>call('roles','GET',undefined,employee)));
  const alertsAfter=(await one("SELECT COUNT(*) count FROM security_alerts WHERE rule_id='employee_admin_probe' AND subject_key=?",String(employee.user.id))).count;
  process.env.SECURITY_EVENTS_PER_SUBJECT_MINUTE='2';
  await Promise.all(Array.from({length:6},()=>call('users','GET',undefined,undefined,'203.0.113.200')));
  process.env.SECURITY_EVENTS_PER_SUBJECT_MINUTE='60';
  const volume=await one("SELECT SUM(count-persisted_count) suppressed FROM security_detection_state WHERE category='volume'");
  evidence('TC-MON-11',{before:1,after:1,allBlocked:true,suppressed:true},{before:alertsBefore,after:alertsAfter,allBlocked:parallel.every(r=>r.response.status===403),suppressed:volume.suppressed>=4});
  checks.push({id:'TC-MON-12',expected:'Outside approved scope',actual:'No Edge events ingested or fabricated; Cloudflare excluded by user',status:'SKIPPED'});
  // Even a client supplied Edge header cannot create a Cloudflare event source.
  await call('bootstrap','GET',undefined,undefined,undefined,{'Cf-Access-Jwt-Assertion':'CANARY_FAKE_JWT','CF-Connecting-IP':'1.2.3.4','X-Lumina-Client-IP':'1.2.3.4'});
  evidence('SOURCE-PROVENANCE',0,(await one("SELECT COUNT(*) count FROM security_events WHERE event_source<>'backend' OR source_ip='1.2.3.4'::inet")).count);
  const noCookie=await call('bootstrap');evidence('ANONYMOUS-BOOTSTRAP-NO-ATTACK',0,(await one('SELECT COUNT(*) count FROM security_events WHERE request_id=?',noCookie.id)).count);
  const probe=await call('search?q=normal','GET',undefined,employee);evidence('PERMISSION-PROBES-SILENT',0,(await one('SELECT COUNT(*) count FROM security_events WHERE request_id=?',probe.id)).count);
  const missing=await call('my-orders/2147483646','GET',undefined,guest);
  evidence('OWNERSHIP-404-AMBIGUITY',{http:404,reason:'NOT_FOUND_OR_NOT_OWNED',unauthorized:0},{http:missing.response.status,reason:(await one('SELECT reason_code FROM security_events WHERE request_id=?',missing.id))?.reason_code,unauthorized:(await one("SELECT COUNT(*) count FROM security_events WHERE request_id=? AND event_type='AUTHORIZATION_DENIED'",missing.id)).count});
  const page=await call('security-monitoring/events?limit=2','GET',undefined,admin);
  const next=await call('security-monitoring/events?limit=2&cursor='+page.data.nextCursor,'GET',undefined,admin);
  evidence('CURSOR-PAGINATION',{size:2,nextSize:2,overlap:false},{size:page.data.items.length,nextSize:next.data.items.length,overlap:next.data.items.some((r:{event_id:string})=>page.data.items.some((p:{event_id:string})=>p.event_id===r.event_id))});
  for(const query of ['limit=101','user=NaN','cursor=bad','period=365d','period=7d&period=24h','from=2020-01-01T00:00:00Z&to=2026-11-30T00:00:00Z'])
    assert.equal((await call('security-monitoring/events?'+query,'GET',undefined,admin)).response.status,422,query);
  evidence('BOUNDED-QUERY-VALIDATION','All six invalid filters rejected','All six invalid filters rejected');
  // A failed mutation must not discard its refusal event, nor claim a committed success.
  const rollback=createDispatcher({handler:async()=>{await run("INSERT INTO categories(name) VALUES('MONITORING_ROLLBACK_PROBE')");observeSecurity({type:'AUTHORIZATION_DENIED',reason:'TEST_DENIAL',result:'BLOCKED'});observeSecurity({type:'PRIVILEGED_CHANGE',reason:'CHANGE_ROLE',result:'SUCCESS',committedOnly:true,metadata:{admin_only:true}});return new Response('{}',{status:403});}});
  const rolled=await rollback(new Request('http://localhost:3000/api/categories',{method:'POST'}),'203.0.113.50','socket');
  const rollbackId=rolled.headers.get('X-Request-ID');
  evidence('ROLLBACK-INDEPENDENCE',{mutation:0,denial:1,success:0},{mutation:(await one("SELECT COUNT(*) count FROM categories WHERE name='MONITORING_ROLLBACK_PROBE'")).count,denial:(await one("SELECT COUNT(*) count FROM security_events WHERE request_id=? AND event_type='AUTHORIZATION_DENIED'",rollbackId)).count,success:(await one("SELECT COUNT(*) count FROM security_events WHERE request_id=? AND result='SUCCESS'",rollbackId)).count});
  // Fault injection is isolated test evidence, never presented as a real incident.
  const fault=newSecurityContext(new Request('http://localhost:3000/api/roles',{method:'PUT'}),'203.0.113.51','socket');
  securityContext.run(fault,()=>{setSecurityActor(employee.user);observeSecurity({type:'PRIVILEGED_CHANGE',reason:'CHANGE_PERMISSION',result:'SUCCESS',committedOnly:true,metadata:{admin_only:true}});});
  await flushSecurityEvents(fault,200);
  evidence('CRITICAL-REQUIRES-INVARIANT','CRITICAL',(await one("SELECT severity FROM security_alerts WHERE rule_id='privilege_invariant'"))?.severity);
  const expiredHash='e'.repeat(64),{digest}=await import('../backend/src/middleware/security');
  await run('INSERT INTO sessions(token_hash,user_id,csrf,expires_at) VALUES(?,?,?,?)',await digest(expiredHash),guest.user.id,'test',Date.now()-1000);
  const expired=await call('users','GET',undefined,undefined,undefined,{Cookie:'lumina_session='+expiredHash});
  evidence('SESSION-EXPIRY','SESSION_EXPIRED',(await one("SELECT event_type FROM security_events WHERE request_id=? AND event_type='SESSION_EXPIRED'",expired.id))?.event_type);
  const targetFilter=await call('security-monitoring/events?type=AUTH_LOGIN_FAILED&user='+guest.user.id,'GET',undefined,admin);
  evidence('TARGET-USER-FILTER',true,targetFilter.data.items.some((row:{target_user_id:number})=>row.target_user_id===guest.user.id));
  // Simulate an expired cooldown using fixture-only owner privileges.
  await run("UPDATE security_alerts SET detected_at=now()-interval '1 hour' WHERE id=?",high.id);
  await call('search?q='+encodeURIComponent('UNION SELECT fixture'),'GET',undefined,employee);
  evidence('COOLDOWN-EXPIRY',2,(await one("SELECT COUNT(*) count FROM security_alerts WHERE rule_id='exploit_signals' AND subject_key=?",String(employee.user.id))).count);
  // Request completion order can differ from observation time; last_seen must never go backwards.
  const previous=await one("SELECT MAX(last_seen_at) value FROM security_detection_state WHERE category='rule' AND subject_key=?",'authorization_burst:1:user:'+guest.user.id);
  const times=Array.from({length:6},(_,i)=>new Date(Date.now()-1000-i*10).toISOString());
  for(const time of times){
    const reordered=newSecurityContext(new Request('http://localhost:3000/api/roles'),'203.0.113.80','socket');
    securityContext.run(reordered,()=>{setSecurityActor(guest.user);observeSecurity({type:'AUTHORIZATION_DENIED',reason:'REORDERED_FIXTURE',result:'BLOCKED'});});
    reordered.observations[0].event.occurred_at=time;await flushSecurityEvents(reordered,403);
  }
  const latest=await one("SELECT last_seen_at FROM security_alerts WHERE rule_id='authorization_burst' AND subject_key=? ORDER BY id DESC LIMIT 1",String(guest.user.id));
  evidence('OUT-OF-ORDER-OBSERVATIONS',Math.max(...times.map(t=>Date.parse(t)),previous.value?new Date(previous.value).getTime():0),new Date(latest.last_seen_at).getTime());
  // Fault injection: telemetry connection failure must not alter enforcement.
  // PGlite Socket serializes transactions; it cannot validate real PostgreSQL lock timing.
  const connect=monitoringPool.connect;const captured:unknown[][]=[];const oldError=console.error;
  try {
    monitoringPool.connect=(async()=>{throw new Error('Fixture telemetry connection unavailable');}) as typeof monitoringPool.connect;
    console.error=(...args:unknown[])=>{captured.push(args);};
    const start=Date.now();const refused=await call('roles','GET',undefined,employee);const elapsed=Date.now()-start;
    evidence('MONITORING-FAILURE-PRESERVES-ENFORCEMENT',{status:403,bounded:true,fallback:true},{status:refused.response.status,bounded:elapsed<3500,fallback:captured.some(args=>args[0]==='SECURITY_MONITORING_WRITE_FAILED')});
    evidence('FALLBACK-REDACTION',false,JSON.stringify(captured).includes('CANARY_BAD_PASSWORD!')||JSON.stringify(captured).includes(employee.cookie));
  } finally {console.error=oldError;monitoringPool.connect=connect;}
  const beforeMail=(await one('SELECT COUNT(*) count FROM security_email_outbox')).count;
  let deliveries=0;await Promise.all([deliverSecurityAlertEmails(async()=>{deliveries++;},20),deliverSecurityAlertEmails(async()=>{deliveries++;},20)]);
  await deliverSecurityAlertEmails(async()=>{deliveries++;},20);
  evidence('EMAIL-DEDUP-AND-CLAIM',beforeMail,deliveries);
  await run("INSERT INTO security_email_outbox(alert_id) SELECT id FROM security_alerts WHERE severity='MEDIUM' LIMIT 1 ON CONFLICT DO NOTHING");
  await deliverSecurityAlertEmails(async()=>{throw new Error('Simulated uncertain SMTP delivery');});
  const unknown=(await one("SELECT COUNT(*) count FROM security_email_outbox WHERE status='UNKNOWN'")).count;
  await deliverSecurityAlertEmails(async()=>{throw new Error('Must not resend');});
  evidence('EMAIL-UNCERTAIN-NOT-RESENT',1,unknown);
  process.env.SECURITY_ALERT_EMAIL_ENABLED='false';
  const chrome = 'Mozilla/5.0 (Windows NT 10.0) Chrome/131.0 Safari/537.36';
  const firefox = 'Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0';
  const countReplayAlerts = async () => (await one("SELECT COUNT(*) count FROM security_alerts WHERE rule_id='session_context_change'")).count;
  const sample = (ip: string, ua: string) => call('bootstrap','GET',undefined,guest,ip,{'User-Agent':ua});
  await sample('192.0.2.10',chrome);
  await sample('192.0.2.10',chrome);
  await sample('192.0.2.11',chrome.replace('131.0','132.0'));
  evidence('AT09-SAME-CONTEXT',0,await countReplayAlerts());
  const contextEvent = (requestId:string) => one("SELECT reason_code,severity FROM security_events WHERE request_id=? AND event_type='SESSION_CONTEXT_ANOMALY'",requestId);
  const networkOnly = await sample('198.51.100.10',chrome);
  const clientOnly = await sample('198.51.100.11',firefox);
  const medium = await one("SELECT id,status,occurrence_count FROM security_alerts WHERE rule_id='session_context_change' AND severity='MEDIUM'");
  evidence('AT09-SINGLE-SIGNAL',[
    {reason_code:'NETWORK_CHANGED',severity:'MEDIUM'}, {reason_code:'CLIENT_CHANGED',severity:'MEDIUM'}, 'NEW',2,1,
  ],[await contextEvent(networkOnly.id),await contextEvent(clientOnly.id),medium?.status,medium?.occurrence_count,await countReplayAlerts()]);
  const localVercel = await vercelFunction.fetch(new Request('http://localhost:3000/api/bootstrap',{headers:{
    Cookie:guest.cookie, 'User-Agent':chrome, 'X-Real-IP':'203.0.113.20', 'X-Forwarded-For':'203.0.113.20',
  }}));
  evidence('AT09-UNTRUSTED-IP',[200,1,null],[localVercel.status,(await one('SELECT COUNT(*) count FROM security_session_contexts')).count,
    await contextEvent(localVercel.headers.get('X-Request-ID')!)]);

  for (const [cookieToken, eventType] of [['d'.repeat(64), 'SESSION_INVALID'], [expiredHash, 'SESSION_EXPIRED']]) {
    const rejected = await call('users','GET',undefined,undefined,'203.0.113.40', {
      Cookie:'lumina_session='+cookieToken, 'User-Agent':chrome,
    });
    evidence('AT09-'+eventType,[401,eventType,null],[rejected.response.status,
      (await one('SELECT event_type FROM security_events WHERE request_id=? AND event_type=?',rejected.id,eventType))?.event_type,
      await contextEvent(rejected.id)]);
  }

  const token = guest.cookie.split('=')[1];
  const correlation = createHmac('sha256',process.env.SECURITY_CORRELATION_KEY!).update('lumina:session-context:v1:').update(token).digest('hex');
  const baseline = await one('SELECT correlation_key FROM security_session_contexts');
  evidence('AT09-HMAC-BASELINE',true,baseline?.correlation_key === correlation);
  await run("UPDATE security_session_contexts SET observed_at=now()-interval '301 seconds'");
  const outsideWindow = await sample('203.0.113.10',chrome);
  evidence('AT09-OUTSIDE-WINDOW',null,await contextEvent(outsideWindow.id));
  const suspicious = await sample('2001:db8:1::10',firefox);
  const alert = await one("SELECT * FROM security_alerts WHERE rule_id='session_context_change' AND severity='HIGH'");
  const detail = await call('security-monitoring/alerts/'+alert?.id,'GET',undefined,admin);
  const list = await call('security-monitoring/alerts?period=all&scope=open','GET',undefined,admin);
  const auditTrail = await call('security-monitoring/history/'+alert?.id,'GET',undefined,admin);
  const anomaly = detail.data.evidence;
  evidence('AT09-CONTEXT-CHANGE',{
    http:200, severity:'HIGH', status:'NEW', subject:String(guest.user.id), user:guest.user.id,
    type:'SESSION_CONTEXT_ANOMALY', reason:'NETWORK_AND_CLIENT_CHANGED', request:suspicious.id,
    hasTimestamp:true, listed:true, history:'RULE_TRIGGERED', historyRequest:suspicious.id,
  },{
    http:suspicious.response.status, severity:alert?.severity, status:alert?.status, subject:alert?.subject_key,
    user:anomaly?.user_id, type:anomaly?.event_type, reason:anomaly?.reason_code, request:anomaly?.request_id,
    hasTimestamp:Number.isFinite(Date.parse(anomaly?.occurred_at)), listed:list.data.items.some((item:{id:number})=>item.id===alert?.id),
    history:auditTrail.data.items[0]?.reason_code, historyRequest:auditTrail.data.items[0]?.request_id,
  });
  const notification = await one('SELECT audience,message FROM notifications WHERE title LIKE ?', '%#'+alert.id);
  evidence('AT09-ADMIN-NOTIFICATION',['Admin',true,null],[notification?.audience,
    notification?.message.includes('session_context_change'),await one('SELECT 1 FROM security_email_outbox WHERE alert_id=?',alert.id)]);
  const repeatHigh = await sample('203.0.113.10',chrome);
  evidence('AT09-COOLDOWN-AND-NOTIFICATIONS',[2,2,2,true,'HIGH'],[
    await countReplayAlerts(),
    (await one('SELECT occurrence_count FROM security_alerts WHERE id=?',alert.id)).occurrence_count,
    (await one("SELECT COUNT(*) count FROM notifications WHERE audience='Admin' AND (title LIKE ? OR title LIKE ?)",'%#'+medium.id,'%#'+alert.id)).count,
    list.data.items.some((item:{id:number})=>item.id===medium.id),
    (await contextEvent(repeatHigh.id))?.severity,
  ]);
  const telemetry = JSON.stringify([detail.data,auditTrail.data,list.data,notification,await all('SELECT * FROM security_session_contexts')]);
  const exported = JSON.stringify([detail.data,auditTrail.data,list.data,notification]);
  evidence('AT09-REDACTION',false,[token,guest.csrf,await digest(token),chrome,firefox].some(secret=>telemetry.includes(secret)) || exported.includes(correlation));
  // Successful requests replace the baseline even when only one signal changed.
  // A denied request with both signals changed must never replace it.
  const diagnosticSession = await login('guest02');
  const originalInfo = console.info;
  const correlationKey = process.env.SECURITY_CORRELATION_KEY!;
  const decisions: unknown[][] = [];
  process.env.SECURITY_SESSION_CONTEXT_DIAGNOSTICS = 'true';
  console.info = (...args: unknown[]) => { decisions.push(args); };
  try {
    const diagnosticCall = (route: string, ip: string, ua: string) =>
      call(route, 'GET', undefined, diagnosticSession, ip, {'User-Agent':ua});
    const first = await diagnosticCall('bootstrap', '192.0.2.10', chrome);
    const intervening = await diagnosticCall('bootstrap', '198.51.100.10', chrome);
    const last = await diagnosticCall('bootstrap', '198.51.100.10', firefox);
    const deniedInventory = await diagnosticCall('inventory', '203.0.113.10', chrome);
    const afterDenied = await diagnosticCall('bootstrap', '198.51.100.10', firefox);
    const genericClient = await diagnosticCall('bootstrap', '203.0.113.10', 'python-requests/test');
    const python = await diagnosticCall('bootstrap', '198.51.100.10', 'python-requests/2.32.5');
    const pythonVersion = await diagnosticCall('bootstrap', '198.51.100.10', 'python-requests/2.33.0');
    process.env.SECURITY_CORRELATION_KEY = '';
    const missingKey = await diagnosticCall('bootstrap', '203.0.113.10', chrome);
    process.env.SECURITY_MONITORING_ENABLED = 'false';
    const disabled = await diagnosticCall('bootstrap', '203.0.113.10', chrome);
    evidence('AT09-DIAGNOSTIC-INTERLEAVING', [
      [first.id, 200, 'BASELINE_CREATED'],
      [intervening.id, 200, 'ANOMALY_PERSISTED'],
      [last.id, 200, 'ANOMALY_PERSISTED'],
      [deniedInventory.id, 403, 'INELIGIBLE_HTTP_STATUS'],
      [afterDenied.id, 200, 'CONTEXT_UNCHANGED'],
      [genericClient.id, 200, 'UNRECOGNIZED_CLIENT'],
      [python.id, 200, 'ANOMALY_PERSISTED'],
      [pythonVersion.id, 200, 'CONTEXT_UNCHANGED'],
      [missingKey.id, 200, 'MISSING_CORRELATION_KEY'],
      [disabled.id, 200, 'MONITORING_DISABLED'],
    ].map(([requestId, status, decision])=>['SECURITY_SESSION_CONTEXT_DECISION',{requestId,status,ipSource:'socket',decision}]), decisions);
    evidence('AT09-PYTHON-REQUESTS',[{reason_code:'CLIENT_CHANGED',severity:'MEDIUM'},null,2],
      [await contextEvent(python.id),await contextEvent(pythonVersion.id),await countReplayAlerts()]);
  } finally {
    console.info = originalInfo;
    process.env.SECURITY_CORRELATION_KEY = correlationKey;
    process.env.SECURITY_MONITORING_ENABLED = 'true';
    delete process.env.SECURITY_SESSION_CONTEXT_DIAGNOSTICS;
  }
  evaluation={
    dataset:'Synthetic local fixtures and explicitly injected privilege invariant; not production attack measurements',
    eventsRecorded:(await one('SELECT COUNT(*) count FROM security_events')).count,
    alertsByRule:await all('SELECT rule_id,severity,COUNT(*)::int AS count FROM security_alerts GROUP BY rule_id,severity ORDER BY rule_id'),
    volume:await one("SELECT SUM(count) AS observed,SUM(persisted_count) AS persisted,SUM(count-persisted_count) AS suppressed FROM security_detection_state WHERE category='volume'"),
    timing:await one(`SELECT ROUND(AVG(GREATEST(0,EXTRACT(EPOCH FROM detected_at-first_seen_at)*1000))) AS average_first_signal_to_detection_ms,
      ROUND(MAX(GREATEST(0,EXTRACT(EPOCH FROM detected_at-first_seen_at)*1000))) AS maximum_first_signal_to_detection_ms
      FROM security_alerts WHERE detected_at>=first_seen_at`),
    timingNote:'Excludes the fixture whose detected_at was deliberately aged to test cooldown expiry; starts at first correlated signal, not threshold crossing.',
    detectionRate:null,falsePositiveRate:null,realAttackAttempts:null,
    limitation:'No representative labeled attack/benign dataset. Test pass rate is not detection rate. No Zero Trust comparison in approved scope.',
  };
  // Counters and alert history survive setup being rerun; enforce DB privileges in the real runtime role.
  process.env.INIT_RUNTIME_PASSWORD='Test-runtime-password-only-123';
  await import('../backend/scripts/runtime-role');roleSetup=true;
  const adminPool=new Pool({connectionString:process.env.TEST_DATABASE_URL,max:1});
  try {
    const client=await adminPool.connect();
    try{
      await client.query('SET ROLE lumina_app');
      assert.ok((await client.query('SELECT event_id FROM lumina.security_events LIMIT 1')).rowCount);
      for(const sql of ['UPDATE lumina.security_events SET severity=\'CRITICAL\'','DELETE FROM lumina.security_events','DELETE FROM lumina.security_alert_history','DELETE FROM lumina.security_alerts','UPDATE lumina.security_alerts SET severity=\'CRITICAL\'','DELETE FROM lumina.security_detection_state'])
        await assert.rejects(()=>client.query(sql),{code:'42501'});
      const source=authEvent;
      const {event_id:_,request_id:__,...copy}=source;
      const columns=['event_id','request_id',...Object.keys(copy)];
      await client.query(`INSERT INTO lumina.security_events(${columns.join(',')}) VALUES(${columns.map((_,i)=>'$'+(i+1)).join(',')})`,[randomUUID(),randomUUID(),...Object.keys(copy).map(k=>k==='metadata'?JSON.stringify(copy[k]):copy[k])]);
      evidence('RUNTIME-APPEND-ONLY','Read/insert allowed; six tampering operations rejected','Read/insert allowed; six tampering operations rejected');
      await client.query('RESET ROLE');
      await client.query(await readFile('database/security-retention.sql','utf8'));
      evidence('RETENTION-SQL','Executed on disposable DB only','Executed on disposable DB only');
    }finally{client.release();}
  }finally{await adminPool.end();}
  completed=true;
}finally{
  if(!roleSetup)await pool.end();
  const result={suite:'Security monitoring integration',timestamp:new Date().toISOString(),environment:'Disposable PGlite; synthetic fixtures/fault injection; no .env/cloud/real SMTP',completed,checks,evaluation};
  if(process.env.MONITORING_EVIDENCE_DIR){await mkdir(process.env.MONITORING_EVIDENCE_DIR,{recursive:true});await writeFile(process.env.MONITORING_EVIDENCE_DIR+'/monitoring-integration.json',JSON.stringify(result,null,2));}
  console.log(JSON.stringify({suite:result.suite,passed:checks.filter(c=>c.status==='PASS').length,failed:checks.filter(c=>c.status==='FAIL').length+Number(!completed),skipped:checks.filter(c=>c.status==='SKIPPED').length}));
}
