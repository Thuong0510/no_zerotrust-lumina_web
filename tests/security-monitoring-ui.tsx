import assert from 'node:assert/strict';
import React,{act} from 'react';
import {JSDOM} from 'jsdom';
import {mkdir,writeFile} from 'node:fs/promises';
import type {SecurityEvent,SecurityAlert,MonitoringOverview} from '../shared/securityMonitoring';

const dom=new JSDOM('<div id="root"></div>',{url:'http://localhost:5173/#security-monitoring',pretendToBeVisual:true});
Object.assign(globalThis,{window:dom.window,document:dom.window.document,HTMLElement:dom.window.HTMLElement,IS_REACT_ACT_ENVIRONMENT:true,
  ResizeObserver:class{observe(){}unobserve(){}disconnect(){}}});
const {createRoot}=await import('react-dom/client');
const {default:SecurityMonitoringPage}=await import('../frontend/src/components/lumina/security-monitoring');
const {default:App}=await import('../frontend/src/App');
const checks:{id:string;expected:unknown;actual:unknown;status:string}[]=[];
function evidence(id:string,expected:unknown,actual:unknown){checks.push({id,expected,actual,status:'FAIL'});assert.deepEqual(actual,expected,id);checks.at(-1)!.status='PASS';}
const event:SecurityEvent={event_id:'00000000-0000-4000-8000-000000000001',occurred_at:'2026-11-30T01:00:00.000Z',event_type:'AUTH_LOGIN_FAILED',severity:'LOW',user_id:null,user_role:null,target_user_id:23,source_ip:'198.51.100.1',ip_source:'socket',ip_confidence:'PEER',http_method:'POST',endpoint_template:'/api/auth/login',http_status:401,request_id:'00000000-0000-4000-8000-000000000002',event_source:'backend',enforcement_layer:'BACKEND',action:'AUTH_LOGIN_FAILED',result:'FAILURE',reason_code:'INVALID_CREDENTIALS',risk_score:10,metadata:{},schema_version:1};
let alert:SecurityAlert={id:1,rule_id:'authentication_burst',rule_version:1,severity:'MEDIUM',status:'NEW',subject_kind:'target',subject_key:'user:23',first_seen_at:event.occurred_at,last_seen_at:event.occurred_at,detected_at:event.occurred_at,occurrence_count:5,first_event_id:event.event_id,last_event_id:event.event_id,explanation:'Fixture: nhiều lần xác thực thất bại',threshold:5,window_seconds:300,revision:0};
const overview:MonitoringOverview={from:'2026-11-29T01:00:00Z',to:'2026-11-30T01:00:00Z',asOf:event.occurred_at,source:'backend',counts:{events:12,alerts:1,blocked:3,failedAuthentication:5,unauthorized:2,highCritical:0,newAlerts:1},volume:{observed:14,persisted:12,suppressed:2},timeline:[{time:event.occurred_at,count:12}],distribution:[{severity:'MEDIUM',count:1}],eventDistribution:[{severity:'LOW',count:12}],suspiciousUsers:[{user_id:23,count:2}],suspiciousEndpoints:[{endpoint:'/api/roles',count:2}]};
const requests:{path:string;method:string;body:unknown;signal?:AbortSignal}[]=[];
const deferredOverview: ((response: Response) => void)[] = [];
let deferOverview=false,failOverview=false,holdOverview=false,historyCalls=0,expired=false;
let visibility:'hidden'|'visible'='visible';
Object.defineProperty(document,'visibilityState',{get:()=>visibility,configurable:true});
const json=(body:unknown,status=200,headers?:Record<string,string>)=>new Response(JSON.stringify(body),{status,headers});
globalThis.fetch=async(url,init)=>{
  const path=String(url).replace('/api/',''),method=init?.method||'GET',body=init?.body?JSON.parse(String(init.body)):undefined;
  requests.push({path,method,body,signal:init?.signal as AbortSignal});
  if(path==='bootstrap')return json({user:{id:1,name:'Monitoring Admin',username:'admin',role:'Admin',permissions:[],csrf:'test'},demo:false});
  if(path==='notifications')return json([]);
  if(path.startsWith('security-monitoring/overview')) {
    if(deferOverview)return new Promise<Response>(resolve=>deferredOverview.push(resolve));
    if(holdOverview)return new Promise<Response>((_,reject)=>init?.signal?.addEventListener('abort',()=>reject(new DOMException('Aborted','AbortError')),{once:true}));
    if(failOverview)return json({error:'Fixture polling unavailable'},503);
    return json(overview);
  }
  if(path.startsWith('security-monitoring/events'))return json({items:[path.includes('cursor=')?{...event,event_id:'00000000-0000-4000-8000-000000000003',reason_code:'SECOND_PAGE'}:event],nextCursor:path.includes('cursor=')?null:'fixture-cursor',asOf:event.occurred_at});
  if(path.startsWith('security-monitoring/history/')){historyCalls++;return json({items:[{id:1,changed_at:event.occurred_at,actor_id:1,from_status:'NEW',to_status:alert.status,reason_code:alert.revision?'INVESTIGATING':'RULE_TRIGGERED'}],nextCursor:null,asOf:event.occurred_at});}
  if(path==='security-monitoring/alerts/1') {
    if(method==='PUT'){alert={...alert,status:body.status,revision:alert.revision+1};return json(alert);}
    return json({alert,evidence:event});
  }
  if(path.startsWith('security-monitoring/alerts'))return json({items:[alert],nextCursor:null,asOf:event.occurred_at});
  if(path==='security-monitoring/rules')return json({rules:[]});
  throw new Error('Unexpected fixture path '+path);
};
let root=createRoot(document.getElementById('root')!);
const tick=()=>new Promise(resolve=>setTimeout(resolve,0));
async function flush(action:()=>void){await act(async()=>{action();await tick();await tick();});}
async function click(text:string,scope:ParentNode=document){const button=[...scope.querySelectorAll<HTMLButtonElement>('button')].find(b=>b.textContent===text);assert.ok(button,text);await flush(()=>button.click());}
async function change(selector:string,value:string){const input=document.querySelector<HTMLInputElement|HTMLSelectElement>(selector)!;assert.ok(input,selector);const proto=input.tagName==='SELECT'?dom.window.HTMLSelectElement.prototype:dom.window.HTMLInputElement.prototype;await flush(()=>{Object.getOwnPropertyDescriptor(proto,'value')!.set!.call(input,value);input.dispatchEvent(new dom.window.Event(input.tagName==='SELECT'?'change':'input',{bubbles:true}));});}
const timers=new Map<number,{fn:()=>void;delay:number}>();
const originalTimeout=globalThis.setTimeout,originalClear=globalThis.clearTimeout;let timerId=100000;
// Control only long polling timers. React/jsdom zero-delay work keeps real timers.
globalThis.setTimeout=((fn:(...args:unknown[])=>void,delay?:number,...args:unknown[])=>{
  if(delay!==undefined&&(delay>=30000||delay>=9000&&delay<=10000)){const id=++timerId;timers.set(id,{fn:()=>fn(...args),delay});return id;}
  return originalTimeout(fn,delay,...args);
}) as typeof setTimeout;
globalThis.clearTimeout=((id:ReturnType<typeof setTimeout>)=>{timers.delete(Number(id));return originalClear(id);}) as typeof clearTimeout;
let completed=false;
try {
  await flush(()=>root.render(<React.StrictMode><SecurityMonitoringPage user={{role:'Admin'}} onSessionExpired={()=>{expired=true;}}/></React.StrictMode>));
  evidence('TC-MON-06-UI',true,document.body.textContent!.includes('Security Monitoring')&&document.body.textContent!.includes('Security events đã lưu')&&document.body.textContent!.includes('AUTH_LOGIN_FAILED'));
  evidence('TC-MON-10-UI',{events:'12',alerts:'1'},{events:document.querySelectorAll('.metric>strong')[0]?.textContent,alerts:document.querySelectorAll('.metric>strong')[1]?.textContent});
  evidence('SAFE-INITIAL-POLLING',true,[...timers.values()].filter(t=>t.delay>=9000&&t.delay<=10000).length===3);
  evidence('DEFAULT-OPEN-ALL-TIME',true,requests.some(r=>r.path.includes('alerts?period=all&scope=open')));
  const sectionFor=(title:string)=>[...document.querySelectorAll('h3')].find(h=>h.textContent===title)?.closest('section');
  evidence('EVENT-SEVERITIES',true,sectionFor('Phân bố mức độ sự kiện bảo mật')!.textContent!.includes('LOW 12 · MEDIUM 0 · HIGH 0 · CRITICAL 0'));
  evidence('ALERT-SEVERITIES',true,sectionFor('Phân bố mức độ cảnh báo')!.textContent!.includes('LOW 0 · MEDIUM 1 · HIGH 0 · CRITICAL 0'));
  const beforePeriod=requests.length;
  await change('select[aria-label="Khoảng thời gian"]','7d');
  evidence('OVERVIEW-AND-EVENT-TIME', ['overview?period=7d','events?period=7d'],requests.slice(beforePeriod).map(r=>r.path.split('/').at(-1)));
  const beforeAlertPeriod=requests.length;
  await change('select[aria-label="Khoảng thời gian cảnh báo"]','30d');
  evidence('INDEPENDENT-ALERT-TIME',['security-monitoring/alerts?period=30d&scope=open'],requests.slice(beforeAlertPeriod).map(r=>r.path));
  await change('select[aria-label="Khoảng thời gian cảnh báo"]','all');
  await change('select[aria-label="Trạng thái cảnh báo"]','all');
  evidence('ALL-ALERT-STATUSES','security-monitoring/alerts?period=all',requests.at(-1)?.path);
  await change('select[aria-label="Trạng thái cảnh báo"]','open');
  await change('select[aria-label="Loại sự kiện"]','AUTH_LOGIN_FAILED');
  await change('input[aria-label="User ID"]','23');
  evidence('SERVER-SIDE-FILTERS',true,requests.some(r=>r.path.includes('events?')&&r.path.includes('type=AUTH_LOGIN_FAILED')&&r.path.includes('user=23')));
  const pager=document.querySelector('.security-pager')!;await click('Trang sau',pager);
  evidence('SERVER-SIDE-PAGINATION',true,requests.some(r=>r.path.includes('events?')&&r.path.includes('cursor=fixture-cursor')));
  await click('Điều tra #1');
  evidence('ALERT-EVIDENCE',true,document.querySelector('[role="dialog"]')!.textContent!.includes('INVALID_CREDENTIALS'));
  await click('Lưu trạng thái');
  evidence('TC-MON-08-UI',{status:'ACKNOWLEDGED',historyReloaded:true,reason:'INVESTIGATING'},{status:alert.status,historyReloaded:historyCalls>=2,reason:(requests.find(r=>r.method==='PUT')!.body as {reason:string}).reason});
  await flush(()=>document.querySelector<HTMLButtonElement>('[role="dialog"] button[aria-label="Đóng"]')!.click());
  failOverview=true;
  // Poll the actual hook callback, with the browser still on the current page.
  const poll=[...timers.entries()].find(([,v])=>v.delay>=9000&&v.delay<=10000)!;timers.delete(poll[0]);await flush(()=>poll[1].fn());
  evidence('POLLING-ERROR-KEEPS-DATA',true,document.body.textContent!.includes('Fixture polling unavailable')&&document.querySelectorAll('.metric>strong')[0]?.textContent==='12');
  evidence('POLLING-BACKOFF',true,[...timers.values()].some(t=>t.delay===60000));
  failOverview=false;deferOverview=true;
  await click('Cập nhật');
  await click('Cập nhật');
  await click('Cập nhật');
  evidence('REFRESH-COALESCES-IN-FLIGHT',1,deferredOverview.length);
  await flush(()=>deferredOverview.shift()!(json({...overview,counts:{...overview.counts,events:99}})));
  evidence('STALE-RESPONSE-IGNORED','12',document.querySelectorAll('.metric>strong')[0]?.textContent);
  evidence('REFRESH-STARTS-ONE-FOLLOWUP',1,deferredOverview.length);
  await flush(()=>deferredOverview.shift()!(json({...overview,counts:{...overview.counts,events:13}})));
  evidence('FOLLOWUP-APPLIED','13',document.querySelectorAll('.metric>strong')[0]?.textContent);
  deferOverview=false;
  const beforeHidden=requests.length;
  await flush(()=>{visibility='hidden';document.dispatchEvent(new dom.window.Event('visibilitychange'));});
  evidence('HIDDEN-TAB-PAUSES',{requests:beforeHidden,pollTimers:0},{requests:requests.length,pollTimers:timers.size});
  failOverview=false;holdOverview=true;
  await flush(()=>{visibility='visible';document.dispatchEvent(new dom.window.Event('visibilitychange'));});
  const pending=requests.filter(r=>r.path.startsWith('security-monitoring/overview')).at(-1)!;
  await flush(()=>root.unmount());
  evidence('UNMOUNT-ABORTS',true,pending.signal?.aborted);
  root=createRoot(document.getElementById('root')!);
  const beforeEmployee=requests.length;
  await flush(()=>root.render(<SecurityMonitoringPage user={{role:'Employee'}} onSessionExpired={()=>{expired=true;}}/>));
  evidence('TC-MON-07-UI',{denied:true,requests:beforeEmployee},{denied:document.body.textContent!.includes('Access Denied'),requests:requests.length});
  await flush(()=>root.unmount());
  // Exercise the real App navigation/route integration too.
  holdOverview=false;root=createRoot(document.getElementById('root')!);
  await flush(()=>root.render(<App/>));
  evidence('ADMIN-NAVIGATION-WIRED',true,Boolean(document.querySelector('.sidebar-nav button[title="Security Monitoring"]'))&&document.body.textContent!.includes('Nguồn: Backend LUMINA'));
  evidence('NO-SPURIOUS-SESSION-EXPIRY',false,expired);
  completed=true;
} finally {
  await flush(()=>root.unmount());
  globalThis.setTimeout=originalTimeout;globalThis.clearTimeout=originalClear;dom.window.close();
  const result={suite:'Security monitoring UI',timestamp:new Date().toISOString(),environment:'jsdom + controlled API/timers; synthetic fixtures; no browser/cloud',completed,checks};
  if(process.env.MONITORING_EVIDENCE_DIR){await mkdir(process.env.MONITORING_EVIDENCE_DIR,{recursive:true});await writeFile(process.env.MONITORING_EVIDENCE_DIR+'/monitoring-ui.json',JSON.stringify(result,null,2));}
  console.log(JSON.stringify({suite:result.suite,passed:checks.filter(c=>c.status==='PASS').length,failed:checks.filter(c=>c.status==='FAIL').length+Number(!completed)}));
}
