// Visual QA against the built app with explicitly synthetic local API fixtures.
// No application runtime import, .env, PostgreSQL, Cloudflare, SMTP or production access.
import {createServer} from 'node:http';
import {readFile,writeFile,mkdir} from 'node:fs/promises';
import {spawn} from 'node:child_process';
import {once} from 'node:events';
import assert from 'node:assert/strict';
import path from 'node:path';
const directory=path.resolve('docs/security-monitoring/evidence/browser');
const dist=path.resolve('frontend/dist');
const profile=path.resolve('.test-monitoring-browser','profile-'+process.pid);
await mkdir(directory,{recursive:true});await mkdir(profile,{recursive:true});
let role='Admin';const requests=[];
const time='2026-11-30T07:00:00.000Z';
const event={event_id:'00000000-0000-4000-8000-000000000001',occurred_at:time,event_type:'AUTHORIZATION_DENIED',severity:'LOW',user_id:23,user_role:'Employee',source_ip:'198.51.100.10',ip_source:'socket',ip_confidence:'PEER',target_user_id:null,http_method:'GET',endpoint_template:'/api/roles',http_status:403,request_id:'00000000-0000-4000-8000-000000000002',event_source:'backend',enforcement_layer:'APPLICATION',action:'AUTHORIZATION_DENIED',result:'BLOCKED',reason_code:'PERMISSION_DENIED',risk_score:10,metadata:{permission:'role.manage',admin_only:true},schema_version:1};
const alert={id:1,rule_id:'employee_admin_probe',rule_version:1,severity:'HIGH',status:'NEW',subject_kind:'user',subject_key:'23',first_seen_at:time,last_seen_at:time,detected_at:time,occurrence_count:5,first_event_id:event.event_id,last_event_id:event.event_id,explanation:'Dữ liệu QA mô phỏng: Employee lặp lại truy cập API chỉ dành cho Admin.',threshold:5,window_seconds:300,revision:0};
const overview={from:'2026-11-29T07:00:00.000Z',to:time,asOf:time,source:'backend',counts:{events:128,alerts:7,blocked:42,failedAuthentication:18,unauthorized:24,highCritical:3,newAlerts:3},volume:{observed:140,persisted:128,suppressed:12},timeline:Array.from({length:12},(_,i)=>({time:new Date(Date.parse(time)-(11-i)*3600000).toISOString(),count:[2,4,6,3,8,16,12,7,22,18,14,16][i]})),eventDistribution:[{severity:'LOW',count:128}],distribution:[{severity:'LOW',count:0},{severity:'MEDIUM',count:4},{severity:'HIGH',count:3},{severity:'CRITICAL',count:0}],suspiciousUsers:[{user_id:23,count:15},{user_id:31,count:9}],suspiciousEndpoints:[{endpoint:'/api/roles',count:15},{endpoint:'/api/users',count:9}]};
const server=createServer(async(req,res)=>{
  try {
    const url=new URL(req.url,'http://localhost');
    if(url.pathname.startsWith('/api/')) {
      requests.push({method:req.method,path:url.pathname});res.setHeader('Content-Type','application/json');res.setHeader('Cache-Control','no-store');
      let data;
      if(url.pathname==='/api/bootstrap')data={user:{id:1,name:'QA '+role,username:'qa',role,permissions:['product.view','notification.view'],csrf:'synthetic-csrf'},demo:false};
      else if(url.pathname==='/api/notifications')data=[];
      else if(role!=='Admin'){res.statusCode=403;data={error:'QA fixture: Admin required'};}
      else if(url.pathname.endsWith('/overview'))data=overview;
      else if(url.pathname.endsWith('/events'))data={items:[event,{...event,event_id:'00000000-0000-4000-8000-000000000003',event_type:'AUTH_LOGIN_FAILED',user_id:null,result:'FAILURE',reason_code:'INVALID_CREDENTIALS'}],nextCursor:null,asOf:time};
      else if(url.pathname.endsWith('/alerts'))data={items:[alert],nextCursor:null,asOf:time};
      else if(url.pathname.endsWith('/alerts/1'))data={alert,evidence:event};
      else if(url.pathname.includes('/history/'))data={items:[],nextCursor:null,asOf:time};
      else if(url.pathname.endsWith('/rules'))data={rules:[{id:'employee_admin_probe',version:1,severity:'HIGH',threshold:5,windowSeconds:300,cooldownSeconds:900,description:alert.explanation}]};
      else {res.statusCode=404;data={error:'Unknown QA fixture'};}
      res.end(JSON.stringify(data));return;
    }
    const target=path.resolve(dist,'.'+decodeURIComponent(url.pathname));
    if(target!==dist&&!target.startsWith(dist+path.sep)){res.writeHead(403).end();return;}
    let file=target;
    if(url.pathname==='/'||!path.extname(file))file=path.join(dist,'index.html');
    let bytes=await readFile(file);
    if(path.extname(file)==='.html')bytes=Buffer.from(bytes.toString().replace('</body>','<div style="position:fixed;bottom:0;left:0;right:0;z-index:9999;background:#293026;color:white;text-align:center;padding:8px;font:600 14px Arial">VISUAL QA · DỮ LIỆU MÔ PHỎNG · KHÔNG PHẢI SỐ LIỆU THỰC NGHIỆM</div></body>'));
    res.setHeader('Content-Type',({'.html':'text/html','.js':'application/javascript','.css':'text/css','.svg':'image/svg+xml'})[path.extname(file)]||'application/octet-stream');res.end(bytes);
  }catch{res.writeHead(404).end();}
});
server.listen(0,'127.0.0.1');await once(server,'listening');
const origin='http://127.0.0.1:'+server.address().port;
assert.equal((await fetch(origin)).status,200);
const binary=process.env.MONITORING_BROWSER_BIN||'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe';
const browser=spawn(binary,['--headless=new','--disable-gpu','--no-first-run','--disable-background-networking','--disable-component-update','--disable-sync','--no-default-browser-check','--remote-debugging-port=0','--remote-debugging-address=127.0.0.1','--user-data-dir='+profile,'about:blank'],{windowsHide:true,stdio:'ignore'});
let spawnError;browser.on('error',e=>{spawnError=e;});
const delay=ms=>new Promise(r=>setTimeout(r,ms));
let socket;const pending=new Map();let sequence=0;
async function command(method,params={}) {
  const id=++sequence;
  return new Promise((resolve,reject)=>{
    const timer=setTimeout(()=>{pending.delete(id);reject(new Error('CDP timeout: '+method));},10000);
    pending.set(id,{resolve:result=>{clearTimeout(timer);resolve(result);},reject:error=>{clearTimeout(timer);reject(error);}});
    socket.send(JSON.stringify({id,method,params}));
  });
}
async function evaluate(expression){return (await command('Runtime.evaluate',{expression,returnByValue:true,awaitPromise:true})).result?.value;}
async function waitFor(expression){for(let i=0;i<100;i++){if(await evaluate(expression))return;await delay(100);}throw new Error('Browser assertion did not become true');}
const results=[];let completed=false;
try {
  let port;
  for(let i=0;i<50;i++){if(spawnError)throw spawnError;try{port=Number((await readFile(path.join(profile,'DevToolsActivePort'),'utf8')).split('\n')[0]);break;}catch{await delay(100);}}
  assert.ok(port,'Browser debugging port');
  const targets=await(await fetch('http://127.0.0.1:'+port+'/json/list')).json();
  socket=new WebSocket(targets.find(t=>t.type==='page').webSocketDebuggerUrl);await once(socket,'open');
  socket.addEventListener('message',message=>{const data=JSON.parse(String(message.data));if(data.id&&pending.has(data.id)){const item=pending.get(data.id);pending.delete(data.id);data.error?item.reject(new Error(data.error.message)):item.resolve(data.result);}});
  await command('Page.enable');await command('Runtime.enable');
  for(const viewport of [{name:'desktop',width:1440,height:1000,mobile:false},{name:'mobile',width:390,height:844,mobile:true}]) {
    await command('Emulation.setDeviceMetricsOverride',{width:viewport.width,height:viewport.height,deviceScaleFactor:1,mobile:viewport.mobile});
    await command('Page.navigate',{url:origin+'/#security-monitoring'});
    await waitFor("document.querySelectorAll('.security-metrics .metric').length===6 && document.querySelectorAll('.recharts-surface').length===2");
    await delay(500);
    const actual=await evaluate("({width:innerWidth,bodyWidth:document.body.scrollWidth,rootWidth:document.getElementById('root').scrollWidth,metrics:document.querySelectorAll('.security-metrics .metric').length,title:document.querySelector('.page-title h1')?.textContent})");
    assert.equal(actual.metrics,6);assert.ok(actual.bodyWidth<=actual.width,JSON.stringify(actual));
    const screenshot=await command('Page.captureScreenshot',{format:'png',captureBeyondViewport:false});
    await writeFile(path.join(directory,viewport.name+'.png'),Buffer.from(screenshot.data,'base64'));
    results.push({id:'BROWSER-'+viewport.name.toUpperCase(),expected:{metrics:6,noHorizontalOverflow:true},actual,status:'PASS',screenshot:viewport.name+'.png'});
    if(!viewport.mobile){
      await evaluate('scrollTo(0,950)');await delay(300);
      const detailShot=await command('Page.captureScreenshot',{format:'png',captureBeyondViewport:false});
      await writeFile(path.join(directory,'desktop-details.png'),Buffer.from(detailShot.data,'base64'));
    }
  }
  role='Employee';await command('Page.reload');
  await waitFor("document.querySelector('.page-error h1')?.textContent==='Access Denied'");
  const hidden=await evaluate("!document.querySelector('.sidebar-nav button[title=\"Security Monitoring\"]')");assert.equal(hidden,true);
  results.push({id:'BROWSER-EMPLOYEE',expected:{denied:true,menuHidden:true},actual:{denied:true,menuHidden:hidden},status:'PASS'});
  completed=true;
} finally {
  if(socket?.readyState===WebSocket.OPEN){try{await command('Browser.close');}catch{}socket.close();}
  if(browser.exitCode===null)browser.kill();
  await new Promise(resolve=>server.close(resolve));
  const report={timestamp:new Date().toISOString(),environment:'Headless Edge; built app; synthetic API fixtures only; no backend/cloud/.env/real user data',completed,results};
  await writeFile(path.join(directory,'results.json'),JSON.stringify(report,null,2));
  console.log(JSON.stringify(report,null,2));
}
