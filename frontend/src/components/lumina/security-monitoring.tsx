import { useEffect, useState } from 'react';
import { Activity, Bell, ShieldAlert, ShieldCheck, KeyRound, LockKeyhole, RefreshCw, Eye } from 'lucide-react';
import { ResponsiveContainer, AreaChart, Area, XAxis, YAxis, CartesianGrid, Tooltip, BarChart, Bar } from 'recharts';
import { alertStatuses, eventTypes, severities, type Severity as SeverityValue, type AlertStatus, type SecurityEvent, type SecurityAlert, type AlertHistory, type MonitoringOverview, type PageResult, type DetectionRule } from '../../../../shared/securityMonitoring';
import { api } from '../../lib/client';
import { monitoringTime, useMonitoringResource } from '../../lib/security-monitoring';
import { PageTitle, Metric, Table, Modal, ErrorBox } from './ui';

const labels:Record<AlertStatus,string>={NEW:'Mới',ACKNOWLEDGED:'Đang điều tra',RESOLVED:'Đã xử lý',FALSE_POSITIVE:'Cảnh báo nhầm'};
const reasons:Record<AlertStatus,string>={NEW:'REOPENED',ACKNOWLEDGED:'INVESTIGATING',RESOLVED:'CONFIRMED',FALSE_POSITIVE:'BENIGN'};
function Severity({value}:{value:string}){return <span className={'security-severity '+value.toLowerCase()}>{value}</span>;}
function SeverityChart({title, source, name, data}:{
  title:string; source:string; name:string; data?:{severity:SeverityValue;count:number}[];
}) {
  const counts = severities.map(severity => ({
    severity,
    count: data?.find(entry => entry.severity === severity)?.count ?? 0,
  }));
  return <section className="panel">
    <div className="panel-heading"><div><h3>{title}</h3><p>{source} · bộ lọc thời gian Tổng quan</p></div></div>
    <ResponsiveContainer width="100%" height={240}><BarChart data={counts} margin={{right:20,left:0,bottom:8}}>
      <XAxis dataKey="severity"/><YAxis allowDecimals={false} domain={[0,'dataMax + 1']}/><Tooltip/>
      <Bar dataKey="count" name={name} fill="#84947b" radius={[4,4,0,0]}/>
    </BarChart></ResponsiveContainer>
    <p>{counts.map(({severity,count}) => severity + ' ' + count).join(' · ')}</p>
  </section>;
}
function ResourceState({error,loading,updatedAt}:{error?:string;loading:boolean;updatedAt?:string}) {
  return <><ErrorBox error={error}/>{loading&&<p role="status">Đang tải dữ liệu giám sát…</p>}{updatedAt&&<p className="security-updated">Cập nhật: {monitoringTime(updatedAt)}{error?' · Đang hiển thị dữ liệu lần tải thành công trước.':''}</p>}</>;
}
function CursorPager({next,previous,onNext,onPrevious}:{next:string|null|undefined;previous:boolean;onNext:()=>void;onPrevious:()=>void}) {
  return <nav className="security-pager" aria-label="Phân trang"><button className="btn" disabled={!previous} onClick={onPrevious}>Trang trước</button><span>25 bản ghi mỗi trang</span><button className="btn" disabled={!next} onClick={onNext}>Trang sau</button></nav>;
}
export default function SecurityMonitoringPage({user,onSessionExpired,initialAlert}:{user:{role:string};onSessionExpired:()=>void;initialAlert?:number}) {
  // App also guards navigation; server endpoints independently require an Active Admin session.
  if(user.role!=='Admin')return <section className="panel security-denied"><h1>Access Denied</h1><p>Chỉ Admin được truy cập Security Monitoring.</p></section>;
  return <MonitoringContent onSessionExpired={onSessionExpired} initialAlert={initialAlert}/>;
}
function MonitoringContent({onSessionExpired,initialAlert}:{onSessionExpired:()=>void;initialAlert?:number}) {
  const [period,setPeriod]=useState('24h'),[revision,setRevision]=useState(0),[type,setType]=useState(''),[severity,setSeverity]=useState(''),[result,setResult]=useState(''),[actor,setActor]=useState(''),[status,setStatus]=useState('open');
  const [alertPeriod,setAlertPeriod]=useState('all');
  const [alertSeverity,setAlertSeverity]=useState(''),[alertActor,setAlertActor]=useState('');
  const [from,setFrom]=useState(''),[to,setTo]=useState('');
  const [eventCursors,setEventCursors]=useState<string[]>([]),[alertCursors,setAlertCursors]=useState<string[]>([]);
  const [event,setEvent]=useState<SecurityEvent>(),[alertId,setAlertId]=useState<number|undefined>(initialAlert);
  useEffect(()=>setAlertId(initialAlert),[initialAlert]);
  const filterEvents = (update: () => void) => { update(); setEventCursors([]); };
  const filterAlerts = (update: () => void) => { update(); setAlertCursors([]); };
  const time=new URLSearchParams({period});
  if(from)time.set('from',new Date(from).toISOString());
  if(to)time.set('to',new Date(to).toISOString());
  const eventParams=new URLSearchParams(time),alertParams=new URLSearchParams({period:alertPeriod});
  if(type)eventParams.set('type',type);
  if(severity)eventParams.set('severity',severity);
  if(result)eventParams.set('result',result);
  if(actor)eventParams.set('user',actor);
  if(status==='open')alertParams.set('scope','open');
  else if(status!=='all')alertParams.set('status',status);
  if(alertSeverity)alertParams.set('severity',alertSeverity);
  if(alertActor)alertParams.set('user',alertActor);
  if(eventCursors.length)eventParams.set('cursor',eventCursors.at(-1)!);
  if(alertCursors.length)alertParams.set('cursor',alertCursors.at(-1)!);
  const overview=useMonitoringResource<MonitoringOverview>('security-monitoring/overview?'+time,revision,onSessionExpired);
  const events=useMonitoringResource<PageResult<SecurityEvent>>('security-monitoring/events?'+eventParams,revision,onSessionExpired,eventCursors.length===0);
  const alerts=useMonitoringResource<PageResult<SecurityAlert>>('security-monitoring/alerts?'+alertParams,revision,onSessionExpired,alertCursors.length===0);
  const rules=useMonitoringResource<{rules:DetectionRule[]}>('security-monitoring/rules',0,onSessionExpired,false);
  const c=overview.data?.counts;
  const refresh=()=>setRevision(v=>v+1);
  return <div className="security-monitoring"><PageTitle eyebrow="ADMIN / SECURITY" title="Security Monitoring" subtitle="Theo dõi sự kiện, điều tra dấu hiệu bất thường và xử lý cảnh báo."><button className="btn" onClick={refresh}><RefreshCw size={16}/>Cập nhật</button></PageTitle>
    <section className="security-scope"><ShieldCheck size={20}/><div><strong>Nguồn: Backend LUMINA</strong><p>Dữ liệu thực được ghi từ ứng dụng. Không bao gồm request bị chặn trước backend. Sự kiện hoặc dấu hiệu đáng ngờ chưa đồng nghĩa với một cuộc tấn công thành công.</p></div></section>
    <section className="panel security-filters"><label>Khoảng thời gian<select aria-label="Khoảng thời gian" value={period} onChange={e=>filterEvents(()=>{setPeriod(e.target.value);setFrom('');setTo('');})}><option value="24h">24 giờ</option><option value="7d">7 ngày</option><option value="30d">30 ngày</option></select></label><label>Từ thời điểm<input aria-label="Từ thời điểm" type="datetime-local" value={from} onChange={e=>filterEvents(()=>setFrom(e.target.value))}/></label><label>Đến thời điểm<input aria-label="Đến thời điểm" type="datetime-local" value={to} onChange={e=>filterEvents(()=>setTo(e.target.value))}/></label><p>Tự cập nhật mỗi 10 giây khi trang đang hiển thị. Khoảng thời gian áp dụng cho Tổng quan và Sự kiện. Quản lý cảnh báo có bộ lọc riêng.</p></section>
    <ResourceState {...overview}/>{c&&<><div className="metrics security-metrics"><Metric title="Security events đã lưu" value={c.events} icon={Activity}/><Metric title="Tổng cảnh báo" value={c.alerts} icon={Bell}/><Metric title="Request bị chặn (đã lưu)" value={c.blocked} icon={ShieldCheck}/><Metric title="Xác thực thất bại (đã lưu)" value={c.failedAuthentication} icon={KeyRound}/><Metric title="Truy cập thiếu quyền (đã lưu)" value={c.unauthorized} icon={LockKeyhole}/><Metric title="HIGH / CRITICAL alerts" value={c.highCritical} icon={ShieldAlert}/></div>
      {c.newAlerts>0&&<div className="security-alert-banner" role="status"><Bell size={20}/><strong>{c.newAlerts} cảnh báo mới trong khoảng thời gian</strong><button className="btn" onClick={()=>{filterAlerts(()=>{setStatus('NEW');setAlertPeriod('all');setAlertSeverity('');setAlertActor('');});document.getElementById('security-alerts')?.scrollIntoView?.({behavior:'smooth'});}}>Xem cảnh báo</button></div>}
      <p className="security-volume">Collector: {overview.data!.volume.observed} quan sát · {overview.data!.volume.persisted} đã lưu · {overview.data!.volume.suppressed} chi tiết lặp bị hạn chế. Counter theo phút, trong dữ liệu còn retention; độc lập bộ lọc bảng.</p>
      <div><section className="panel"><div className="panel-heading"><div><h3>Security events theo thời gian</h3><p>Số sự kiện đã lưu · thời gian hiển thị theo trình duyệt</p></div></div><ResponsiveContainer width="100%" height={240}><AreaChart data={overview.data!.timeline} margin={{left:0,right:24,top:12,bottom:8}}><CartesianGrid strokeDasharray="3 3"/><XAxis dataKey="time" tickFormatter={v=>new Date(v).toLocaleString('vi-VN',{day:'2-digit',month:'2-digit',hour:'2-digit'})} minTickGap={30}/><YAxis allowDecimals={false}/><Tooltip labelFormatter={v=>monitoringTime(String(v))}/><Area dataKey="count" name="Sự kiện" stroke="#687b59" fill="#dce6d3"/></AreaChart></ResponsiveContainer>{!overview.data!.timeline.length&&<p className="security-empty">Chưa có sự kiện trong khoảng đã chọn.</p>}</section>
      </div>
      <div className="security-charts">
        <SeverityChart title="Phân bố mức độ sự kiện bảo mật" source="lumina.security_events · theo thời điểm xảy ra" name="Sự kiện" data={overview.data!.eventDistribution}/>
        <SeverityChart title="Phân bố mức độ cảnh báo" source="lumina.security_alerts · theo thời điểm phát hiện" name="Cảnh báo" data={overview.data!.distribution}/>
      </div>
      <div className="security-charts"><section className="panel"><div className="panel-heading"><h3>Tài khoản bị từ chối quyền nhiều nhất</h3></div><Table rows={overview.data!.suspiciousUsers} columns={[{key:'user_id',label:'User ID'},{key:'count',label:'Số sự kiện'}]}/></section><section className="panel"><div className="panel-heading"><h3>Endpoint bị truy cập thiếu quyền</h3></div><Table rows={overview.data!.suspiciousEndpoints} columns={[{key:'endpoint',label:'Endpoint'},{key:'count',label:'Số sự kiện'}]}/></section></div>
    </>}
    <section className="panel security-filters"><label>Loại sự kiện<select aria-label="Loại sự kiện" value={type} onChange={e=>filterEvents(()=>setType(e.target.value))}><option value="">Tất cả</option>{eventTypes.map(t=><option key={t}>{t}</option>)}</select></label><label>Mức độ<select aria-label="Mức độ" value={severity} onChange={e=>filterEvents(()=>setSeverity(e.target.value))}><option value="">Tất cả</option>{severities.map(s=><option key={s}>{s}</option>)}</select></label><label>User ID<input aria-label="User ID" type="number" min={1} max={2147483647} value={actor} onChange={e=>filterEvents(()=>setActor(e.target.value))}/></label><label>Kết quả sự kiện<select aria-label="Kết quả sự kiện" value={result} onChange={e=>filterEvents(()=>setResult(e.target.value))}><option value="">Tất cả</option>{['SUCCESS','FAILURE','BLOCKED'].map(r=><option key={r}>{r}</option>)}</select></label></section>
    <section className="panel"><div className="panel-heading"><h3>Sự kiện bảo mật gần đây</h3></div><div className="security-resource"><ResourceState {...events}/></div><Table rows={events.data?.items||[]} columns={[{key:'occurred_at',label:'Thời gian',render:r=>monitoringTime(r.occurred_at)},{key:'event_type',label:'Loại sự kiện'},{key:'severity',label:'Mức độ',render:r=><Severity value={r.severity}/>},{key:'user_id',label:'User ID'},{key:'endpoint_template',label:'Endpoint'},{key:'result',label:'Kết quả'},{key:'http_status',label:'HTTP'}]} actions={r=><button className="icon-btn" aria-label={'Xem sự kiện '+r.event_id} onClick={()=>setEvent(r)}><Eye size={17}/></button>}/><CursorPager next={events.data?.nextCursor} previous={eventCursors.length>0} onNext={()=>{if(events.data?.nextCursor)setEventCursors(v=>[...v,events.data!.nextCursor!]);}} onPrevious={()=>setEventCursors(v=>v.slice(0,-1))}/></section>
    <section className="panel" id="security-alerts"><div className="panel-heading"><h3>Quản lý cảnh báo</h3></div>
      <div className="security-filters">
        <label>Trạng thái cảnh báo<select aria-label="Trạng thái cảnh báo" value={status} onChange={e=>filterAlerts(()=>setStatus(e.target.value))}><option value="open">Đang mở</option><option value="all">Tất cả</option>{alertStatuses.map(s=><option key={s} value={s}>{labels[s]}</option>)}</select></label>
        <label>Khoảng thời gian cảnh báo<select aria-label="Khoảng thời gian cảnh báo" value={alertPeriod} onChange={e=>filterAlerts(()=>setAlertPeriod(e.target.value))}><option value="all">Toàn bộ thời gian</option><option value="24h">24 giờ</option><option value="7d">7 ngày</option><option value="30d">30 ngày</option></select></label>
        <label>Mức độ cảnh báo<select value={alertSeverity} onChange={e=>filterAlerts(()=>setAlertSeverity(e.target.value))}><option value="">Tất cả</option>{severities.map(s=><option key={s}>{s}</option>)}</select></label>
        <label>User ID cảnh báo<input type="number" min={1} max={2147483647} value={alertActor} onChange={e=>filterAlerts(()=>setAlertActor(e.target.value))}/></label>
        <p>Đang mở gồm cảnh báo mới và đang điều tra. Khi chọn khoảng thời gian, bảng lấy cảnh báo có thời gian quan sát giao với khoảng đó.</p>
      </div>
      <div className="security-resource"><ResourceState {...alerts}/></div><Table rows={alerts.data?.items||[]} columns={[{key:'id',label:'Alert'},{key:'severity',label:'Mức độ',render:r=><Severity value={r.severity}/>},{key:'rule_id',label:'Rule'},{key:'status',label:'Trạng thái',render:r=>labels[r.status as AlertStatus]},{key:'occurrence_count',label:'Lượt quan sát'},{key:'last_seen_at',label:'Lần cuối',render:r=>monitoringTime(r.last_seen_at)}]} actions={r=><button className="btn small-btn" onClick={()=>setAlertId(r.id)}>Điều tra #{r.id}</button>}/><CursorPager next={alerts.data?.nextCursor} previous={alertCursors.length>0} onNext={()=>{if(alerts.data?.nextCursor)setAlertCursors(v=>[...v,alerts.data!.nextCursor!]);}} onPrevious={()=>setAlertCursors(v=>v.slice(0,-1))}/></section>
    <details className="panel security-rules"><summary>Quy tắc và ngưỡng đang áp dụng</summary><ErrorBox error={rules.error}/>{rules.data?.rules.map(rule=><article key={rule.id}><strong>{rule.id} · v{rule.version} · {rule.severity}</strong><p>{rule.description}</p><small>Ngưỡng {rule.threshold} / {rule.windowSeconds} giây · cooldown {rule.cooldownSeconds} giây · cửa sổ UTC cố định</small></article>)}</details>
    {event&&<Modal title="Chi tiết security event" onClose={()=>setEvent(undefined)} wide><EventDetails event={event}/></Modal>}
    {alertId&&<AlertDetails id={alertId} onClose={()=>setAlertId(undefined)} onSaved={refresh} onSessionExpired={onSessionExpired}/>}
  </div>;
}
function EventDetails({event}:{event:SecurityEvent}) {
  return <dl className="security-detail">{Object.entries(event).map(([key,value])=><div key={key}><dt>{key}</dt><dd>{value===null?'Không xác định':typeof value==='object'?JSON.stringify(value):String(value)}</dd></div>)}</dl>;
}
function AlertDetails({id,onClose,onSaved,onSessionExpired}:{id:number;onClose:()=>void;onSaved:()=>void;onSessionExpired:()=>void}) {
  const [revision,setRevision]=useState(0),[status,setStatus]=useState<AlertStatus>('ACKNOWLEDGED'),[busy,setBusy]=useState(false),[error,setError]=useState(''),[cursors,setCursors]=useState<string[]>([]);
  const detail=useMonitoringResource<{alert:SecurityAlert;evidence:SecurityEvent|null}>('security-monitoring/alerts/'+id,revision,onSessionExpired,false);
  const history=useMonitoringResource<PageResult<AlertHistory>>('security-monitoring/history/'+id+(cursors.length?'?cursor='+encodeURIComponent(cursors.at(-1)!):''),revision,onSessionExpired,false);
  async function save(){if(!detail.data)return;setBusy(true);setError('');try{
    await api('security-monitoring/alerts/'+id,'PUT',{status,revision:detail.data.alert.revision,reason:reasons[status]}, {timeoutMs:12000});
    setRevision(v=>v+1);setCursors([]);onSaved();
  }catch(e:unknown){setError((e as Error).message);}finally{setBusy(false);}}
  const a=detail.data?.alert;
  return <Modal title={'Điều tra cảnh báo #'+id} onClose={onClose} wide><div className="security-monitoring"><ResourceState {...detail}/><ErrorBox error={error}/>{a&&<><Severity value={a.severity}/><p className="security-explanation">{a.explanation}</p><dl className="security-detail"><div><dt>Rule</dt><dd>{a.rule_id} · v{a.rule_version}</dd></div><div><dt>Chủ thể correlation</dt><dd>{a.subject_kind}: {a.subject_key}</dd></div><div><dt>Trạng thái</dt><dd>{labels[a.status]}</dd></div><div><dt>Quan sát / ngưỡng</dt><dd>{a.occurrence_count} / {a.threshold} trong {a.window_seconds} giây</dd></div><div><dt>Phát hiện</dt><dd>{monitoringTime(a.detected_at)}</dd></div><div><dt>Lần đầu / lần cuối</dt><dd>{monitoringTime(a.first_seen_at)} / {monitoringTime(a.last_seen_at)}</dd></div></dl>
    <div className="security-update"><label>Trạng thái mới<select aria-label="Trạng thái mới" disabled={busy} value={status} onChange={e=>setStatus(e.target.value as AlertStatus)}>{alertStatuses.map(s=><option key={s} value={s}>{labels[s]}</option>)}</select></label><button className="btn primary" disabled={busy||status===a.status} onClick={save}>{busy?'Đang lưu…':'Lưu trạng thái'}</button><button className="btn" disabled={busy} onClick={()=>setRevision(v=>v+1)}>Tải lại chi tiết</button></div>
    <h3>Lịch sử xử lý</h3><ErrorBox error={history.error}/><Table rows={history.data?.items||[]} columns={[{key:'changed_at',label:'Thời gian',render:r=>monitoringTime(r.changed_at)},{key:'actor_id',label:'Admin ID'},{key:'from_status',label:'Trước'},{key:'to_status',label:'Sau'},{key:'reason_code',label:'Lý do'}]}/><CursorPager next={history.data?.nextCursor} previous={cursors.length>0} onNext={()=>{if(history.data?.nextCursor)setCursors(v=>[...v,history.data!.nextCursor!]);}} onPrevious={()=>setCursors(v=>v.slice(0,-1))}/>
    <details className="security-rules"><summary>Bằng chứng sự kiện đầu tiên</summary>{detail.data!.evidence?<EventDetails event={detail.data!.evidence}/>:<p>Chi tiết sự kiện không được lưu do ngân sách ghi log; xem counter và giải thích rule.</p>}</details></>}</div></Modal>;
}
