import { z } from 'zod';
import { alertStatuses, eventTypes, openAlertStatuses, severities, type AlertStatus, type MonitoringOverview } from '../../../shared/securityMonitoring.js';
import { AppError } from '../middleware/security.js';
import { observeSecurity, securityContext } from '../middleware/securityContext.js';
import { all, one, run } from '../models/securityMonitoringModel.js';
import { transaction } from '../models/database.js';
import { monitoringConfig } from '../config/securityMonitoring.js';

export function requireSecurityAdmin(user: {role?:string} | null) {
  if (!user) throw new AppError(401,'Vui lòng đăng nhập.','AUTH_REQUIRED');
  if (user.role !== 'Admin') throw new AppError(403,'Chỉ Admin được truy cập Security Monitoring.','ADMIN_REQUIRED');
}
const filterSchema = z.object({
  period:z.enum(['24h','7d','30d']).default('24h'), from:z.string().datetime({offset:true}).optional(), to:z.string().datetime({offset:true}).optional(),
  type:z.enum(eventTypes).optional(), severity:z.enum(severities).optional(), result:z.enum(['SUCCESS','FAILURE','BLOCKED']).optional(),
  user:z.coerce.number().int().positive().max(2147483647).optional(), status:z.enum(alertStatuses).optional(),
  scope:z.literal('open').optional(),
  limit:z.coerce.number().int().min(1).max(100).default(25), cursor:z.string().max(400).optional(),
}).strict();
export function monitoringFilters(params: URLSearchParams, now = new Date()) {
  for (const key of params.keys()) if (params.getAll(key).length !== 1) throw new AppError(422,'Bộ lọc bị lặp.');
  const parsed=filterSchema.safeParse(Object.fromEntries(params));
  if (!parsed.success) throw new AppError(422,'Bộ lọc giám sát không hợp lệ.');
  const f=parsed.data;
  const to=f.to ? new Date(f.to) : now;
  const from=f.from ? new Date(f.from) : new Date(to.getTime()-({'24h':1,'7d':7,'30d':30}[f.period])*86400000);
  if (from>=to || to.getTime()-from.getTime()>30*86400000 || to.getTime()>now.getTime()+60000) throw new AppError(422,'Khoảng thời gian phải từ 1 mili giây đến 30 ngày.');
  return {...f,from:from.toISOString(),to:to.toISOString()};
}
type Filters=ReturnType<typeof monitoringFilters>;

export function monitoringAlertFilters(params: URLSearchParams, now = new Date()) {
  const query = new URLSearchParams(params);
  const allTime = query.get('period') === 'all';
  if (allTime) {
    if (query.getAll('period').length !== 1 || query.has('from') || query.has('to')) {
      throw new AppError(422,'Không thể kết hợp toàn bộ thời gian với bộ lọc ngày.');
    }
    query.delete('period');
  }
  return { ...monitoringFilters(query, now), allTime };
}
function eventWhere(f:Filters) {
  const clauses=['occurred_at>=?::timestamptz','occurred_at<?::timestamptz'];
  const args:unknown[]=[f.from,f.to];
  for(const [field,value] of [['event_type',f.type],['severity',f.severity],['result',f.result]] as const)
    if(value!==undefined){clauses.push(field+'=?');args.push(value);}
  if(f.user){clauses.push('(user_id=? OR target_user_id=?)');args.push(f.user,f.user);}
  return {clauses,args};
}
function encodeCursor(time:string,id:string|number) {return Buffer.from(JSON.stringify({time,id})).toString('base64url');}
function decodeCursor(cursor:string|undefined, uuid:boolean): {time:string;id:string|number}|undefined {
  if(!cursor)return;
  try {
    const shape=z.object({time:z.string().datetime({offset:true}),id:uuid?z.string().uuid():z.number().int().positive().max(2147483647)}).strict();
    return shape.parse(JSON.parse(Buffer.from(cursor,'base64url').toString('utf8')));
  }catch{throw new AppError(422,'Cursor không hợp lệ.');}
}
export async function securityEvents(f:Filters) {
  const {clauses,args}=eventWhere(f),cursor=decodeCursor(f.cursor,true);
  if(cursor){clauses.push('(occurred_at,event_id)<(?::timestamptz,?::uuid)');args.push(cursor.time,cursor.id);}
  const rows=await all(`SELECT * FROM security_events WHERE ${clauses.join(' AND ')} ORDER BY occurred_at DESC,event_id DESC LIMIT ?`,...args,f.limit+1);
  const more=rows.length>f.limit,items=rows.slice(0,f.limit),last=items.at(-1);
  return {items,nextCursor:more&&last?encodeCursor(new Date(last.occurred_at).toISOString(),last.event_id):null,asOf:new Date().toISOString()};
}
export async function securityAlerts(f:ReturnType<typeof monitoringAlertFilters>) {
  const clauses:string[] = [];
  const args:unknown[] = [];
  if (!f.allTime) {
    clauses.push('last_seen_at>=?::timestamptz', 'first_seen_at<?::timestamptz');
    args.push(f.from, f.to);
  }
  if (f.scope === 'open') {
    clauses.push('status IN (?,?)');
    args.push(...openAlertStatuses);
  }
  if(f.status){clauses.push('status=?');args.push(f.status);}
  if(f.severity){clauses.push('severity=?');args.push(f.severity);}
  if(f.user){clauses.push("((subject_kind='user' AND subject_key=?) OR (subject_kind='target' AND subject_key=?))");args.push(String(f.user),'user:'+f.user);}
  const cursor=decodeCursor(f.cursor,false);
  if(cursor){clauses.push('(detected_at,id)<(?::timestamptz,?)');args.push(cursor.time,cursor.id);}
  const rows=await all(`SELECT * FROM security_alerts ${clauses.length ? 'WHERE '+clauses.join(' AND ') : ''} ORDER BY detected_at DESC,id DESC LIMIT ?`,...args,f.limit+1);
  const items=rows.slice(0,f.limit),last=items.at(-1);
  return {items,nextCursor:rows.length>f.limit&&last?encodeCursor(new Date(last.detected_at).toISOString(),last.id):null,asOf:new Date().toISOString()};
}
export async function securityAlertHistory(id:number,f:Filters) {
  const cursor=decodeCursor(f.cursor,false);
  const rows=await all(`SELECT * FROM security_alert_history WHERE alert_id=? ${cursor?'AND (changed_at,id)<(?::timestamptz,?)':''} ORDER BY changed_at DESC,id DESC LIMIT ?`,id,...(cursor?[cursor.time,cursor.id]:[]),f.limit+1);
  const items=rows.slice(0,f.limit),last=items.at(-1);
  return {items,nextCursor:rows.length>f.limit&&last?encodeCursor(new Date(last.changed_at).toISOString(),last.id):null,asOf:new Date().toISOString()};
}
export async function monitoringOverview(f:Filters):Promise<MonitoringOverview> {
  const {clauses,args}=eventWhere(f);
  const bucket=Date.parse(f.to)-Date.parse(f.from)<=86400000?'hour':'day';
  // One statement gives all widgets the same PostgreSQL MVCC snapshot.
  const row=await one(`WITH events AS MATERIALIZED (SELECT * FROM security_events WHERE ${clauses.join(' AND ')}),
    alerts AS MATERIALIZED (SELECT * FROM security_alerts WHERE detected_at>=?::timestamptz AND detected_at<?::timestamptz),
    timeline AS (SELECT date_trunc('${bucket}',occurred_at AT TIME ZONE 'UTC') AT TIME ZONE 'UTC' AS time,COUNT(*)::int AS count FROM events GROUP BY 1),
    event_distribution AS (SELECT severity,COUNT(*)::int AS count FROM events GROUP BY severity),
    alert_distribution AS (SELECT severity,COUNT(*)::int AS count FROM alerts GROUP BY severity),
    actors AS (SELECT user_id,COUNT(*)::int AS count FROM events WHERE event_type='AUTHORIZATION_DENIED' AND user_id IS NOT NULL GROUP BY user_id ORDER BY count DESC,user_id LIMIT 10),
    endpoints AS (SELECT endpoint_template AS endpoint,COUNT(*)::int AS count FROM events WHERE event_type='AUTHORIZATION_DENIED' GROUP BY endpoint_template ORDER BY count DESC,endpoint_template LIMIT 10)
    SELECT json_build_object(
      'events',(SELECT COUNT(*) FROM events),'alerts',(SELECT COUNT(*) FROM alerts),
      'blocked',(SELECT COUNT(DISTINCT request_id) FROM events WHERE result='BLOCKED'),
      'failedAuthentication',(SELECT COUNT(DISTINCT request_id) FROM events WHERE event_type IN ('AUTH_LOGIN_FAILED','SESSION_INVALID','SESSION_EXPIRED')),
      'unauthorized',(SELECT COUNT(DISTINCT request_id) FROM events WHERE event_type IN ('AUTHORIZATION_DENIED','UNAUTHENTICATED_ACCESS')),
      'highCritical',(SELECT COUNT(*) FROM alerts WHERE severity IN ('HIGH','CRITICAL')),
      'newAlerts',(SELECT COUNT(*) FROM alerts WHERE status='NEW')) AS counts,
      COALESCE((SELECT json_agg(t ORDER BY time) FROM timeline t),'[]') AS timeline,
      COALESCE((SELECT json_agg(d) FROM alert_distribution d),'[]') AS distribution,
      COALESCE((SELECT json_agg(d) FROM event_distribution d),'[]') AS event_distribution,
      COALESCE((SELECT json_agg(a) FROM actors a),'[]') AS actors,
      COALESCE((SELECT json_agg(p) FROM endpoints p),'[]') AS endpoints,
      (SELECT json_build_object('observed',COALESCE(SUM(count),0),'persisted',COALESCE(SUM(persisted_count),0),
        'suppressed',COALESCE(SUM(count-persisted_count),0)) FROM security_detection_state
        WHERE category='volume' AND bucket_start>=date_trunc('minute',?::timestamptz) AND bucket_start<?::timestamptz) AS volume,
      CURRENT_TIMESTAMP AS as_of`,...args,f.from,f.to,f.from,f.to);
  const withZeros = (distribution: MonitoringOverview['distribution']) =>
    severities.map(severity => ({severity, count: distribution.find(entry => entry.severity === severity)?.count ?? 0}));
  return {from:f.from,to:f.to,asOf:new Date(row.as_of).toISOString(),source:'backend',counts:row.counts,volume:row.volume,
    timeline:row.timeline,distribution:withZeros(row.distribution),eventDistribution:withZeros(row.event_distribution),suspiciousUsers:row.actors,suspiciousEndpoints:row.endpoints};
}
const updateSchema=z.object({status:z.enum(alertStatuses),revision:z.number().int().min(0),reason:z.enum(['INVESTIGATING','CONFIRMED','BENIGN','REOPENED'])}).strict();
const reasons:Record<AlertStatus,string>={NEW:'REOPENED',ACKNOWLEDGED:'INVESTIGATING',RESOLVED:'CONFIRMED',FALSE_POSITIVE:'BENIGN'};
export async function changeAlertStatus(id:number,input:unknown,user:{id:number;role:string}) {
  requireSecurityAdmin(user);
  const parsed=updateSchema.safeParse(input);
  if(!parsed.success || reasons[parsed.data.status]!==parsed.data.reason)throw new AppError(422,'Trạng thái hoặc lý do không hợp lệ.');
  const d=parsed.data;
  return transaction(async()=>{
    const old=await one('SELECT * FROM security_alerts WHERE id=? FOR UPDATE',id);
    if(!old)throw new AppError(404,'Không tìm thấy cảnh báo.');
    if(old.revision!==d.revision)throw new AppError(409,'Cảnh báo đã thay đổi. Vui lòng tải lại.');
    if(old.status===d.status)return old;
    const updated=await one('UPDATE security_alerts SET status=?,revision=revision+1,updated_by=?,updated_at=now() WHERE id=? AND revision=? RETURNING *',d.status,user.id,id,d.revision);
    const requestId=securityContext.getStore()?.requestId;
    if(!requestId)throw new AppError(503,'Thiếu ngữ cảnh kiểm toán.');
    await run('INSERT INTO security_alert_history(alert_id,from_status,to_status,actor_id,request_id,reason_code,revision) VALUES(?,?,?,?,?,?,?)',id,old.status,d.status,user.id,requestId,d.reason,updated.revision);
    observeSecurity({type:'ALERT_STATUS_CHANGED',reason:d.reason,result:'SUCCESS',committedOnly:true,metadata:{alert_id:id,previous_status:old.status,status:d.status,revision:updated.revision}});
    return updated;
  });
}
export const effectiveRules=()=>monitoringConfig().rules;
