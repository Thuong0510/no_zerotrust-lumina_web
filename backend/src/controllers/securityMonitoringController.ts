import { z } from 'zod';
import { AppError, throttle } from '../middleware/security.js';
import { requireSecurityAdmin, monitoringAlertFilters, monitoringFilters, monitoringOverview, securityEvents, securityAlerts, securityAlertHistory, changeAlertStatus, effectiveRules } from '../services/securityMonitoringService.js';
import { one } from '../models/securityMonitoringModel.js';

export async function handleSecurityMonitoring(req:Request,user:{id:number;role:string}|null,section?:string,id?:string) {
  requireSecurityAdmin(user);
  await one("SELECT set_config('statement_timeout','3000ms',true)");
  if(!['GET','PUT'].includes(req.method))throw new AppError(405,'Phương thức giám sát không được hỗ trợ.');
  // Three dashboard resources polled every 10s use up to 270 reads per 15 minutes.
  // Keep the existing write budget and allow room for filtering and manual refreshes.
  await throttle((req.method === 'GET' ? 'monitoring-read:' : 'monitoring:')+user!.id, req.method === 'GET' ? 360 : 120);
  if(req.method==='PUT' && section==='alerts' && id) return changeAlertStatus(parseId(id),await req.json(),user!);
  if(req.method!=='GET')throw new AppError(405,'Endpoint này chỉ hỗ trợ GET.');
  const params=new URL(req.url).searchParams;
  const fields=id&&section!=='history'?[]:section==='overview'?['period','from','to']:section==='rules'?[]:section==='history'?['limit','cursor']:
    section==='events'?['period','from','to','type','severity','result','user','limit','cursor']:['period','from','to','severity','status','scope','user','limit','cursor'];
  for(const key of params.keys())if(!fields.includes(key))throw new AppError(422,'Bộ lọc không áp dụng cho endpoint này.');
  if(section==='alerts'&&!id)return securityAlerts(monitoringAlertFilters(params));
  const f=monitoringFilters(params);
  if(section==='overview'&&!id)return monitoringOverview(f);
  if(section==='rules'&&!id)return {rules:effectiveRules(),source:'backend'};
  if(section==='events') {
    if(!id)return securityEvents(f);
    if(!z.string().uuid().safeParse(id).success)throw new AppError(422,'Event ID không hợp lệ.');
    const event=await one('SELECT * FROM security_events WHERE event_id=?::uuid',id);
    if(!event)throw new AppError(404,'Không tìm thấy sự kiện.');
    return event;
  }
  if(section==='alerts') {
    const alert=await one('SELECT * FROM security_alerts WHERE id=?',parseId(id));
    if(!alert)throw new AppError(404,'Không tìm thấy cảnh báo.');
    const evidence=await one('SELECT * FROM security_events WHERE event_id=?::uuid',alert.first_event_id);
    return {alert,evidence};
  }
  if(section==='history'&&id){const alertId=parseId(id);if(!await one('SELECT 1 FROM security_alerts WHERE id=?',alertId))throw new AppError(404,'Không tìm thấy cảnh báo.');return securityAlertHistory(alertId,f);}
  throw new AppError(404,'Không tìm thấy API giám sát.');
}
function parseId(id:string){if(!/^[1-9][0-9]*$/.test(id)||!Number.isSafeInteger(Number(id))||Number(id)>2147483647)throw new AppError(422,'Alert ID không hợp lệ.');return Number(id);}
