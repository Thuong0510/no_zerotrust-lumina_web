import nodemailer from 'nodemailer';
import { monitoringConfig } from '../config/securityMonitoring.js';
import { config } from '../config/runtime.js';
import { transaction, one, run } from '../models/database.js';

export type AlertEmail={id:number;severity:string;rule_id:string};
export async function sendAlertEmail(alert:AlertEmail) {
  const c=monitoringConfig();
  if(!c.emailEnabled||!process.env.SMTP_HOST||!process.env.SMTP_FROM)throw new Error('ALERT_EMAIL_NOT_CONFIGURED');
  const transport=nodemailer.createTransport({host:process.env.SMTP_HOST,port:Number(process.env.SMTP_PORT||587),secure:process.env.SMTP_SECURE==='true',requireTLS:config.production,
    connectionTimeout:5000,greetingTimeout:5000,socketTimeout:10000,
    auth:process.env.SMTP_USER?{user:process.env.SMTP_USER,pass:process.env.SMTP_PASSWORD}:undefined});
  await transport.sendMail({from:process.env.SMTP_FROM,to:c.emailTo,subject:`LUMINA Security ${alert.severity} #${alert.id}`,
    text:`Cảnh báo ${alert.rule_id}. Điều tra tại ${new URL('/#security-monitoring/'+alert.id,config.origin).href}\nEmail không chứa IP, danh tính hoặc payload request.`});
}
export async function deliverSecurityAlertEmails(deliver:(alert:AlertEmail)=>Promise<void>=sendAlertEmail,limit=5) {
  if(!monitoringConfig().emailEnabled)return {sent:0,unknown:0};
  let sent=0,unknown=0;
  for(let i=0;i<Math.min(Math.max(limit,0),20);i++) {
    const alert=await transaction(async()=>{
      const row=await one(`SELECT a.id,a.severity,a.rule_id FROM security_email_outbox o JOIN security_alerts a ON a.id=o.alert_id
        WHERE o.status='PENDING' ORDER BY o.created_at,o.alert_id FOR UPDATE OF o SKIP LOCKED LIMIT 1`);
      if(row)await run("UPDATE security_email_outbox SET status='SENDING',claimed_at=now() WHERE alert_id=?",row.id);
      return row as AlertEmail|null;
    });
    if(!alert)break;
    try {await deliver(alert);await run("UPDATE security_email_outbox SET status='SENT',sent_at=now() WHERE alert_id=?",alert.id);sent++;}
    catch {await run("UPDATE security_email_outbox SET status='UNKNOWN' WHERE alert_id=?",alert.id);unknown++;}
  }
  // SENDING left by a process crash is also deliberately not auto-retried.
  return {sent,unknown};
}
