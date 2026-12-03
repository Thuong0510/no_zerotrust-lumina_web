import { newSecurityContext, observeSecurity, securityContext } from '../middleware/securityContext.js';
import { flushSecurityEvents } from './securityEventService.js';
import type { IpSource, SecurityEventType } from '../../../shared/securityMonitoring.js';
export async function recordAdapterRejection(request:Request,ip:string,source:IpSource,type:SecurityEventType,reason:string,status:number) {
  const context=newSecurityContext(request,ip,source);
  await securityContext.run(context,async()=>{observeSecurity({type,reason,result:'BLOCKED'});await flushSecurityEvents(context,status);});
  return context.requestId;
}
