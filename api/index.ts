// Vercel Node.js function. No listen(), migration, seeding, or local-file writes.
import { ipAddress } from '@vercel/functions';
import { dispatch } from '../backend/src/app.js';
import { vercelRequest } from '../backend/src/config/vercelRequest.js';
import { recordAdapterRejection } from '../backend/src/services/securityAdapterService.js';
export default {
  async fetch(request: Request) {
    let rewritten: Request;
    try { rewritten = vercelRequest(request); }
    catch { const id=await recordAdapterRejection(request,ipAddress(request)||'unknown','vercel','REQUEST_REJECTED','INVALID_ROUTE',400);return new Response('{"error":"Invalid API path"}', { status:400, headers:{'Content-Type':'application/json', 'Cache-Control':'no-store', 'X-Content-Type-Options':'nosniff','X-Request-ID':id} }); }
    return dispatch(rewritten, ipAddress(request) || 'unknown','vercel');
  }
};

