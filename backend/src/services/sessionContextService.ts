import { createHmac } from 'node:crypto';
import { monitoringConfig } from '../config/securityMonitoring.js';
import { securityContext } from '../middleware/securityContext.js';
import { sessionToken } from '../middleware/sessionToken.js';

// Ignore versions and generic clients. UA is client-supplied corroboration only.
function clientClass(header: string) {
  const ua = header.slice(0, 512);
  if (/^python-requests\/[\d.]+(?:\s|$)/i.test(ua)) return 'python:requests';
  const platform = /Android/i.test(ua) ? 'android'
    : /iPhone|iPad|iPod/i.test(ua) ? 'ios'
    : /Windows NT/i.test(ua) ? 'windows'
    : /Macintosh/i.test(ua) ? 'macos'
    : /Linux/i.test(ua) ? 'linux' : undefined;
  const browser = /\bEdg(?:A|iOS)?\//i.test(ua) ? 'edge'
    : /\b(?:OPR|OPiOS)\//i.test(ua) ? 'opera'
    : /\b(?:Firefox|FxiOS)\//i.test(ua) ? 'firefox'
    : /\b(?:Chrome|CriOS)\//i.test(ua) ? 'chrome'
    : /\bVersion\/.+\bSafari\//i.test(ua) ? 'safari' : undefined;
  return platform && browser ? `${platform}:${browser}` : undefined;
}

// Called only after currentUser validates the session and resolves the actor.
export function captureSessionContext(request: Request) {
  const context = securityContext.getStore();
  if (!context?.actor) return;
  const { enabled, correlationKey } = monitoringConfig();
  if (!enabled) {
    context.sessionSampleSkip = 'MONITORING_DISABLED';
    return;
  }
  if (!correlationKey) {
    context.sessionSampleSkip = 'MISSING_CORRELATION_KEY';
    return;
  }
  if (!context.ip) {
    context.sessionSampleSkip = 'MISSING_IP';
    return;
  }
  if (context.ipSource !== 'socket' && (context.ipSource !== 'vercel' || process.env.VERCEL !== '1')) {
    context.sessionSampleSkip = 'UNTRUSTED_IP';
    return;
  }
  const client = clientClass(request.headers.get('user-agent') || '');
  const token = sessionToken(request);
  if (!client || !token) {
    context.sessionSampleSkip = client ? 'MISSING_SESSION_TOKEN' : 'UNRECOGNIZED_CLIENT';
    return;
  }
  const key = createHmac('sha256', correlationKey).update('lumina:session-context:v1:').update(token).digest('hex');
  context.sessionSample = { key, client, observedAt: new Date().toISOString() };
}
