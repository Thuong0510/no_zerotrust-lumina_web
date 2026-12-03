import { z } from 'zod';
import type { DetectionRule } from '../../../shared/securityMonitoring.js';

const number = (fallback: number, max = 100000) => z.coerce.number().int().min(1).max(max).default(fallback);
const schema = z.object({
  SECURITY_MONITORING_ENABLED: z.enum(['true', 'false']).default('true'),
  SECURITY_AUTH_THRESHOLD: number(5), SECURITY_AUTH_IP_THRESHOLD: number(15),
  SECURITY_DENIAL_THRESHOLD: number(5), SECURITY_ADMIN_THRESHOLD: number(5),
  SECURITY_SIGNATURE_THRESHOLD: number(3), SECURITY_RATE_THRESHOLD: number(30),
  SECURITY_WINDOW_SECONDS: number(300, 3600), SECURITY_COOLDOWN_SECONDS: number(900, 86400),
  SECURITY_EVENTS_PER_SUBJECT_MINUTE: number(60), SECURITY_EVENTS_PER_MINUTE: number(600),
  SECURITY_ALERT_EMAIL_ENABLED: z.enum(['true', 'false']).default('false'),
  SECURITY_ALERT_EMAIL_TO: z.union([z.literal(''), z.string().email()]).default(''),
  SECURITY_CORRELATION_KEY: z.union([z.literal(''), z.string().min(32).max(256)]).default(''),
});
export function monitoringConfig() {
  const c = schema.parse(process.env);
  return {
    enabled: c.SECURITY_MONITORING_ENABLED === 'true',
    perSubject: c.SECURITY_EVENTS_PER_SUBJECT_MINUTE, perMinute: c.SECURITY_EVENTS_PER_MINUTE,
    emailEnabled: c.SECURITY_ALERT_EMAIL_ENABLED === 'true' && Boolean(c.SECURITY_ALERT_EMAIL_TO),
    emailTo: c.SECURITY_ALERT_EMAIL_TO, correlationKey: c.SECURITY_CORRELATION_KEY,
    rules: [
      ['session_context_change', 'MEDIUM', 1, 'Cùng phiên xác thực đổi dải mạng hoặc nhóm client trong 300 giây. HIGH khi cả hai tín hiệu thay đổi.'],
      ['authentication_burst', 'MEDIUM', c.SECURITY_AUTH_THRESHOLD, 'Nhiều lần xác thực thất bại trên cùng tài khoản đích.'],
      ['authentication_ip_burst', 'MEDIUM', c.SECURITY_AUTH_IP_THRESHOLD, 'Nhiều lần xác thực thất bại từ cùng IP đã xác định nguồn.'],
      ['authorization_burst', 'MEDIUM', c.SECURITY_DENIAL_THRESHOLD, 'Tài khoản bị từ chối quyền nhiều lần.'],
      ['employee_admin_probe', 'HIGH', c.SECURITY_ADMIN_THRESHOLD, 'Employee lặp lại truy cập API chỉ dành cho Admin.'],
      ['exploit_signals', 'HIGH', c.SECURITY_SIGNATURE_THRESHOLD, 'Dấu hiệu SQL/XSS/path traversal lặp lại; chưa chứng minh khai thác thành công.'],
      ['rejection_burst', 'HIGH', c.SECURITY_RATE_THRESHOLD, 'Tần suất request bị từ chối vượt ngưỡng.'],
      ['privilege_invariant', 'CRITICAL', 1, 'Thay đổi đặc quyền đã commit nhưng actor không phải Admin.'],
      ['monitoring_pressure', 'HIGH', 1, `Vượt ngân sách ${c.SECURITY_EVENTS_PER_MINUTE} sự kiện/phút; counter vẫn ghi nhận, chi tiết lặp được hạn chế.`],
    ].map(([id, severity, threshold, description]) => ({ id, severity, threshold, description,
      version: id === 'session_context_change' ? 2 : 1,
      windowSeconds: id === 'session_context_change' ? 300 : id === 'monitoring_pressure' ? 60 : c.SECURITY_WINDOW_SECONDS,
      cooldownSeconds: c.SECURITY_COOLDOWN_SECONDS })) as DetectionRule[],
  };
}
