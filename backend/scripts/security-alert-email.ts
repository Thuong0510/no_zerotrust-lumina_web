// Explicit operator command; never runs in an API request or during startup/build.
import { deliverSecurityAlertEmails } from '../src/services/securityAlertEmailService.js';
import { pool } from '../src/models/database.js';
try {
  if(process.argv[2]!=='--send')throw new Error('Use --send after configuring SMTP and SECURITY_ALERT_EMAIL_*');
  console.log(JSON.stringify(await deliverSecurityAlertEmails()));
}catch{console.error('SECURITY_ALERT_EMAIL_COMMAND_FAILED');process.exitCode=1;}
finally{await pool.end();}
