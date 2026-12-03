# Security Monitoring, Audit Logging & Alert Management

Module bổ sung cho LUMINA MVC hiện tại: React/Vite, Node Request/Response, PostgreSQL/pg, opaque session, RBAC và kiểm tra ownership. Theo phạm vi đã được duyệt, **không tích hợp Zero Trust, Cloudflare Access/Worker hoặc JWT**. Không có migration/deploy tự động vào production.

## Các thành phần đã triển khai

- Admin → Security Monitoring (`#security-monitoring`): sáu chỉ số, timeline 24h/7d/30d, phân bố severity, top tài khoản/endpoint bị từ chối, bảng events và alerts có filter/cursor pagination, chi tiết bằng chứng và lịch sử trạng thái.
- Collector theo request, metadata allowlist, request UUID do server tạo, snapshot actor/role, IP provenance, endpoint template, UTC timestamps và reason code.
- Authentication success/failure/logout, session malformed/invalid/expired, account blocked, unauthenticated access, RBAC denial, CSRF/Origin/method/Content-Type/size/rate rejection, ownership không truy cập được, đổi role/permission/password/recovery email và alert status.
- Rule engine PostgreSQL, chống tạo trùng giữa nhiều instance, cooldown, giới hạn chi tiết log lặp và notification audience Admin cho HIGH/CRITICAL.
- Email SMTP tùy chọn qua outbox và lệnh operator, mặc định tắt. Không gửi SMTP trong request nghiệp vụ.

## Luồng thu thập và độ tin cậy

`adapter → dispatch/context → transaction nghiệp vụ → controller/services → commit/rollback → collector transaction riêng → counter/rule → event/alert/history → monitoring API → dashboard`.

`AsyncLocalStorage` chỉ giữ context của request; counter, cooldown và alert nằm trong PostgreSQL. Permission probes (`hasPermission`, lựa chọn entity trong search) không được ghi thành denial. Controller chỉ ghi lỗi phân quyền thực sự kết thúc request. Không phân loại bằng nội dung thông báo lỗi.

Collector chạy sau khi transaction nghiệp vụ kết thúc. Event chỉ dành cho thay đổi thành công bị bỏ nếu request rollback; denial vẫn được lưu. Alert status và history được lưu atomically trong transaction nghiệp vụ. Sự kiện phụ `ALERT_STATUS_CHANGED` được ghi sau commit.

Pool telemetry độc lập tối đa **1 connection/process**, thêm vào `DATABASE_POOL_MAX` của business pool. Pool có connection timeout 500ms, query timeout 1500ms; transaction telemetry có statement timeout 750ms, lock timeout 250ms và deadline kiểm tra giữa các câu SQL. Flush ngừng nhận event tiếp theo sau ngân sách 2s, ưu tiên audit thay đổi đã commit. Đây là giới hạn best effort, không phải bảo đảm thời gian tuyệt đối khi OS/network treo.

Khi ghi log lỗi/không xác nhận được commit hoặc vượt deadline, collector dùng fallback `SECURITY_MONITORING_WRITE_FAILED`, tối đa một lần/phút/process; không thay quyết định xác thực/phân quyền. Generic API rejection console cũng có ngân sách 30 dòng/phút/process. Theo dõi fallback tại nền tảng hosting để biết khoảng trống dữ liệu. Không cam kết không mất event khi database/process gặp sự cố; không có durable queue ngoài PostgreSQL.

### Danh tính, IP và dữ liệu nhạy cảm

- Actor là session đã được backend xác thực. Login identifier chưa xác thực là target; event failed login không tự gán role của target cho actor.
- Target user ID chỉ lưu khi backend đã tìm thấy tài khoản. Identifier không tồn tại chỉ dùng HMAC nếu đã cấu hình `SECURITY_CORRELATION_KEY`; raw identifier không được lưu trong security tables.
- Local Node dùng socket peer; Vercel adapter dùng platform `ipAddress()`. Header client `x-lumina-client-ip` bị thay thế. Không khôi phục IP từ `X-Forwarded-For`, `CF-Connecting-IP` hay email/JWT header do client gửi.
- `ip_source=socket/vercel`, `ip_confidence=PEER/PLATFORM`. Đây không bảo đảm IP người dùng cuối nếu có reverse proxy. Không xác định được nguồn thì `source_ip=NULL`, không correlation mọi người dùng vào một IP `unknown`.
- Event chỉ có nguồn `backend`, layer `BACKEND` hoặc `APPLICATION`. Request chưa đến backend không được tạo thành event.
- Không lưu body, raw URL/query string, password/hash, token/hash, cookie, Authorization/CSRF header, reset link, secret, tên/email tùy ý hoặc stack/error object.
- Metadata chỉ có các key đã định nghĩa; giá trị chuỗi giới hạn và chỉ nhận dạng code. Status history dùng reason enum, không nhận ghi chú tự do có thể chứa secret. Endpoint lưu template; event detail cũng không trả dữ liệu request gốc.

### Phân biệt signal, denial và attack

- Anonymous bootstrap và public storefront hợp lệ không phải security denial.
- Ownership 404 được ghi `NOT_FOUND_OR_NOT_OWNED`, không tự kết luận tài nguyên của người khác hoặc cộng vào unauthorized attempts.
- Không biến mọi 400/401/403/404 thành tấn công. Lỗi validation thông thường vẫn do luồng hiện có xử lý.
- Scanner giới hạn path (1024 ký tự), query `q` (256 ký tự) và root JSON `name/sku` (256 ký tự, chỉ body <=32 KiB). Không quét auth fields, mô tả tự do hoặc file. Mọi payload đều bị loại khỏi log.
- Một SQL/XSS/traversal signature chỉ là MEDIUM event. Repeated signatures có thể tạo HIGH alert; không khẳng định khai thác thành công và không thay validation/parameterized SQL hay chính sách chặn hiện tại.
- CRITICAL chỉ từ hook audit nội bộ báo thay đổi đặc quyền đã commit, `admin_only=true`, actor đã xác thực không phải Admin. HTTP 200 hoặc chuỗi đáng ngờ không đủ. Regression chỉ kiểm tra đường này bằng **fault injection có ghi nhãn**, không phải bằng chứng hệ thống thật bị vượt quyền.

## Migration và quyền database — operator thực hiện khi sẵn sàng

SQL mới đầy đủ: [`005_security_monitoring.sql`](../database/migrations/005_security_monitoring.sql). Migration additive tạo 5 bảng:

| Bảng | Vai trò / quyền runtime |
| --- | --- |
| `security_events` | Append-only, SELECT/INSERT; không UPDATE/DELETE |
| `security_alerts` | SELECT/INSERT; UPDATE chỉ các cột trạng thái/revision/actor/thời gian/occurrence/evidence pointer |
| `security_alert_history` | Append-only, SELECT/INSERT; không UPDATE/DELETE |
| `security_detection_state` | Counter theo bucket, SELECT/INSERT/UPDATE; không DELETE |
| `security_email_outbox` | Claim/delivery state, SELECT/INSERT/UPDATE; không DELETE |

Các bảng bật RLS; chỉ role backend có server-only policy. Runtime không có quyền DROP/TRUNCATE hoặc sửa rule/severity của alert. App luôn kiểm tra Admin trước đọc monitoring, dù người dùng có tự sửa request/frontend. RLS không tự biết user session ứng dụng và không thay authorization phía server. DBA/owner vẫn có thể sửa dữ liệu; đây không phải kho log chống sửa bởi DBA.

Migration cấp quyền tối thiểu nếu `lumina_app` đã tồn tại. `db:role` cũng được cập nhật để broad grants không vô tình mở lại quyền sửa/xóa audit khi chạy lại. Schema ứng dụng phải tiếp tục không được expose qua Supabase Data API. Migration 001–004 được giữ nguyên checksum.

Quy trình trên database thật, **chưa được agent thực hiện**:

1. Review SQL mới, backup, xác định đúng project/schema và connection quản trị. Thử trên bản sao riêng trước.
2. Operator dùng migration runner `npm run db:migrate` với connection quản trị. Không seed lại dữ liệu hiện có. Runner áp dụng migration chưa chạy và kiểm tra checksum.
3. Operator dùng `npm run db:role` để cập nhật quyền; chuyển lại runtime connection trước chạy ứng dụng.
4. Cấu hình các biến dưới đây và triển khai code bằng quy trình riêng đã được cho phép.
5. Smoke test bằng tài khoản thử: Admin xem dashboard, Employee bị 403, failed login tạo event, alert đổi trạng thái có history. Kiểm tra fallback log.

Trước migration, nghiệp vụ cũ vẫn giữ quyết định truy cập; ghi telemetry có thể fallback và monitoring API trả 503 thiếu schema. Không coi dashboard có dữ liệu cũ là bằng chứng collector đang ghi thành công.

## Cấu hình

Các giá trị chỉ ở backend, không dùng biến `VITE_*`. Mẫu đã thêm vào `.env.example` và `.env.vercel.example`; `.env` hiện có không bị chỉnh sửa.

| Biến | Mặc định |
| --- | --- |
| `SECURITY_MONITORING_ENABLED` | `true` |
| `SECURITY_AUTH_THRESHOLD` | 5 failures/target/window |
| `SECURITY_AUTH_IP_THRESHOLD` | 15 failures/IP/window |
| `SECURITY_DENIAL_THRESHOLD` | 5 denials/user/window |
| `SECURITY_ADMIN_THRESHOLD` | 5 Employee Admin probes/user/window |
| `SECURITY_SIGNATURE_THRESHOLD` | 3 signature events/subject/window |
| `SECURITY_RATE_THRESHOLD` | 30 blocked events/subject/window |
| `SECURITY_WINDOW_SECONDS` | 300; 1–3600 |
| `SECURITY_COOLDOWN_SECONDS` | 900; 1–86400 |
| `SECURITY_EVENTS_PER_SUBJECT_MINUTE` | 60 |
| `SECURITY_EVENTS_PER_MINUTE` | 600 |
| `SECURITY_CORRELATION_KEY` | trống; nếu dùng, secret random >=32 ký tự |
| `SECURITY_ALERT_EMAIL_ENABLED` | `false` |
| `SECURITY_ALERT_EMAIL_TO` | trống; email operator cố định |

Rule thresholds/budgets phải là số nguyên dương; cấu hình sai bị validation từ chối. HMAC key cần giống giữa các instance để correlation ổn định; rotation tạo một giai đoạn correlation mới. Không có key thì vẫn correlation theo target user ID và IP đáng tin.

Rule nằm trong source có version, không nhận code/rule do client gửi. `monitoring_pressure` là HIGH khi có ít nhất một event vượt ngân sách global/phút; counter global vẫn tăng. Endpoint `/rules` trả ngưỡng hiệu lực.

Cửa sổ là **bucket UTC cố định**, không rolling window: 5 phút tương ứng `[00:00,00:05)`, `[00:05,00:10)`... Hành vi trải qua ranh giới có thể không đạt ngưỡng; unit test có kiểm tra biên. Khi đổi ý nghĩa rule, tăng version. Cooldown được tính từ `detected_at` của alert gần nhất; transaction lock theo rule/subject chống race. Alert đã RESOLVED/FALSE_POSITIVE không tự mở lại trong cooldown, nhưng số lần/lần cuối vẫn cập nhật; sau cooldown có thể tạo alert mới.

`rejection_burst` đo tần suất **event bị từ chối** và không bao gồm monitoring polling; chưa đo toàn bộ request rate thành công. Log budgets giới hạn dung lượng/cardinality, không thay WAF/rate enforcement hay chống DDoS. Essential audit change events và CRITICAL không bị sampling theo ngân sách chi tiết; vẫn có thể mất khi persistence lỗi/deadline.

## API và ý nghĩa số liệu

Mọi route yêu cầu Active Admin; GET kiểm tra lại session mỗi lần. PUT dùng CSRF. Mỗi Admin có ngân sách 360 GET và 120 PUT trong 15 phút. Query có statement timeout 3s, filter validation, khoảng thời gian có giới hạn tối đa 30 ngày, mặc định 25 / tối đa 100 dòng, cursor pagination và parameterized SQL.

| Method / route dưới `/api/security-monitoring` | Chức năng |
| --- | --- |
| `GET /overview?period=24h` | Tổng quan với `period`, `from`, `to`. `eventDistribution` thống kê sự kiện và `distribution` thống kê cảnh báo. |
| `GET /events` | Time/type/severity/result/user + limit/cursor; user khớp actor hoặc target |
| `GET /events/:uuid` | Chi tiết event |
| `GET /alerts` | `period`, `from`, `to`, `severity`, `status`, `user`, `limit`, `cursor`. Dùng `period=all` để bỏ giới hạn thời gian và `scope=open` để chỉ lấy cảnh báo đang mở. |
| `GET /alerts/:id` | Alert và event bằng chứng đầu |
| `GET /history/:id` | Lịch sử, limit/cursor |
| `PUT /alerts/:id` | `{status,revision,reason}`; optimistic concurrency, stale revision →409 |
| `GET /rules` | Rule/version/ngưỡng hiệu lực |

Trạng thái/lý do: NEW/REOPENED, ACKNOWLEDGED/INVESTIGATING, RESOLVED/CONFIRMED, FALSE_POSITIVE/BENIGN. No-op status không thêm history; request retry với revision cũ trả 409 để client tải lại. Không có event ingestion, delete hoặc severity-edit API công khai.

- Total events là **số event đã lưu**. Alerts là số alert tạo trong kỳ.
- Bảng Alerts có bộ lọc riêng và mặc định lấy NEW, ACKNOWLEDGED trên toàn bộ thời gian. Khi chọn một kỳ, bảng lọc theo khoảng quan sát từ `first_seen_at` đến `last_seen_at`. Overview đếm cảnh báo theo `detected_at`.
- Blocked/failed authentication/unauthorized là **distinct request ID** trong những event phù hợp đã lưu; không đếm một request hai lần vì có nhiều event.
- Blocked áp dụng event `result=BLOCKED`; failed credentials có `result=FAILURE` được thống kê riêng. Các số này không phải attack ground truth.
- Overview dùng một SQL statement/MVCC snapshot. Timeline và phân bố severity của Events đếm bản ghi từ `lumina.security_events` theo `occurred_at`. Phân bố severity của Alerts đếm bản ghi từ `lumina.security_alerts` theo `detected_at`. Cả hai phân bố trả đủ bốn mức, kể cả khi số đếm bằng 0. Thời gian `[from,to)` lưu UTC, chart hiển thị múi giờ trình duyệt.
- Volume `observed/persisted/suppressed` là counter collector theo phút, **không áp dụng filter bảng**; boundary phút và retention có thể lệch chút so với exact event timestamps. Counter không bao gồm event bị mất trước khi transaction telemetry commit.
- Overview và trang đầu Events/Alerts tự cập nhật mỗi 10 giây khi tab hiển thị. Các trang tiếp theo giữ cursor để điều tra và hỗ trợ cập nhật thủ công. Tab ẩn dừng/hủy request. Có cancellation, timeout 12s, exponential backoff, Retry-After và dừng retry với lỗi filter/quyền. Lỗi giữ dữ liệu lần thành công trước kèm thông báo; không giả thành số 0.

## Email và notification

HIGH/CRITICAL mới tạo một notification audience Admin trong cùng transaction tạo alert. Nội dung chỉ có rule/severity/alert ID; không chứa IP/identity/payload. Thông báo có thể được đọc/xóa trong module cũ, nhưng alert/history vẫn là nguồn dữ liệu chính.

Để dùng email, operator cấu hình SMTP hiện có, email đích và bật `SECURITY_ALERT_EMAIL_ENABLED=true`, rồi chủ động chạy:

```sh
npm run security:email -- --send
```

Không chạy lệnh này trong build/startup/API. Chưa tạo cron/scheduler. Outbox unique theo alert; concurrent sender dùng row lock/claim và mỗi lần xử lý tối đa 5 alert. Claim SENDING được commit **trước** SMTP. Delivery xác nhận →SENT; delivery lỗi/không rõ →UNKNOWN; process crash có thể để lại SENDING. Không tự resend UNKNOWN/SENDING vì SMTP không có exactly-once guarantee. Operator kiểm tra delivery trước khi quyết định retry thủ công. Cooldown rule giúp tránh email cho mỗi request trong cùng episode.

## Retention và vận hành

[`security-retention.sql`](../database/security-retention.sql) là SQL **bảo trì thủ công bằng quyền quản trị**, không được app chạy: giữ volume 30 ngày, state khác 2 ngày; xóa theo batch alert đã đóng >180 ngày và history/outbox tương ứng; events >30 ngày chỉ xóa khi không còn được alert tham chiếu. Open alerts được giữ đến khi operator xử lý. Script hiện dùng schema `lumina`, cần thay nếu deployment dùng schema khác.

Theo dõi `pg_total_relation_size`, số event/ngày, suppressed counters, fallback và tuổi open alerts trước khi chốt retention. Index phục vụ time pagination, user/IP correlation, alert status/severity, history và state expiry. Dọn dữ liệu không tự thu nhỏ file PostgreSQL ngay; vacuum/capacity theo chính sách DB. Không có job maintenance hay quota dịch vụ nào được tự cấu hình.

## Kiểm thử và bằng chứng

```sh
npm run test:monitoring
npm run security:evidence
# Browser visual QA tùy chọn: build trước, có Edge/Chrome local
npm run test:monitoring:browser
```

`security:evidence` chạy `npm test` (build/typecheck + toàn bộ suites hiện có và monitoring), ghi expected/actual/PASS/FAIL, stdout, checksum và hash input source vào `docs/security-monitoring/evidence/local/`. Harness chỉ dùng PGlite loopback, không đọc `.env` cho backend tests, không dùng cloud/SMTP thật. Case Cloudflare/JWT được SKIPPED theo scope, không ghi PASS.

UI tests dùng jsdom, mock API/timer; browser QA dùng built frontend và server fixture local, lưu desktop/mobile screenshots và kiểm tra không tràn ngang cùng màn hình Employee bị từ chối. Các screenshot có **dữ liệu QA mô phỏng**, không dùng làm bằng chứng tấn công thực tế.

Xem [`EVALUATION.md`](security-monitoring/EVALUATION.md) và báo cáo JSON gốc. Những phần chưa được suy ra từ test local: Supabase/Vercel/SMTP live, TLS live, throughput/load lớn, lock timeout trên PostgreSQL thật. PGlite Socket serialize transactions; bài kiểm tra availability giả lập lỗi connection telemetry thay vì khẳng định đã đo lock contention production.
