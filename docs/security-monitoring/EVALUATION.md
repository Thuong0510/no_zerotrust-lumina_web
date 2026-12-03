# Đánh giá module Security Monitoring

Phạm vi: kiểm chứng chức năng trong môi trường local, không đo độ an toàn của production, không so sánh Zero Trust theo yêu cầu cập nhật của người dùng.

## Nguồn bằng chứng

- [Manifest, lệnh chạy và hash source](evidence/local/manifest.json).
- [Unit expected/actual](evidence/local/monitoring-unit.json).
- [Integration expected/actual và số liệu fixture](evidence/local/monitoring-integration.json).
- [UI expected/actual](evidence/local/monitoring-ui.json).
- [Output toàn bộ regression](evidence/local/npm-test.txt).
- [Browser QA](evidence/browser/results.json), [desktop](evidence/browser/desktop.png), [mobile](evidence/browser/mobile.png).

Chỉ coi một lần kiểm thử đạt khi command exit code=0, input source không thay trong lúc chạy và case có actual/PASS trong JSON. Manifest giữ hash để đối chiếu. Thay đổi source sau đó cần chạy lại những phần liên quan; ảnh UI không thay thế kiểm thử backend.

TC-MON-01,02,04–11 được kiểm tra bằng API thật/SQL trên PGlite và UI fixture phù hợp. TC-MON-03 và12 liên quan Cloudflare/JWT được SKIPPED. Fault injection CRITICAL, lỗi collector và SMTP không phải sự cố xảy ra ngoài thực tế.

## Lần chạy đã hoàn thành ngày 30/11/2026

`npm test` hoàn tất lúc 15:14:13 giờ Việt Nam, exit code 0; manifest xác nhận input không đổi và ghi SHA-256 của 109 source/config files. Build/typecheck và toàn bộ suite nghiệp vụ hiện có đều đạt. Build vẫn có cảnh báo chunk >500 kB (không làm build thất bại); chưa thực hiện dependency audit mới.

| Suite mới | PASS | FAIL | SKIPPED |
| --- | ---: | ---: | ---: |
| Unit | 22 | 0 | 0 |
| Integration/PGlite | 32 | 0 | 2 |
| UI/jsdom | 14 | 0 | 0 |
| Browser/Edge desktop, mobile, Employee | 3 | 0 | 0 |

| Case | Expected | Actual ghi nhận | Kết quả |
| --- | --- | --- | --- |
| TC-MON-01 | 401 + failed login event, không giả actor | 401, AUTH_LOGIN_FAILED, actor NULL, target 6 | PASS |
| TC-MON-02 | Employee bị 403 và có denial | 403, actor 2, admin_only=true | PASS |
| TC-MON-03 | Ngoài phạm vi | Không triển khai Cloudflare/JWT | SKIPPED |
| TC-MON-04 | 5 failures →MEDIUM | MEDIUM, occurrence_count=5 | PASS |
| TC-MON-05 | 3 repeated signals →HIGH, không CRITICAL | HIGH, count=3; CRITICAL=0 tại thời điểm kiểm tra | PASS |
| TC-MON-06 | Admin đọc API và mở dashboard | API 200/source backend/timeline; UI và browser đạt | PASS |
| TC-MON-07 | Employee/Guest 403, anonymous 401; UI bị chặn | 403/403/401; menu ẩn và Access Denied | PASS |
| TC-MON-08 | Đổi status + history atomically | 200, NEW→ACKNOWLEDGED, Admin 1; stale revision→409 | PASS |
| TC-MON-09 | Canary password/cookie/CSRF/raw query không có trong log | Không tìm thấy các canary đã kiểm tra | PASS |
| TC-MON-10 | Aggregate và timeline khớp SQL fixture | 18 events, 5 blocked requests, 4 unauthorized, timeline sum 18 | PASS |
| TC-MON-11 | Không nhân đôi alert; vẫn chặn; có suppression | Alert 1→1, concurrent requests đều bị chặn, có suppressed counter | PASS |
| TC-MON-12 | Ngoài phạm vi | Không ingest hoặc giả lập nguồn Edge thành log thật | SKIPPED |

Snapshot đánh giá cuối fixture (khác thời điểm TC-MON-10): 51 quan sát, 47 events lưu, 4 chi tiết bị hạn chế; 7 alerts gồm 3 MEDIUM, 3 HIGH và 1 CRITICAL **được fault-inject riêng**. Trung bình từ tín hiệu đầu đến detection là 1.119 giây, lớn nhất 1.707 giây trong fixture; không dùng các số này làm cam kết hiệu năng. Các trường detection rate, false positive rate và real attack attempts vẫn là null.

Các kiểm tra bổ sung đạt gồm rollback independence, expiry, IP/header provenance, silent permission probes, ownership 404 ambiguity, pagination/bounded filters, cooldown expiry, request completion khác thứ tự, lỗi telemetry không thay enforcement, fallback redaction, SMTP claim/dedup/uncertain delivery và quyền database append-only. Retention SQL chỉ chạy trên DB tạm. Lock contention PostgreSQL thật và live SMTP/TLS chưa được xác minh.

## Kết quả định lượng có thể đọc từ integration report

Trường `evaluation` ghi snapshot cuối fixture: số events đã lưu, alerts theo rule/severity, observed/persisted/suppressed và thời gian từ tín hiệu correlation đầu tiên đến lúc tạo alert. Timestamp cooldown bị cố tình thay đổi trong fixture được loại khỏi timing aggregate.

Số lượng events/alerts phụ thuộc bộ fixture và rule; không dùng tổng log lớn hơn làm bằng chứng hệ thống an toàn hơn. Tỷ lệ unit/integration tests đạt không phải Detection Rate. Dataset local không đại diện phân bố traffic thật nên `detectionRate`, `falsePositiveRate`, `realAttackAttempts` được để `null`.

## Quy trình thực nghiệm có gán nhãn sau này

Tạo một manifest riêng cho mỗi run: commit, schema/database test, cấu hình rule/version, thời gian UTC, môi trường và giới hạn quan sát. Không thay policy production để thực nghiệm.

Với mỗi attempt ghi `run_id`, `attempt_id`, scenario, nhãn ATTACK/BENIGN do người đánh giá xác lập, kết quả kỳ vọng, timestamp bắt đầu/kết thúc, status, kết quả kiểm tra tài nguyên/side effect, request ID, event/alert IDs và enforcement layer đã xác minh. Request/alert ID là định danh liên kết; một attempt có thể có nhiều events/rules, phải dedup trước tính toán. Không lưu token/cookie/password vào dataset.

| Chỉ số | Định nghĩa và điều kiện |
| --- | --- |
| Total Attack Attempts | Số attempt có nhãn ATTACK; không phải tổng events hoặc HTTP lỗi |
| Blocked Attack Attempts | Attack attempt không đạt hành động trái phép và có bằng chứng chặn ở layer xác định |
| Successful Unauthorized Access | Attempt đã xác minh có dữ liệu/side effect vượt quyền; HTTP 200 đơn thuần không đủ |
| Detection Rate | TP/(TP+FN), theo attempt có nhãn; loại dữ liệu UNKNOWN khỏi mẫu số và báo số bị loại |
| Alert Generation Rate | Số alert liên kết attack attempts / số attack attempts; báo đơn vị alerts/attempt, có thể >1 do nhiều rules |
| False Positive Rate | FP/(FP+TN) trên benign attempts có nhãn độc lập; trạng thái FALSE_POSITIVE do Admin gán chưa tự đủ làm ground truth |
| Time to Detect | Lần tạo alert đầu tiên trừ thời điểm bắt đầu attempt/campaign đã định nghĩa; báo median/p95 và mẫu chưa phát hiện riêng |
| Enforcement Layer | BACKEND/APPLICATION từ nguồn backend quan sát được; những layer chưa có dữ liệu để UNKNOWN/N/A |

Đối chứng phải giữ cùng nghiệp vụ, RBAC, dataset, workload, khoảng quan sát và phiên bản detection; ghi khác biệt cấu hình. Không tự dựng dữ liệu cho request không quan sát được. Hiện module chỉ có nguồn backend; phần thu thập Edge và so sánh Zero Trust nằm ngoài phạm vi đã duyệt.

## Giới hạn và bước vận hành tiếp theo

- Triển khai migration/quyền, deploy, SMTP live và smoke test trên hạ tầng thật cần operator thực hiện theo hướng dẫn. Agent chưa thao tác các môi trường đó.
- Collector best effort có deadline/fallback, chưa có external durable queue; phải theo dõi khoảng trống log.
- Fixed UTC buckets có blind spot tại ranh giới; IP proxy có thể đại diện nhiều người; chữ ký đơn giản cần hiệu chỉnh bằng traffic được phép thu thập.
- Budgets chống tăng chi tiết/cardinality, không chứng minh chịu được DoS. Cần load test riêng trên môi trường được cấp phép để chọn ngân sách, timeout, pool và retention.
- Không khẳng định đã kiểm toán toàn bộ ứng dụng hoặc đạt tỷ lệ phát hiện cụ thể từ các bài kiểm thử này.
