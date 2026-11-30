# Chính sách quyền riêng tư của OpenGuard Kids

Phiên bản 1.1, ngày 30/11/2026. Áp dụng cho CONTRACT v1.7. Các thay đổi so với bản 1.0 được liệt kê ở mục "Lịch sử sửa đổi" cuối tài liệu.

Tài liệu này dành cho cả phụ huynh và các bạn nhỏ. Chúng tôi cố viết ngắn gọn, dễ hiểu và nói đúng những gì phần mềm làm.

## Tóm tắt

- OpenGuard Kids giúp bố mẹ đặt giới hạn thời gian dùng máy tính và chặn một số ứng dụng, trang web không phù hợp.
- Phần mềm chỉ ghi lại **siêu dữ liệu** (tên ứng dụng, tên miền, thời lượng). Nó **không** ghi nội dung con bạn đọc, viết hay xem.
- Phần mềm hoạt động **công khai**. Máy của con luôn hiển thị rằng nó đang được quản lý. Không có chế độ ẩn.
- Nhật ký hoạt động (sự kiện) tự động bị xóa sau **90 ngày**.
- Phụ huynh có thể xóa toàn bộ dữ liệu của con bất cứ lúc nào.

## 1. Chúng tôi lưu những gì, để làm gì, giữ bao lâu, ai xem được

Cách đọc bảng:

- "Phụ huynh" là tài khoản phụ huynh sở hữu hồ sơ của đứa trẻ đó. Phụ huynh này không xem được dữ liệu của gia đình khác.
- "Trẻ" là màn hình xem chỉ-đọc "Hôm nay em đã dùng gì" (phiên `child-view`), mở từ chính máy của trẻ bằng một vé dùng một lần, chỉ thấy dữ liệu của chính mình.
- "Quản trị" là vai trò `admin`. Vai trò này chỉ dùng để vận hành hệ thống và hỗ trợ. Mỗi lần truy cập dữ liệu của một gia đình đều phải được ghi vào `audit_log`.
- "Không ai" nghĩa là dữ liệu chỉ được lưu dưới dạng băm hoặc mã hóa. Cả phụ huynh và quản trị đều không đọc được giá trị gốc.

### 1.1. Nhật ký sự kiện (bảng `events`)

Mỗi sự kiện có đúng 7 trường, không thêm trường nào khác.

| Dữ liệu                                                                                                                                                          | Mục đích                                                                                                                  | Thời gian lưu           | Ai xem được                |
| ------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------- | ------------------------- | ----------------------------- |
| `ts`: thời điểm xảy ra sự kiện (mili giây, UTC)                                                                                                           | Sắp xếp theo thời gian, tính thời gian dùng máy trong ngày, hiển thị báo cáo                                     | 90 ngày, tự động xóa | Phụ huynh; trẻ (của mình) |
| `device_id`: mã của máy tạo ra sự kiện                                                                                                                     | Biết sự kiện đến từ máy nào khi nhà có nhiều máy; kiểm tra sự kiện gửi lên khớp với máy đã đăng ký  | 90 ngày, tự động xóa | Phụ huynh                    |
| `child_id`: mã của trẻ                                                                                                                                        | Gắn sự kiện với đúng hồ sơ trẻ để phụ huynh chỉ xem dữ liệu con mình và để xóa dữ liệu theo từng trẻ | 90 ngày, tự động xóa | Phụ huynh                    |
| `type`: loại sự kiện (mở ứng dụng, đóng ứng dụng, truy cập tên miền, bị chặn, cảnh báo hết giờ, bị khóa, xin mở khóa, được cộng giờ) | Cho biết điều gì đã xảy ra, để tính giờ và giải thích vì sao máy bị khóa hoặc chặn                       | 90 ngày, tự động xóa | Phụ huynh; trẻ (của mình) |
| `subject`: tên chương trình (ví dụ `chrome.exe`), tên miền gốc (ví dụ `youtube.com`), mã lý do khóa, hoặc rỗng. Xem mục 5                   | Cho biết ứng dụng hoặc trang nào bị tính giờ hoặc bị chặn; phụ huynh dùng để chỉnh quy tắc                  | 90 ngày, tự động xóa | Phụ huynh; trẻ (của mình) |
| `duration_sec`: số giây (thời gian dùng ứng dụng, số giây còn lại khi cảnh báo, số giây được cộng thêm; các loại khác bằng 0)             | Tính tổng thời gian dùng máy và hạn mức hằng ngày                                                                  | 90 ngày, tự động xóa | Phụ huynh; trẻ (của mình) |
| `policy_id`: mã bộ quy tắc đang áp dụng khi sự kiện xảy ra                                                                                              | Cho biết sự kiện được tạo theo quy tắc phiên bản nào, để phụ huynh hiểu vì sao có chặn hoặc khóa         | 90 ngày, tự động xóa | Phụ huynh                    |

Lưu ý về `subject` của sự kiện `domain_query`: đây là **tên miền gốc** của các trang con đã truy cập (ví dụ `youtube.com`), nên về thực chất là lịch sử duyệt web ở mức tên miền. Chúng tôi chỉ lưu tên miền gốc, không lưu địa chỉ đầy đủ (xem mục 2).

Giới hạn ghi nhận `domain_query`: tối đa 1 sự kiện/tên miền/60 giây; tên miền bị chặn ghi là `blocked_domain`; tên miền miễn chặn không ghi.

### 1.2. Bộ quy tắc, lệnh và yêu cầu của trẻ

| Dữ liệu                                                                                                                                                                                               | Mục đích                                                                                                                                                                                          | Thời gian lưu                                                                                                                                                                          | Ai xem được                                                                          |
| ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------- |
| `policies`: bộ quy tắc đã ký (`policy_id`, `version`, `child_id`, `body_json`, `created_at`, `created_by`). Gồm hạn mức giờ, lịch cho phép, quy tắc ứng dụng và tên miền | Máy của trẻ tải và kiểm tra chữ ký để áp dụng đúng quy tắc; phụ huynh xem lại quy tắc đã đặt. Nội dung được lưu nguyên văn vì chữ ký chỉ đúng với văn bản gốc | Phiên bản mới nhất: tới khi bị xóa. Các phiên bản cũ: xóa theo quy tắc ở ghi chú ngay dưới bảng này (vì `events.policy_id` trỏ về đây) | Phụ huynh; máy của trẻ nhận bản của mình; trẻ xem quy tắc áp dụng cho mình |
| `commands`: lệnh đã ký gửi tới máy (`command_id`, `device_id`, `type`, `status`, `issued_by`, `issued_at`, `expires_at`, `delivered_at`, `applied_at`, `body_json`)        | Gửi các lệnh khóa ngay, mở khóa, cộng giờ, xóa dữ liệu; theo dõi lệnh đã tới và đã được thực hiện chưa; chứng minh ai đã ra lệnh                                        | 90 ngày sau khi lệnh hết hạn                                                                                                                                                         | Phụ huynh đã ra lệnh; Quản trị khi hỗ trợ                                       |
| `child_requests`: trẻ xin thêm giờ hoặc xin mở một trang/ứng dụng (`request_id`, `child_id`, `device_id`, `kind`, `status`, `created_at`, `decided_at`, `decided_by`)         | Để phụ huynh nhận, duyệt hoặc từ chối yêu cầu                                                                                                                                              | 90 ngày sau khi được quyết định                                                                                                                                                   | Phụ huynh; trẻ (yêu cầu của mình)                                                 |
| `child_requests.subject`: tên ứng dụng hoặc tên miền trẻ xin mở (rỗng nếu xin thêm giờ)                                                                                                   | Để phụ huynh biết trẻ muốn mở gì                                                                                                                                                             | 90 ngày sau khi được quyết định                                                                                                                                                   | Phụ huynh; trẻ (của mình)                                                           |
| `child_requests.response_note`: lời nhắn của phụ huynh khi trả lời                                                                                                                              | Để phụ huynh giải thích quyết định cho con                                                                                                                                                   | 90 ngày sau khi được quyết định                                                                                                                                                   | Phụ huynh; trẻ (của mình)                                                           |

**Cách xóa các bộ quy tắc cũ.** Mỗi lần phụ huynh lưu thay đổi sẽ tạo ra một phiên bản mới; phiên bản cũ không bao giờ bị sửa. Một phiên bản cũ chỉ bị xóa khi đồng thời thỏa hai điều kiện: (1) không còn sự kiện nào trong hệ thống tham chiếu tới nó, và (2) đã có một phiên bản mới hơn được tạo cách đây hơn 90 ngày. Điều kiện thứ hai để một máy đang tắt hoặc mất mạng, còn giữ các sự kiện chưa gửi mang mã của phiên bản cũ, vẫn gửi được khi có mạng lại mà không bị từ chối và mất dữ liệu. Phiên bản mới nhất không bao giờ bị xóa tự động.

### 1.3. Nhật ký kiểm toán (bảng `audit_log`)

| Dữ liệu                                                                                       | Mục đích                                                                                                                                                                    | Thời gian lưu                    | Ai xem được                                            |
| ----------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ---------------------------------- | --------------------------------------------------------- |
| `audit_log`: `ts`, `actor_type`, `actor_id`, `action`, `target_type`, `target_id` | Ghi lại ai đã làm gì (đăng nhập, đổi quy tắc, ra lệnh, xóa dữ liệu, truy cập của quản trị) để phát hiện truy cập trái phép và giải trình | 12 tháng | Phụ huynh xem các mục về gia đình mình; trẻ xem các mục thay đổi quy tắc áp dụng cho mình; Quản trị |
| `audit_log.ip`: địa chỉ IP của người thao tác (có thể rỗng) | Phát hiện đăng nhập bất thường; cho phụ huynh và trẻ biết thay đổi quy tắc được thực hiện từ đâu | 90 ngày, sau đó đặt về rỗng | Phụ huynh (mục của gia đình mình); trẻ (mục thay đổi quy tắc áp dụng cho mình); Quản trị |
| `audit_log.old_value_json` và `new_value_json`: giá trị trước và sau khi thay đổi | Cho biết thay đổi cụ thể là gì (ví dụ đổi hạn mức giờ). Chỉ chứa cấu hình do phụ huynh đặt (không lưu các dòng quy tắc tên miền mặc định), tuyệt đối không chứa sự kiện hoặc nội dung của trẻ | 12 tháng | Phụ huynh (mục của gia đình mình); trẻ (mục thay đổi quy tắc áp dụng cho mình); Quản trị |

### 1.4. Dữ liệu tài khoản và thiết bị

| Dữ liệu                                                      | Mục đích                                                                                                                                                                                                                                                                       | Thời gian lưu                                                                  | Ai xem được                |
| -------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------- | ----------------------------- |
| `parents.email`                                              | Đăng nhập và liên hệ                                                                                                                                                                                                                                                        | Tới khi phụ huynh xóa tài khoản                                             | Chính phụ huynh; Quản trị |
| `parents.password_hash`                                      | Xác thực mật khẩu. Chỉ lưu bản băm, không lưu mật khẩu                                                                                                                                                                                                                | Tới khi xóa tài khoản                                                        | Không ai                     |
| `parents.role`                                               | Phân quyền (`parent` hoặc `admin`)                                                                                                                                                                                                                                         | Tới khi xóa tài khoản                                                        | Chính phụ huynh; Quản trị |
| `parents.failed_login_count`, `parents.locked_until`       | Chống dò mật khẩu: tạm khóa đăng nhập sau nhiều lần sai                                                                                                                                                                                                                | Tới khi xóa tài khoản (giá trị được đặt lại khi đăng nhập đúng) | Quản trị                    |
| `parents.totp_secret_enc`                                    | Xác thực hai lớp (nếu phụ huynh bật). Lưu dạng mã hóa                                                                                                                                                                                                                   | Tới khi tắt xác thực hai lớp hoặc xóa tài khoản                         | Không ai                     |
| `parents.created_at`                                         | Biết tài khoản tạo khi nào                                                                                                                                                                                                                                                   | Tới khi xóa tài khoản                                                        | Chính phụ huynh; Quản trị |
| `children.display_name`                                      | Tên hiển thị của trẻ để phụ huynh phân biệt hồ sơ (nên dùng biệt danh, không cần tên thật)                                                                                                                                                                     | Tới khi phụ huynh xóa hồ sơ trẻ                                            | Phụ huynh; trẻ              |
| `children.age_group` (mặc định `"6_11"`)                | Chọn chính sách mặc định theo độ tuổi (hiện chỉ 6–11)                                                                                                                                                                                                                 | Tới khi phụ huynh xóa hồ sơ trẻ                                            | Phụ huynh; trẻ              |
| `children.parent_id`, `children.created_at`                | Xác định phụ huynh sở hữu hồ sơ, bảo đảm không ai xem nhầm dữ liệu của gia đình khác                                                                                                                                                                           | Tới khi phụ huynh xóa hồ sơ trẻ                                            | Phụ huynh                    |
| `devices.device_name`                                        | Tên máy do phụ huynh đặt (ví dụ "Máy học của An")                                                                                                                                                                                                                       | Tới 30 ngày sau khi máy bị thu hồi                                          | Phụ huynh                    |
| `devices.fingerprint_hash`                                   | Bản băm SHA-256 của `MachineGuid` của Windows, được tính ngay trên máy của trẻ; không có mã phần cứng gốc nào được gửi đi. Dùng để nhận ra cùng một máy khi cài lại và để phần mềm trên máy tự kiểm tra khi khởi động rằng thông tin đăng ký vẫn đúng với máy này (máy chủ không phát hiện được việc sao chép thông tin đăng ký) | Tới 30 ngày sau khi máy bị thu hồi                                          | Không ai                     |
| `devices.secret_hash`                                        | Bản băm bí mật của thiết bị để máy xác thực với máy chủ                                                                                                                                                                                                            | Tới 30 ngày sau khi máy bị thu hồi                                          | Không ai                     |
| `devices.enrolled_at`, `devices.revoked_at`                | Biết máy được ghép nối và bị thu hồi khi nào                                                                                                                                                                                                                           | Tới 30 ngày sau khi máy bị thu hồi                                          | Phụ huynh                    |
| `devices.last_seen_at`, `devices.last_policy_version_seen` | Cho phụ huynh biết máy có đang kết nối không và đã nhận bộ quy tắc mới chưa                                                                                                                                                                                       | Tới 30 ngày sau khi máy bị thu hồi                                          | Phụ huynh                    |
| `devices.quota_used_sec`, `devices.locked`, `devices.agent_version`: số giây đã tính hôm nay, máy có đang bị khóa không, số phiên bản phần mềm (lấy từ lần báo cáo định kỳ gần nhất) | Cho phụ huynh thấy máy đang khóa hay không và hôm nay đã dùng bao nhiêu; chỉ giữ giá trị mới nhất | Tới 30 ngày sau khi máy bị thu hồi | Phụ huynh |
| `devices.child_id`, `devices.parent_id`                    | Liên kết máy với trẻ và phụ huynh để kiểm tra quyền truy cập                                                                                                                                                                                                          | Tới 30 ngày sau khi máy bị thu hồi                                          | Phụ huynh                    |

**Khi một máy đã bị thu hồi quá 30 ngày.** Sau 30 ngày kể từ lúc phụ huynh thu hồi một máy, hệ thống xóa hồ sơ của máy đó (tên máy, bản băm định danh, bí mật thiết bị, thời điểm kết nối). Các dữ liệu khác của máy này (sự kiện, lô đã nhận, lệnh, yêu cầu của trẻ, token làm mới) liên kết trực tiếp với hồ sơ máy nên bị xóa cùng lúc, kể cả khi chưa đủ thời hạn riêng của chúng (ví dụ sự kiện chưa đủ 90 ngày). Chúng tôi chọn xóa sớm thay vì giữ dữ liệu của một máy đã gỡ lâu hơn 30 ngày đã cam kết. Phụ huynh muốn giữ số liệu của máy cũ nên xem báo cáo trước khi thu hồi máy.

### 1.5. Mã ghép nối, phiên đăng nhập và token

Chúng tôi chỉ lưu bản băm. Giá trị gốc không được lưu.

| Dữ liệu                                                                                         | Mục đích                                                                | Thời gian lưu                                    | Ai xem được                 |
| ------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------- | -------------------------------------------------- | ------------------------------ |
| `pairing_codes`: `code_hash`, `parent_id`, `child_id`, `expires_at`, `used_at`        | Mã dùng một lần để ghép nối máy của trẻ với hồ sơ trẻ       | Xóa 24 giờ sau khi hết hạn hoặc đã dùng    | Không ai (chỉ có bản băm) |
| `refresh_tokens`: `token_hash`, `device_id`, `issued_at`, `expires_at`, `revoked_at`  | Giữ cho máy của trẻ được xác thực mà không cần ghép nối lại | Xóa 30 ngày sau khi hết hạn hoặc bị thu hồi | Không ai (chỉ có bản băm) |
| `web_sessions`: `session_hash`, `parent_id`, `created_at`, `expires_at`, `revoked_at` | Giữ phụ huynh đăng nhập trên trang web                               | Xóa 30 ngày sau khi hết hạn hoặc bị thu hồi | Không ai (chỉ có bản băm) |

### 1.6. Dữ liệu truyền tải (bảng `ingested_batches`)

| Dữ liệu                                                                       | Mục đích                                                                             | Thời gian lưu                                                        | Ai xem được          |
| ------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------- | ---------------------------------------------------------------------- | ----------------------- |
| `batch_id`, `device_id`, `content_hash`, `event_count`, `received_at` | Chống ghi trùng khi máy gửi lại cùng một lô sự kiện do mất mạng. Xem mục 5 | 90 ngày, tự động xóa cùng lúc với các sự kiện của lô đó | Quản trị (vận hành) |

### 1.7. Dữ liệu công khai và phiên xem của trẻ

- **Bảng phân loại tên miền** (`categories.csv`) là dữ liệu công khai: danh sách tên miền phổ biến theo nhóm (giáo dục, giải trí, mạng xã hội, trò chơi, không phù hợp, chưa phân loại). Nó không chứa dữ liệu cá nhân của bất kỳ ai. Nhóm "không phù hợp" chỉ gồm tên mô phỏng dùng để kiểm thử.
- **Phiên xem của trẻ** (`child-view`) không được lưu trong cơ sở dữ liệu. Máy của trẻ xin một vé dùng một lần, sống 60 giây (chỉ giữ tạm trong bộ nhớ máy chủ), mở trang bằng vé đó và nhận một cookie đã ký, hết hạn sau 30 phút, chỉ cho xem dữ liệu của chính trẻ.

## 2. Không bao giờ thu thập

OpenGuard Kids **không bao giờ** thu thập hoặc gửi đi những thứ sau, trong bất kỳ chế độ hay cấu hình nào:

- địa chỉ trang web đầy đủ (URL). Chỉ lưu tên miền gốc, ví dụ `youtube.com`;
- tiêu đề cửa sổ;
- phím bấm (keylogging);
- ảnh chụp màn hình;
- nội dung tin nhắn, thư điện tử hoặc tài liệu.

Hệ thống cũng **không có nơi lưu** các loại dữ liệu này: không có bảng hay trường nào dành cho chúng, và định dạng sự kiện chỉ cho phép đúng 7 trường nêu ở mục 1.1. Chúng tôi không gửi dữ liệu cho bên thứ ba nào.

## 3. Sự đồng ý của phụ huynh khi ghép nối thiết bị

Căn cứ: Nghị định 13/2023/NĐ-CP về bảo vệ dữ liệu cá nhân. Theo Điều 20, việc xử lý dữ liệu cá nhân của trẻ em phải có sự đồng ý của cha mẹ hoặc người giám hộ. Với trẻ từ đủ 7 tuổi trở lên, còn phải có sự đồng ý của chính trẻ.

Khi ghép nối một máy:

1. Phụ huynh đăng nhập và tạo mã ghép nối cho hồ sơ của con.
2. Trước khi hoàn tất, phụ huynh xem danh sách dữ liệu ở mục 1 và mục "Không bao giờ thu thập" ở mục 2, rồi xác nhận rằng mình là cha mẹ hoặc người giám hộ hợp pháp và đồng ý.
3. Với trẻ từ đủ 7 tuổi, màn hình cài đặt trên máy của trẻ hiển thị một thông báo ngắn, dễ hiểu về những gì được ghi lại, và trẻ xác nhận đã được giải thích. Xác nhận này chỉ được lưu trên máy của trẻ, không gửi lên máy chủ.
4. Sự đồng ý của phụ huynh được ghi vào `audit_log` (thời điểm, phụ huynh, trẻ, máy) bằng hai dòng: `consent_pairing_code_created` khi phụ huynh tạo mã ghép nối và `device_enrolled` khi máy ghép nối xong. Không ghi gì thêm.
5. Phụ huynh có thể rút lại sự đồng ý bất cứ lúc nào bằng cách thu hồi máy hoặc xóa dữ liệu (mục 4). Khi đó phần mềm ngừng thu thập.

Không có mã ghép nối hợp lệ, phần mềm không hoạt động.

## 4. Xóa toàn bộ dữ liệu của con tôi

Trong trang phụ huynh có nút **"Xóa toàn bộ dữ liệu của con tôi"**. Phụ huynh phải đăng nhập (và nhập lại mật khẩu) mới dùng được.

Khi bấm nút:

**Trên máy chủ**

- Xóa các `events`, `ingested_batches`, `child_requests` và `commands` của hồ sơ trẻ đó. Riêng lệnh `purge_data` vừa tạo được giữ lại để theo dõi việc thực hiện (thời hạn lưu theo mục 1.2).
- Giữ lại hồ sơ trẻ (`children`), các máy (`devices`) và bộ quy tắc (`policies`). Đây là cấu hình, không phải nhật ký hoạt động. Mã ghép nối, token và phiên đăng nhập vẫn theo thời hạn ở mục 1.5.
- Giữ `audit_log` và ghi thêm đúng một dòng `child_data_purged` (thời điểm, người thực hiện, trẻ). Dòng này không chứa dữ liệu hoạt động của trẻ.

**Trên máy của trẻ (bộ nhớ đệm của agent)**

- Máy chủ gửi lệnh đã ký `purge_data` tới từng máy của trẻ. Lệnh có hiệu lực 7 ngày kể từ lúc phát hành và **không được gửi lại**.
- Khi nhận lệnh, agent xóa bộ nhớ đệm cục bộ: bộ quy tắc đã lưu, hàng đợi sự kiện chưa gửi và các dữ liệu cục bộ khác, rồi báo kết quả `applied` trong lần heartbeat kế tiếp. Việc xóa được thực hiện bằng cách ghi đè rồi xóa (secure delete) và dọn nhật ký ghi trước của cơ sở dữ liệu cục bộ.
- Agent giữ lại một số ít thông tin cần để tiếp tục hoạt động đúng: thông tin đăng ký của máy, danh sách mã lệnh đã xử lý (để không thực hiện lại lệnh cũ), tổng số giây đã dùng trong ngày hôm nay cùng bộ đếm theo nhóm ứng dụng (để hạn mức hôm nay vẫn đúng), và xác nhận của trẻ (nếu có). Không giữ dữ liệu theo từng ứng dụng hay tên miền.
- Nếu máy đang tắt hoặc mất mạng, lệnh chỉ được thực hiện khi máy kết nối lại trong 7 ngày đó. Sau 7 ngày lệnh hết hạn và không được áp dụng. Khi đó phụ huynh nên gỡ cài đặt phần mềm trên máy để xóa phần còn lại.

Thông tin còn lại sau khi xóa: hồ sơ trẻ, các máy, bộ quy tắc và nhật ký kiểm toán (kể cả dòng `child_data_purged`, giữ tối đa 12 tháng), theo các thời hạn ở mục 1.

## 5. Phạm vi sử dụng hợp pháp

OpenGuard Kids chỉ dùng để:

- đặt giới hạn thời gian và lịch dùng máy;
- chặn ứng dụng và trang web theo quy tắc phụ huynh đặt;
- để phụ huynh xem tổng quan hoạt động và trả lời yêu cầu của con.

Chúng tôi cam kết:

- **Không có chế độ ẩn.** Máy của trẻ luôn cho thấy phần mềm đang chạy. Khi bộ quy tắc hết hạn, phần mềm vẫn giữ quy tắc cuối cùng và **báo cho trẻ biết** máy không còn kết nối với phụ huynh.
- **Trẻ luôn tới được các dịch vụ cần thiết.** Hai địa chỉ cố định luôn được cho phép và không bộ quy tắc nào gỡ được: trang web của Tổng đài quốc gia bảo vệ trẻ em 111 (`tongdai111.vn`) và cổng thông tin của Bộ Giáo dục và Đào tạo (`moet.gov.vn`). Cổng thông tin của từng trường do phụ huynh nhập khi thiết lập và phụ huynh có thể sửa. Phần mềm không bao giờ chặn cuộc gọi điện thoại, kể cả các số khẩn cấp và số 111, vì không can thiệp vào cuộc gọi của hệ điều hành.
- **Không bán, không chia sẻ** dữ liệu cho quảng cáo hoặc bên thứ ba.
- **Không dùng để theo dõi người lớn** hoặc vào mục đích ngoài việc quản lý thiết bị của con mình.

## 6. Hai điểm cần hiểu đúng về dữ liệu

**a) `locked.subject` là mã lý do, không phải tên người hay trang web.**
Khi máy bị khóa, sự kiện `locked` ghi vào `subject` một trong các mã: `manual` (phụ huynh khóa), `schedule` (ngoài giờ cho phép), `quota` (hết hạn mức), `clock_rollback` (đồng hồ máy bị chỉnh lùi). Mã `clock_rollback` chỉ là cờ kỹ thuật để máy không bị lách giờ bằng cách chỉnh đồng hồ. Nó không phải là kết luận rằng trẻ đã làm sai, và không chứa thông tin gì khác.

**b) `batch_id` và `content_hash` là dữ liệu truyền tải, không phải dữ liệu về trẻ.**
`batch_id` là mã ngẫu nhiên của một lô gửi lên. `content_hash` là giá trị băm của lô đó. Hai giá trị này chỉ giúp máy chủ nhận ra lô đã nhận rồi, để không ghi trùng. Chúng không cho biết trẻ đã làm gì và không thể dùng để khôi phục nội dung sự kiện. Chúng bị xóa cùng lúc với các sự kiện của lô.

## 7. Đề xuất loại bỏ

Hiện không có trường nào cần đề xuất loại bỏ. Nếu sau này có trường chưa có mục đích rõ ràng, chúng tôi sẽ liệt kê tại đây.

## 8. Quyền của bạn và liên hệ

Phụ huynh có thể xem, chỉnh sửa, xuất hoặc xóa dữ liệu của con, rút lại sự đồng ý và khiếu nại. Trẻ có thể nhờ cha mẹ thực hiện các quyền này, và có thể xem thông tin về mình ngay trên máy của mình.

Thông tin liên hệ của người vận hành: *[điền thông tin liên hệ khi triển khai]*.

Khi chính sách này thay đổi, chúng tôi cập nhật số phiên bản ở đầu tài liệu và thông báo cho phụ huynh.

## 9. Những giới hạn hiện có

- Sự đồng ý của chính trẻ từ đủ 7 tuổi chưa được thẩm định pháp lý. Xác nhận của trẻ chỉ lưu trên máy của trẻ, máy chủ không có bằng chứng về xác nhận này.
- Máy chủ không phát hiện được việc sao chép thông tin đăng ký sang máy khác; chỉ phần mềm trên máy tự kiểm tra khi khởi động.
- Cổng thông tin của từng trường do phụ huynh nhập, nên phụ huynh có thể gỡ. Chỉ hai địa chỉ cố định ở mục 5 là không gỡ được.
- Địa chỉ IP của người thao tác được giữ 90 ngày và được hiển thị cho phụ huynh và cho trẻ trong các mục thay đổi quy tắc.
- Khi bộ quy tắc hết hạn (30 ngày không đồng bộ), phần mềm vẫn giữ mọi hạn chế và chỉ đổi thông báo cho trẻ; nó không bao giờ chuyển sang cho phép tất cả.
- Trong môi trường thử nghiệm, kết nối dùng chứng chỉ tự ký; phần mềm trên máy của trẻ ghim chứng chỉ máy chủ.

## Lịch sử sửa đổi

**Bản 1.1, 30/11/2026** (theo CONTRACT v1.7):

- (a) Mục 1.3: trẻ xem được các dòng nhật ký thay đổi quy tắc áp dụng cho mình, kể cả địa chỉ IP (quyết định mới, thay cho đề xuất ẩn IP; căn cứ: bản mô tả đồ án, nhật ký kiểm toán ghi địa chỉ IP và trẻ được quyền xem).
- (b) Mục 1.4: thêm `devices.quota_used_sec`, `devices.locked`, `devices.agent_version`.
- (c) Mục 4: agent giữ lại thông tin đăng ký, mã lệnh đã xử lý, tổng hôm nay và xác nhận của trẻ khi xóa dữ liệu.
- (d) Mục 1.4: sửa câu về `fingerprint_hash`; máy chủ không phát hiện sao chép.
- (e) Mục 4: xóa cục bộ dùng secure delete và dọn nhật ký ghi trước.
- (f) Mục 1.7 mới: bảng phân loại là dữ liệu công khai.
- (g) Mục 9 mới: những giới hạn hiện có.
- (h) Mục 3, bước 3 và 4: xác nhận của trẻ chỉ lưu trên máy; máy chủ chỉ ghi sự đồng ý của phụ huynh.
- (i) Mục 1.7: phiên `child-view` không lưu cơ sở dữ liệu.
- (j) Mục 5: sửa lại cam kết về dịch vụ cần thiết cho đúng với phần mềm (hai địa chỉ cố định, cổng trường do phụ huynh nhập, không can thiệp cuộc gọi).
- Cập nhật: số phiên bản CONTRACT ở đầu tài liệu.