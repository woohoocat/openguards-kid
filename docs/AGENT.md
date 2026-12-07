
1. Phần Agent dùng để làm gì?

OpenGuard Kids là một hệ thống quản lý thời gian sử dụng màn hình và an toàn trực tuyến cho trẻ em, gồm nhiều thành phần phối hợp với nhau (như máy chủ/dịch vụ trung tâm, giao diện quản lý cho phụ huynh và Agent chạy trực tiếp trên máy tính Windows của trẻ).

Riêng phần Agent đóng vai trò là "lớp bảo vệ tại chỗ" trên máy Windows của trẻ:

    Theo dõi trạng thái phiên làm việc/thời gian hoạt động và thực thi các quy tắc được cấp (như giới hạn thời gian dùng máy, chặn ứng dụng/trò chơi không nằm trong danh sách cho phép, lọc tên miền DNS).

    Hiển thị biểu tượng trên khay hệ thống (System Tray) với thông báo tiếng Việt rõ ràng để trẻ biết tình trạng hiện tại, gửi yêu cầu xin thêm thời gian hoặc xác nhận thông báo, và mở trang con hợp lệ khi cần.

    Tự giám sát sự tồn tại của giao diện khay hệ thống và đưa máy về trạng thái an toàn (STOPPED_NO_TRAY) kèm khôi phục cấu hình DNS hệ thống nếu giao diện khay bị mất kết nối kéo dài, tránh tình trạng máy bị kẹt hoặc mất mạng không kiểm soát khi UI gặp sự cố.

2. Cách sử dụng phần Agent
   2.1. Điều kiện trước khi chạy

   Máy tính chạy Windows với môi trường Python đã cài đặt các gói phụ thuộc của dự án và có thể chạy lệnh từ thư mục gốc của mã nguồn.

   Thiết bị đã được đăng ký liên kết (enrollment) với hệ thống và có chính sách (policy) hợp lệ đã được ký xác thực; nếu chưa có enrollment/policy, Agent chưa có quy tắc cụ thể để áp dụng.

   Trong quá trình phát triển hoặc kiểm thử tự động, Agent hỗ trợ chạy ở chế độ cô lập/giả lập (không cần can thiệp mạng ngoài hay quyền quản trị thật) thông qua pytest.

2.2. Các cách khởi chạy và kiểm thử cơ bản

    Khởi chạy giao diện khay hệ thống (Tray UI): chạy module agent.tray (ví dụ python -m agent.tray) để khởi tạo giao diện khay hệ thống, kết nối tới dịch vụ nền qua kênh IPC và lắng nghe trạng thái/thông báo.

    Khởi chạy vòng lặp dịch vụ nền (AgentServiceRunner): được điều phối từ lớp dịch vụ/điểm vào của Agent (agent/service/main.py), nhận các thành phần như Runtime, đồng hồ (clock), nguồn theo dõi hoạt động (activity_source), bộ thực thi (enforcer), máy chủ IPC (ipc_server), DNS host (dns_host) và các callback tùy chọn (như khởi chạy lại Tray, áp dụng/khôi phục DNS cấp adapter mạng).

    Chạy bộ kiểm thử (pytest): chạy các tệp test tương ứng (như agent/tests/test_win_ipc.py, agent/tests/test_win_tray.py, agent/tests/test_tray_watchdog.py, agent/tests/test_a5d_integration.py, agent/tests/test_ai5_e2e.py) để xác minh giao thức IPC, trạng thái Tray, bộ giám sát watchdog và luồng tích hợp giữa các mô-đun.

    Cập nhật bản kê khai bề mặt giao diện (SURFACE): sau khi sửa đổi hàm, lớp hoặc thuộc tính công khai của Agent, chạy python scripts/surface.py để đồng bộ tài liệu kê khai chữ ký (docs/SURFACE_AGENT.txt), giúp các lượt làm việc tiếp theo luôn bám đúng chữ ký thật.

2.3. Thao tác trên giao diện khay hệ thống (Tray)

    Xem trạng thái: đọc tóm tắt trạng thái hiện hành bằng tiếng Việt (ví dụ đang hoạt động bình thường, sắp hết thời gian, sắp khóa máy, hoặc chưa kết nối tới dịch vụ bảo vệ).

    Nhận thông báo: khi có sự kiện như trang web bị chặn hoặc ứng dụng bị chặn, thông báo hiển thị kèm ngữ cảnh để trẻ nắm được lý do; trẻ có thể xác nhận/đóng thông báo (ack_notice).

    Xin thêm thời gian: gửi yêu cầu xin thêm phút sử dụng kèm lý do (request_time) qua kênh IPC tới phía xử lý.

    Mở trang con: mở liên kết trang con chỉ khi địa chỉ máy chủ/host khớp với cấu hình được phép (allowed_host / server_url) và giao thức hợp lệ.

3. Nguyên lý hoạt động đằng sau
   3.1. Tách bạch lớp dịch vụ nền, IPC, logic điều khiển Tray và giao diện (UI)

Agent không nhồi toàn bộ logic vào một file duy nhất mà chia theo trách nhiệm:

    Dịch vụ nền (agent/service/main.py): giữ nhịp vận hành chính (step_once, scan_processes), đánh giá chính sách, điều phối thực thi chặn/khóa và theo dõi sức khỏe của Tray.

    Giao tiếp liên tiến trình (agent/win/ipc.py): chuẩn hóa thông điệp (hello, status, notice, request_time, ack_notice), xử lý đóng gói/giải mã an toàn và cho phép cắm nhiều tầng truyền tải (kể cả transport trong bộ nhớ để test nhanh, ổn định).

    Bộ điều khiển trạng thái Tray (agent/win/tray.py): quản lý TrayState và TrayController, tách rời trạng thái/quy tắc kiểm tra (như kiểm tra host trang con) khỏi thư viện giao diện đồ họa cụ thể.

    Lớp vỏ giao diện Tray (agent/tray/app.py & agent/tray/__main__.py): nhận trạng thái từ controller, định dạng văn bản tiếng Việt và hỗ trợ backend không giao diện đồ họa (HeadlessTrayUiBackend) phục vụ kiểm thử tự động.

3.2. Cơ chế watchdog giám sát Tray và trạng thái an toàn STOPPED_NO_TRAY

Giao diện khay hệ thống chạy ở phiên người dùng và có thể bị tắt, treo hoặc mất kết nối. AgentServiceRunner sử dụng đồng hồ đơn điệu (monotonic) để giám sát mức độ hoạt động của Tray:

    Khi có phiên người dùng hoạt động và không thấy tín hiệu sống từ Tray trong ngưỡng 90 giây (90_000 ms), bộ watchdog bắt đầu kích hoạt cơ chế khởi chạy lại Tray.

    Các lần thử khởi chạy cách nhau 30 giây (30_000 ms), tối đa 3 lần. Nếu Tray kết nối lại thành công, bộ đếm lỗi được đặt lại và hệ thống quay về theo dõi bình thường.

    Nếu cả 3 lần thử đều không khôi phục được Tray, dịch vụ chuyển sang trạng thái STOPPED_NO_TRAY: dừng các hành động thực thi cứng/chặn gắt (enforcer được chặn/tạm dừng thao tác khóa hay diệt tiến trình) và gọi cơ chế khôi phục DNS (_restore_dns / callback adapter) để đưa hệ thống về trạng thái an toàn.

    Sau khoảng thời gian giãn cách phục hồi (5 phút / TRAY_RECOVERY_RETRY_INTERVAL_MS), nếu Tray xuất hiện trở lại, dịch vụ có thể khôi phục lại DNS và tiếp tục vận hành.

3.3. Xác thực chính sách & kiểm soát ranh giới bảo mật

    Chính sách có chữ ký: chính sách được xác thực chữ ký và kiểm tra đúng đối tượng (child_id) cùng thứ tự phiên bản trước khi áp dụng, tránh việc nạp nhầm dữ liệu giả mạo hoặc ghi đè chính sách cũ hơn.

    Kiểm tra host trang con: trước khi mở liên kết trang con, hệ thống đối chiếu hostname/URL với allowed_host hoặc server_url đã cấu hình và chỉ chấp nhận giao thức http/https, ngăn chặn chuyển hướng sang tên miền lạ.

4. Tại sao lại đưa ra các lựa chọn thiết kế như vậy?

   Tách TrayController khỏi TrayApp và hỗ trợ HeadlessTrayUiBackend:

   Lý do: giao diện đồ họa hệ điều hành rất khó test tự động một cách ổn định trên môi trường CI/headless hoặc khi chạy kiểm thử nhanh. Tách phần điều khiển trạng thái và kiểm tra bảo mật sang agent/win/tray.py giúp kiểm thử logic chính xác mà không cần bật cửa sổ GUI thật.

   Dùng đồng hồ monotonic thay vì giờ đồng hồ hệ thống (wall clock) cho watchdog và bộ đếm tiết chế (throttle):

   Lý do: giờ hệ thống có thể bị người dùng hoặc hệ thống chỉnh lại (nhảy tới hoặc nhảy lùi). Đồng hồ monotonic luôn tăng đều theo thời gian thực trôi qua, giúp tính khoảng chờ 90 s, chu kỳ thử lại 30 s, thời gian giãn cách 5 phút và bộ đếm chống lặp sự kiện (_blocked_event_mono, _blocked_notice_mono) chính xác, không bị "đứng hình" hay kích hoạt sai khi đổi giờ.

   Chuyển sang STOPPED_NO_TRAY và khôi phục DNS khi mất Tray kéo dài:

   Lý do: trong hệ thống giám sát/chặn, nếu giao diện tương tác của trẻ biến mất hoàn toàn sau nhiều lần thử bật lại, việc tiếp tục chặn mù hoặc giữ DNS bị chuyển hướng có thể gây khó chẩn đoán hoặc khóa trải nghiệm máy một cách không mong muốn. Chuyển sang STOPPED_NO_TRAY và khôi phục DNS tạo ra một điểm dừng an toàn, rõ ràng.

   Hỗ trợ callback DNS cấp adapter mạng kèm fallback trên dns_host:

   Lý do: cấu hình DNS cấp adapter Windows (như netsh hoặc API hệ thống) phụ thuộc môi trường máy thật và quyền hạn, trong khi môi trường phát triển/test chỉ dùng dns_host giả lập. Inject callback (on_apply_system_dns, on_restore_system_dns) với fallback mặc định giúp lõi AgentServiceRunner sạch, dễ test và dễ nối adapter thật khi triển khai.

   Chia nhỏ công việc theo từng bước (như cụm IPC & Tray A5a–A5d) kèm test độc lập và cập nhật SURFACE_AGENT.txt:

   Lý do: một hệ thống có nhiều mô-đun dễ bị phình ngữ cảnh hoặc lệch chữ ký hàm giữa các lần chỉnh sửa. Chia nhỏ từng bước, viết test có kiểm soát (FakeClock, bộ nhớ trong, không phụ thuộc mạng/quyền admin) và cập nhật SURFACE_AGENT.txt giúp phát hiện sớm lỗi ngay tại ranh giới mô-đun (như lỗi thiếu khởi tạo thuộc tính trong AgentServiceRunner) và giữ chất lượng ổn định qua từng phiên làm việc.
