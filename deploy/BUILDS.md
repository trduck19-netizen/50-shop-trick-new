# Cloudflare Builds — auto-deploy (nối Git)

Repo: `trduck19-netizen/50-shop-trick-new` (PUBLIC), nhánh `main`.

Cấu hình đã tạo 2026-12-02 (kiểm lại bằng API, cả 2 đều `auto_build_enabled: true`):

| Worker | Tag | Root directory | Deploy command | Build command |
|---|---|---|---|---|
| shop-trick-new (khách) | `799dee7cf7434d468194333b7fd5a02a` | `customer` | `npx wrangler deploy` | (trống) |
| shop-trick-new-admin | `95645c5037e14dc398fd61b7a128e783` | `admin` | `npx wrangler deploy` | (trống) |

- Build token riêng: `shop-trick-new build token` (`55088da8-aef0-4f9f-9f72-9d1cb4ec6bc9`).
  Worker khách dùng token `507354f9-eb3e-40f9-ad91-36599cfa1d59` do dashboard tự gán lúc Connect.
  **Cập nhật 2026-12-02 16:05:** token riêng tạo qua API bị Builds báo
  "deleted or rolled" nên build admin lỗi; đã xóa token đó và chuyển cả 2 Worker
  sang dùng chung token `507354f9-eb3e-40f9-ad91-36599cfa1d59` (token "6-test"
  do dashboard gán, đã chứng minh build khách thành công).
- Previews: khách bật, admin tắt.
- Từ nay: cứ push lên `main` là Cloudflare tự build + deploy cả 2 Worker.
  Không cần deploy tay bằng API nữa, trừ khi Builds lỗi.

Lưu ý kỹ thuật:
- `script_tag` trong Builds API là **tag hệ thống** của Worker, không phải tên.
- `provider_account_id` là **user id số GitHub** (`317598687` = trduck19-netizen),
  `repo_id` là **repo id số** (`1480427890`).
- Root directory bắt buộc phải là `customer` / `admin` vì `wrangler.jsonc`
  nằm trong từng thư mục đó; để `/` thì `npx wrangler deploy` không tìm
  thấy config và build sẽ lỗi.
- Build command phải để trống (repo không có script `build`).

## 2026-12-02 ~19:35 VN — EN article page + admin category name (commit 5a2abf6)
- Push `5a2abf66de6a055fe303c4f0fc32fd4c21839d64`: sửa EN trang bài (setLang vẽ lại trang đang xem — bài/tài khoản/trang chủ — + thông báo nạp ví / mở khóa / lỗi theo ngôn ngữ) và cột Mục ở bảng Bài viết admin hiện tên mục thay vì slug (API trả thêm category_name).
- Kiểm cú pháp: node --check cả 2 worker OK, client JS (eval template literal + new Function) OK, 0 confirm() gốc.
- Kiểm live 2026-12-02 19:33-19:34 (trình duyệt đám mây): 11/11 PASS — đổi EN/VI ngay trên trang bài cả 2 chiều, nạp ví 100.000đ toast EN, mua ví 5.000đ mở khóa không tải lại, trang tài khoản EN, bảng admin hiện tên mục, đơn hàng đủ 4 đơn pending cổng + 2 đơn ví mới. Smoke 39/39. Test cổng qua API: MoMo/SePay/ZaloPay/VNPay đều tạo đơn pending đúng tiền. Lưu ý: UI khách chưa có nút chọn cổng, chỉ có mua bằng ví.

## 2026-12-02 ~19:40 VN — Nút SePay ở hộp mở khóa (commit cbb3aed)
- Push `cbb3aed9863f3a763a03465c46c384a66ee9110d`: thêm nút "Thanh toán qua SePay" vào hộp xác nhận mở khóa (mọi gói: bài/danh mục/toàn trang/vé ngày đều qua hộp này) + hàm payGateway: gọi /api/unlock payment_method=sepay, hiện hộp kết quả với mã đơn, số tiền, SePay (VietQR), "Chờ thanh toán" và thông báo thử nghiệm; có nút "Mua ngay bằng ví" để mua luôn. Stub: đơn pending, chưa có QR/link thật, chưa webhook — cần khóa merchant thật mới thu tiền được.
- Kiểm cú pháp: node --check cả 2 worker OK, client JS OK, smoke 39/39. Live: HTML khách có payGateway x2. Kiểm trực quan 2026-12-02 19:39-19:40 (trình duyệt đám mây): 5/5 PASS — hộp mở khóa đủ 3 nút, bấm SePay tạo đơn ord_90f42d8db6c3462bb13b 10.000đ, bài vẫn khóa (đúng stub), trang tài khoản + admin đều thấy đơn chờ.

## 2026-12-02 ~20:10 VN — Sửa lỗi 500 ở POST /api/unlock/notice (lỗi do bản sửa EN gây ra)
- Push (message "Fix TDZ crash in POST /api/unlock/notice"): đưa `const lang` lên đầu handler — trước đó 2 nhánh `return bad(lang ...)` nằm trước dòng khai báo `const lang` nên chạy vào là ReferenceError → 500 và lộ message nội bộ (F6). Phát hiện trong đợt rà soát bảo mật 2026-12-02 tối.
- Kiểm live sau deploy: scope lạ trả 400 'Invalid unlock type.', bài không tồn tại trả 404 'Article not found.' (trước đó cả 2 đều 500). Smoke 39/39.

## 2026-12-02 ~20:40 VN — F1 rate limiting + F2 PBKDF2 (commit b484d182)
- Bảng D1 mới `login_attempts` (áp dụng live 2/2 trước khi đẩy code).
- Mật khẩu: PBKDF2-HMAC-SHA256 100.000 vòng, lưu `pbkdf2$100000$<hash>`; hash cũ SHA-256 vẫn đăng nhập được và tự đổi sang PBKDF2 ở lần đăng nhập đúng đầu tiên; so sánh hash hằng thời gian + chạy hash giả khi email không tồn tại (F10).
- Đăng nhập sai quá 5 lần/15 phút (theo email hoặc IP, chỉ CF-Connecting-IP) → 429 kèm số phút chờ; đăng nhập đúng xóa bộ đếm email. Áp dụng cả độc giả và admin.
- Smoke 51/51 (thêm 12 case: migrate hash cũ, khóa 5 lần, hết cửa sổ 15 phút).
- Kiểm live: đăng ký + đăng nhập OK; D1 ghi hash `pbkdf2$100000$...` (dài 78); 5 lần sai → 401, lần thứ 6 (đúng mật khẩu) → 429 'sau 15 phút'; login_attempts count=5.

## 2026-12-02 ~20:55 VN — F3 chống mua trùng + F5 security headers + F6 lỗi 500 chung
- `doUnlock` kiểm tra quyền đọc còn hiệu lực trước khi trừ tiền/tạo đơn (bài/mục/gói tháng/vé ngày theo đúng phạm vi), trả `already_unlocked` không trừ tiền; nút mua bị khóa trong lúc gọi API + toast 'đã mở khóa rồi' nếu mua trùng.
- Mọi phản hồi HTML + API đều có CSP (frame-ancestors 'none'), X-Frame-Options DENY, nosniff, Referrer-Policy, Permissions-Policy.
- Lỗi 500 trả thông báo chung + code internal_error, lỗi thật chỉ ghi console.error phía server.
- Smoke 61/61 (thêm 10 case: mua trùng ví/cổng, headers, 500 chung).
- Kiểm live: headers đủ cả 2 trang; tài khoản test f3-test-20261202 mua art-03 lần 1 trừ 5.000đ (100k→95k), lần 2 ví vẫn 95k + already_unlocked, SePay mua lại cũng already_unlocked; cookie hỏng trả 500 chung, không lộ chi tiết nội bộ.

## 2026-12-02 ~21:10 VN — F4 CSRF + F8 + F9 + F11 + F13 + F14 + F15 (commit c311302)
- F4: mọi POST/PUT/DELETE kiểm tra Origin/Referer phải trùng origin của trang (trình duyệt luôn gửi Origin khi POST); request không Origin (curl, API key) vẫn chạy. F8: IP allowlist fail-closed — key có giới hạn IP mà không xác định được IP thì chặn; chỉ tin CF-Connecting-IP. F9: tạo/xoay/thu hồi/xóa API key chỉ cho phiên đăng nhập bằng mật khẩu; API key chỉ còn xem danh sách/nhật ký.
- F11: 1 phiên/tài khoản — đăng nhập mới hủy mọi phiên cũ cùng tài khoản (đăng nhập máy khác đẩy phiên cũ ra, chống chia sẻ tài khoản trả phí); phiên hết hạn được xóa khi đăng nhập và khi gặp lại. F13: free-claim bằng 1 UPDATE có điều kiện (used < giới hạn) + kiểm tra số dòng đổi, không vượt giới hạn tháng dù gọi song song.
- F14: recommended_count bắt 1–10 trong nhánh số (trước đây nhánh này không bao giờ chạy); chỉ key trong allowlist mới ghi được vào settings, key lạ bị bỏ qua. F15: parseCookies không crash với cookie hỏng; view_count chỉ đếm 1 lần/trình duyệt/ngày (cookie stn_viewed); tạo admin lần đầu dùng INSERT ... WHERE NOT EXISTS (chống 2 lần gọi cùng lúc); compatibility_date lên 2026-11-01; bật Workers Observability.
- F12 (đăng ký chưa xác minh email / chưa CAPTCHA) CHƯA làm — cần khóa Turnstile + dịch vụ gửi email, Wilson phải cung cấp/quyết trước.
- Smoke 87/87 (thêm 26 case, mục 11 mới; test cookie hỏng đổi từ 500 chung sang 'bỏ qua, không crash').
- Kiểm live: tài khoản test f4live-20261202 — POST khác origin → 403 'nguồn gốc không hợp lệ', không Origin vẫn chạy; free-claim đủ 3 bài → bài thứ 4 trả 402; đăng nhập lần 2 làm phiên cũ chết (me → user null), phiên mới sống; xem bài 2 lần cùng trình duyệt view_count giữ nguyên 9; API key tạo key mới → 403, recommended_count 999 → 400, key lạ → updated 0. F8 chỉ kiểm ở smoke (3 case) — kiểm live cần tạo key có allowlist qua giao diện admin (trình duyệt), chưa làm.
