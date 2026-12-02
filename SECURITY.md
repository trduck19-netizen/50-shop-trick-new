# SECURITY.md — Shop Trick New

## Đã khóa phía server (không dựa vào client)

- **Paywall kiểm tra ở Worker, không ở trình duyệt.** `GET /api/articles/:slug`
  chỉ trả toàn văn khi `findValidEntitlement()` tìm được entitlement của đúng
  tài khoản đó mà `expires_at > now`. Khách vãng lai và tài khoản hết hạn chỉ
  nhận sapo + ~20% đầu. Toàn văn bài khóa **không bao giờ** nằm trong HTML
  hay JSON gửi cho người chưa mở khóa (đã kiểm bằng test: chuỗi trong phần
  sau của bài không xuất hiện trong phản hồi ẩn danh).
- **Giá và thời hạn lấy từ bảng `settings` phía server.** Client chỉ gửi
  `scope` / `scope_id` / `plan`; giá tiền, số ngày đọc và ngày hết hạn đều do
  Worker tính. Sửa giá trong DevTools không mua được rẻ hơn.
- **Mật khẩu:** salt ngẫu nhiên 16 byte + **PBKDF2-HMAC-SHA256, 100.000
  vòng** qua WebCrypto, lưu dạng `pbkdf2$100000$<hash>` + `password_salt`.
  Hash cũ (SHA-256 một vòng) vẫn đăng nhập được và **tự đổi sang PBKDF2**
  ngay lần đăng nhập thành công đầu tiên. Không có mật khẩu mặc định, không
  có mật khẩu nào trong code hay `schema.sql`.
- **Phiên đăng nhập:** token ngẫu nhiên 32 byte, chỉ lưu **SHA-256 hash**
  trong bảng `sessions`, cookie `HttpOnly; Secure; SameSite=Lax`. Phiên quản
  trị chỉ 24 giờ, phiên độc giả 30 ngày. Khóa tài khoản sẽ hủy toàn bộ phiên
  của tài khoản đó.
- **API key toàn quyền:** khóa gốc (`stn_` + 32 ký tự base64url) chỉ hiển thị
  **một lần** khi tạo/xoay, **không bao giờ lưu** — trong D1 chỉ có
  `key_hash` (SHA-256) + `key_prefix` 12 ký tự để nhận diện. API `GET
  /api/admin/api-keys` không bao giờ trả hash hay khóa gốc. Có thu hồi, xoay,
  giới hạn IP và nhật ký sử dụng (`api_key_logs`, ghi `last_used_at`).
- **Giới hạn đề cử:** tối đa đúng số cài trong admin (mặc định 3) được kiểm
  ở API tạo/cập nhật bài, không chỉ ở UI.
- **Xóa danh mục còn bài bị chặn (409)** để không mồ côi bài viết.
- **Render dữ liệu người nhập:** tiêu đề/tóm tắt/tên mục đều qua `esc()`
  trước khi đưa vào HTML; tên khóa API và tên mục trong admin cũng vậy.
- **Admin setup một lần:** `POST /api/admin/setup` chỉ chạy khi chưa có
  admin nào; sau đó trả 403 vĩnh viễn.
- **Tiền trong ví:** mua bằng ví trừ số dư + ghi `wallet_ledger` + `orders` +
  `entitlements` trong một `batch` D1; số dư không đủ trả 402 kèm
  `need_topup`.

## Còn là stub — chưa được phép bán thật

1. **SePay đã chạy thật (từ 2026-12-02).** Mua bài/danh mục/gói/vé ngày và
   nạp ví qua SePay tạo mã VietQR thật (`qr.sepay.vn`, `des` = mã thanh toán
   `STN…`); tiền về tài khoản ngân hàng đã cấu hình trong admin, webhook
   `POST /api/webhooks/sepay` xác minh **HMAC-SHA256** (`X-SePay-Signature`,
   `X-SePay-Timestamp`, ký `{timestamp}.{raw_body}`) hoặc **API Key**
   (`Authorization: Apikey …`), rồi mới đổi đơn `pending` → `paid` và tạo
   quyền đọc / cộng ví. Chống gọi trùng 2 lớp: dedupe theo mã giao dịch
   SePay (`sepay_webhooks.id`, `INSERT OR IGNORE`) + `UPDATE … WHERE
   status = 'pending'` khi hoàn tất đơn. Webhook sai chữ ký → 401; sai tiền
   / sai mã / sai tài khoản → ghi nhật ký, không mở khóa (admin xác nhận
   tay bằng nút "Đã nhận tiền" trong mục Đơn hàng nếu đã kiểm tra sao kê).
   Khóa bí mật SePay chỉ lưu trong bảng `settings` (D1), chỉ phiên đăng
   nhập mật khẩu quản trị mới đọc/ghi được (API key chỉ thấy `••••••••` và
   bị chặn 403 khi PUT) — không commit vào repo. Cần cấu hình trong admin:
   bật cổng, số tài khoản, ngân hàng, tiền tố mã, secret/key; tạo webhook
   trên my.sepay.vn (sự kiện "Có tiền vào", định dạng JSON). Lưu ý: webhook
   SePay không hỗ trợ tài khoản chỉ dùng QR tĩnh NAPAS.
2. **Nạp ví khi SePay chưa cấu hình vẫn là stub** (cộng số dư mẫu, chỉ để
   chạy thử). **MoMo / ZaloPay / VNPay vẫn là stub**: chỉ tạo đơn `pending`
   và trả thông báo rõ ràng; chưa tạo QR/link thật, chưa có webhook, chưa
   có đối soát tự động.
3. **Ảnh bài viết:** bản này dùng khối màu + chữ thay ảnh thật (đúng quy tắc
   "không ảnh AI, không ảnh stock"). Bản production nên đưa ảnh nguồn thật
   lên **R2** và phục vụ qua link có thời hạn / chống hotlink.
4. **Rate limiting đăng nhập (từ 2026-12-02):** sai quá **5 lần / 15 phút**
   theo email hoặc IP thì khóa 15 phút, trả 429 kèm số phút chờ; số lần sai
   lưu trong bảng `login_attempts` (D1). Đăng nhập đúng xóa bộ đếm của email
   đó. Vẫn nên bật thêm Cloudflare **WAF + Rate Limiting** ở biên và
   **Turnstile** cho form đăng ký/đăng nhập trước khi mở công khai.
5. **Chưa có kiểm thử trình duyệt thật.** Code đã qua `node --check` và
   smoke test 39 case với SQLite, nhưng chưa mở bằng trình duyệt để bấm
   từng nút (đăng nhập, bảng thông báo, mua, hết hạn). Cần một vòng kiểm
   trực quan trước khi công bố.
6. **Email:** chưa có gửi email (quên mật khẩu, biên lai, nhắc hết hạn).
   Hiện chưa có luồng đặt lại mật khẩu — tài khoản quên mật khẩu phải nhờ
   admin xử lý (đặt lại trực tiếp trong D1 bằng hash mới, hoặc thêm luồng
   reset có token hết hạn sau).

## Đã khắc phục trong đợt rà soát 2026-12-02

- **F1 — Rate limiting đăng nhập:** sai quá 5 lần / 15 phút theo email hoặc
  IP thì khóa 15 phút, trả 429 kèm số phút chờ (bảng `login_attempts`).
- **F2 — Mật khẩu PBKDF2:** 100.000 vòng, hash cũ tự đổi ở lần đăng nhập
  đúng đầu tiên; so sánh hằng thời gian.
- **F3 — Chống mua trùng:** `doUnlock` kiểm tra quyền đọc còn hiệu lực
  trước khi trừ tiền/tạo đơn (bài → bài/mục/toàn trang; mục → mục/toàn
  trang; gói tháng → chỉ gói tháng; vé ngày → vé ngày/toàn trang), trả
  `already_unlocked` không trừ tiền; nút mua bị khóa trong lúc gọi API.
  Lưu ý: 2 lần mua trùng song song trong cùng mili-giây vẫn có thể lọt
  (không có khóa duy nhất trên bảng `entitlements`) — cần idempotency key
  nếu mở API mua cho bên thứ ba.
- **F5 — Security headers:** mọi phản hồi HTML + API đều có CSP
  (`frame-ancestors 'none'`, inline script/style vẫn cho phép vì trang
  dùng script inline), `X-Frame-Options: DENY`,
  `X-Content-Type-Options: nosniff`, `Referrer-Policy`,
  `Permissions-Policy`.
- **F6 — Lỗi 500 chung:** không còn lộ `e.message` cho client; lỗi thật
  chỉ ghi bằng `console.error` phía server, client chỉ nhận
  `Lỗi máy chủ. Vui lòng thử lại sau.` + `code: internal_error`.
- **F4 — CSRF:** mọi POST/PUT/DELETE đều kiểm tra `Origin`/`Referer` phải
  trùng origin của chính trang (trình duyệt luôn gửi Origin khi POST);
  request không có Origin (curl, API key) vẫn chạy bình thường. Đây là lớp
  thứ hai sau cookie `SameSite=Lax`.
- **F8 — IP allowlist fail-closed:** khi key có giới hạn IP mà không xác
  định được IP thì chặn; chỉ tin `CF-Connecting-IP`, không dùng
  `X-Forwarded-For` (client tự đặt được).
- **F9 — Quản lý API key:** tạo/xoay/thu hồi/xóa key chỉ cho phiên đăng
  nhập bằng mật khẩu; API key (kể cả `admin:full`) chỉ còn được xem danh
  sách và nhật ký, không tự tạo key sống sót được nữa.
- **F11 — Phiên:** đăng nhập mới hủy mọi phiên cũ của cùng tài khoản (1
  phiên/tài khoản — đăng nhập máy khác sẽ đẩy phiên cũ ra, đồng thời chống
  chia sẻ tài khoản trả phí); phiên hết hạn được xóa khi đăng nhập và khi
  gặp lại, không còn nằm mãi trong bảng `sessions`.
- **F13 — Free-claim:** lấy suất đọc miễn phí bằng 1 câu `UPDATE` có điều
  kiện (`free_articles_used < giới hạn`) và kiểm tra số dòng bị đổi, 2 lần
  gọi song song không thể vượt giới hạn tháng.
- **F14 — Cài đặt:** `recommended_count` bắt 1–10 trong nhánh số (trước đây
  nhánh này không bao giờ chạy tới); chỉ key trong allowlist mới được ghi
  vào bảng `settings`, key lạ bị bỏ qua.
- **F15 — Lặt vặt:** `parseCookies` không còn crash với cookie hỏng (bỏ qua
  phần lỗi thay vì 500); `view_count` chỉ đếm 1 lần/trình duyệt/ngày (cookie
  `stn_viewed`); tạo admin lần đầu dùng `INSERT ... WHERE NOT EXISTS` nên 2
  lần gọi cùng lúc không tạo được 2 admin; `compatibility_date` lên
  2026-11-01; bật Workers Observability (logs). Lần đăng nhập sai đã được
  ghi trong bảng `login_attempts` từ đợt F1.

## Còn lại — chưa làm

- **F12 — Đăng ký chưa xác minh email / chưa có CAPTCHA:** cần dịch vụ gửi
  email và khóa Turnstile (Cloudflare) — Wilson cần tạo khóa Turnstile và
  chọn dịch vụ gửi email trước khi làm; không làm trong đợt này.

## Checklist trước ngày bán chính thức

- [x] Thay stub nạp ví + stub cổng thanh toán bằng webhook thật (SePay xong 2026-12-02; còn MoMo/ZaloPay/VNPay).
- [ ] Lưu mọi khóa merchant bằng Workers secrets; quét lại repo, chắc chắn
      không có khóa/mật khẩu nào được commit.
- [ ] Gắn tên miền riêng + HTTPS bắt buộc; bật WAF / Rate Limiting / Turnstile.
- [ ] Tạo admin thật qua `/api/admin/setup`, xóa mọi tài khoản test.
- [ ] Tạo 1 API key toàn quyền cho tool/AI, giới hạn IP, ghi lại nơi an toàn.
- [ ] Sao lưu D1 định kỳ; kiểm tra khôi phục.
- [ ] Kiểm trực quan bằng trình duyệt thật: đăng nhập, mua, hết hạn tự khóa,
      đổi ngôn ngữ VI/EN, mobile 390px.
- [ ] Rà soát pháp lý/thuế cho bán nội dung số và hoàn tiền (xem kế hoạch
      trong `ke-hoach-trang-tin-tra-phi.pdf`); chính sách hoàn tiền phải chốt
      trước khi thu tiền.
