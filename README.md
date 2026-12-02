# Shop Trick New — Trang tin tức trả phí (production codebase)

Tin tức trả phí cho độc giả Việt Nam, thu tiền VNĐ, nội dung viết lại có ghi
nguồn + bài tự viết, đa ngôn ngữ Việt (chính) / Anh (phụ). Bán cả lẻ từng bài
lẫn gói tháng toàn trang. Chạy trên Cloudflare Workers + D1.

## Kiến trúc (theo skill Cloudflare đã cài)

Dự án **mới** dùng **Workers + Static Assets**, **không dùng Pages** (Pages chỉ
giữ lại cho các deploy cũ như GNN, Universal Mall). Ở đây mỗi trang là **một
Worker tự chứa**: cùng một file `.js` vừa phục vụ HTML/CSS/JS inline, vừa
cung cấp JSON API, không cần build step, không có npm dependency.

```
Cloudflare account
├── Worker: shop-trick-new          (trang khách)  ─┐
├── Worker: shop-trick-new-admin    (trang quản trị) ├─ cùng 1 D1: shop-trick-new-db
└── D1: shop-trick-new-db           (users, articles, entitlements, …)
    (R2 cho ảnh bài viết — thêm ở bước production, xem SECURITY.md)
```

Luồng tiền / quyền đọc đi qua đúng một bảng trung tâm: **`entitlements`**
(`user_id, scope, scope_id, price_paid, starts_at, expires_at`). Mọi yêu cầu
đọc bài đều kiểm tra `expires_at > now` **phía server**; hết hạn là bài tự
khóa lại — không có trạng thái "mở vĩnh viễn" nào trong code.

## File trong thư mục này

| File | Nội dung |
|---|---|
| `schema.sql` | Toàn bộ schema D1 + seed: 5 danh mục, 12 bài mẫu VI+EN, cài đặt mặc định (giá, thời hạn, popup). |
| `worker-customer.js` | Trang khách: HTML inline + API `/api/*` (đăng ký/đăng nhập, danh mục, bài viết + paywall server-side, mở khóa, ví, tài khoản). |
| `worker-admin.js` | Trang quản trị: HTML inline + API `/api/admin/*` (dashboard, mục tin, bài viết, giá & thời hạn, bảng thông báo, người dùng, đơn hàng, API key toàn quyền). |
| `test-smoke.mjs` | Kiểm thử chức năng 39 case với `node:sqlite` đóng vai D1 (không cần Cloudflare). |
| `package.json` | Chỉ để Node hiểu `.js` là ESM khi chạy test local (`type: module`). |
| `README.md` | Tài liệu này. |
| `SECURITY.md` | Cái gì đã khóa phía server, cái gì còn là stub, checklist trước khi bán thật. |

## Trang khách — những gì đã có

- Thanh ghim đầu trang: **Tất cả** (luôn đầu tiên, không xóa/ẩn được) + các
  mục danh mục lấy từ API, bấm để lọc. Tên/thứ tự/ẩn-hiện do admin cài.
- Trên cùng: bài **nổi bật** lớn + cột **Mới cập nhật** (5 bài) + **Bài hot**
  xếp hạng 1–5. Dưới: **Bài đề cử** đúng số lượng cài trong admin (mặc định
  3), rồi bảng giá 4 gói và lưới bài mới nhất.
- Trang đọc bài: chưa mở khóa chỉ thấy sapo + ~20% đầu (tỷ lệ cài được).
  Nút mở khóa bật **bảng thông báo nổi** trước khi mua: giá, thời hạn đọc,
  ngày bắt đầu, ngày giờ hết hạn chính xác, cảnh báo hết hạn sẽ tự khóa lại.
- Mua bằng ví (trừ tiền thật trong ví, ghi `wallet_ledger` + `orders` +
  `entitlements` trong một batch). Cổng SePay / MoMo / ZaloPay / VNPay tạo
  đơn `pending` và trả về thông tin stub — xem `SECURITY.md`.
- **3 bài đọc miễn phí/tháng** (`POST /api/articles/:slug/free-claim`),
  tính theo tháng UTC, mỗi lượt tạo entitlement 30 ngày giá 0đ.
- Cổng đăng nhập: đăng ký / đăng nhập / đăng xuất, trang **Tài khoản của
  tôi** liệt kê quyền đọc còn hiệu lực kèm số ngày còn lại và ngày hết hạn,
  lịch sử đơn hàng, nạp ví.
- Chuyển VI/EN dịch toàn bộ khung trang và nội dung bài (bản dịch lưu trong
  `article_translations`).

### API trang khách (tóm tắt)

| Endpoint | Ghi chú |
|---|---|
| `GET /api/health`, `GET /api/settings/public` | Trạng thái + giá/thời hạn công khai |
| `GET /api/categories?lang=` | Chỉ mục đang hiển thị, theo `sort_order` |
| `GET /api/articles?lang=&category=&flag=&limit=&offset=` | `flag`: featured / hot / recommended |
| `GET /api/articles/:slug?lang=` | **Paywall server-side**: chỉ trả toàn văn khi có entitlement còn hạn |
| `POST /api/articles/:slug/free-claim` | Dùng 1 lượt đọc miễn phí (cần đăng nhập) |
| `POST /api/unlock/notice` | Dữ liệu cho bảng thông báo trước khi mua |
| `POST /api/unlock` | Mua bằng ví hoặc tạo đơn chờ qua cổng khác |
| `POST /api/wallet/topup` | **Stub thử nghiệm** — cộng số dư mẫu, chưa trừ tiền thật |
| `POST /api/auth/register|login|logout`, `GET /api/auth/me` | Phiên cookie HttpOnly |
| `GET /api/me/unlocks`, `GET /api/me/orders` | Quyền đọc + đơn hàng của tài khoản |

## Trang quản trị — những gì đã có

- **Tổng quan:** độc giả, bài đã đăng, doanh thu đã thu, quyền đọc đang hiệu
  lực, bài đọc nhiều nhất, quyền đọc sắp hết hạn (3 ngày tới).
- **Mục tin & thanh ghim:** đổi tên VI/EN, thêm/bớt, ẩn/hiện, sắp xếp thứ tự;
  xem trước thanh ghim trang khách ngay trong panel. Xóa mục còn bài sẽ bị
  chặn (409).
- **Bài viết:** tạo bài VI+EN (tiêu đề, tóm tắt, nội dung, tác giả, nguồn +
  link nguồn), gắn cờ Nổi bật / Hot / Đề cử / Tin nóng. **Đề cử tối đa đúng
  số cài trong admin** (mặc định 3) — vượt sẽ bị chặn cả ở API lẫn UI.
- **Giá & thời hạn mở khóa:** giá bài lẻ thường/chuyên sâu, danh mục/tháng,
  toàn trang tháng/quý/năm, vé ngày, nạp ví tối thiểu; thời hạn đọc từng loại
  (mặc định bài lẻ 30 ngày, danh mục 30 ngày, vé ngày 24 giờ).
- **Bảng thông báo trước khi mua:** bật/tắt, hiện giá / số ngày / ngày hết
  hạn / cảnh báo tự khóa; nút **Xem thử bảng thông báo** mở đúng bảng độc
  giả sẽ thấy, ngày hết hạn tính theo cài đặt hiện tại.
- **Người dùng:** danh sách, khóa/mở tài khoản (khóa xong hủy luôn phiên).
- **Thanh toán & đơn hàng:** danh sách đơn (trạng thái, cổng, số tiền).
- **API Key (toàn quyền):** tạo/liệt kê/thu hồi/xoay khóa; khóa hiển thị
  **một lần duy nhất**, chỉ lưu **SHA-256 hash** + tiền tố 12 ký tự; phạm vi
  quyền, giới hạn IP, nhật ký sử dụng. Tool/AI bên ngoài gọi
  `/api/admin/*` với header `X-API-Key`.
- **Thiết lập:** tên trang VI/EN, số bài đề cử.

### API quản trị (tóm tắt)

| Endpoint | Ghi chú |
|---|---|
| `GET /api/admin/setup-status`, `POST /api/admin/setup` | Tạo admin đầu tiên — **chỉ chạy khi chưa có admin nào** |
| `POST /api/admin/login|logout`, `GET /api/admin/me` | Phiên admin 24 giờ |
| `GET /api/admin/stats` | Tổng quan |
| `GET/POST/PUT/DELETE /api/admin/categories[/:id]` | Quản lý mục tin |
| `GET/POST/PUT/DELETE /api/admin/articles[/:id]` | Quản lý bài viết |
| `GET/PUT /api/admin/settings` | Giá, thời hạn, popup, thiết lập chung |
| `GET /api/admin/users`, `POST /api/admin/users/:id/lock|unlock` | Người dùng |
| `GET /api/admin/orders`, `GET /api/admin/payments` | Đơn hàng, thanh toán |
| `GET /api/admin/entitlements?filter=expiring\|expired\|active` | Theo dõi quyền đọc sắp hết hạn |
| `GET/POST /api/admin/api-keys`, `POST /api/admin/api-keys/:id/revoke\|rotate`, `GET /api/admin/api-keys/:id/logs`, `DELETE /api/admin/api-keys/:id` | API key toàn quyền |

Mọi API `/api/admin/*` (trừ setup/login/health) chấp nhận **cả hai** cách xác
thực: cookie phiên quản trị **hoặc** header `X-API-Key` với scope
`admin:full`.

## Triển khai lên Cloudflare (qua API, không cần wrangler)

Thứ tự bắt buộc: **D1 trước, Worker sau** (Worker cần binding `DB` trỏ tới
D1 đã có dữ liệu).

### 1. Tạo D1 và nạp schema

```bash
ACCOUNT_ID=<id tài khoản Cloudflare>
# Tạo database (trả về uuid)
curl -X POST "https://api.cloudflare.com/client/v4/accounts/$ACCOUNT_ID/d1/database" \
  -H "Authorization: Bearer $CLOUDFLARE_API_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"name":"shop-trick-new-db"}'
# Nạp schema.sql: chia file thành từng câu lệnh và gửi qua endpoint query,
# hoặc dùng: wrangler d1 execute shop-trick-new-db --file=schema.sql
# (API query endpoint nhận tối đa 100 câu / lần — schema.sql đã chia sẵn.)
```

### 2. Tạo 2 Worker và gắn binding D1

Mỗi Worker upload bằng `PUT /accounts/{id}/workers/scripts/{name}` với
`multipart/form-data`: part `metadata` (JSON: `main_module`,
`compatibility_date: "2025-01-01"`, `bindings: [{type:"d1", name:"DB",
database_id:"<uuid>", database_name:"shop-trick-new-db"}]`) và part file
script (`worker-customer.js` → script `shop-trick-new`,
`worker-admin.js` → script `shop-trick-new-admin`).

Sau đó bật subdomain `*.workers.dev` cho mỗi Worker
(`PUT /accounts/{id}/workers/scripts/{name}/subdomain` với
`{"enabled":true}`), hoặc gắn route tên miền riêng khi đã chốt tên miền.

### 3. Tạo tài khoản quản trị đầu tiên

```bash
curl -X POST "https://<admin-worker>/api/admin/setup" \
  -H "Content-Type: application/json" \
  -d '{"email":"admin@shoptricknew.vn","password":"<mat-khau-manh-10-ky-tu-tro-len>"}'
```

Endpoint này trả 403 ngay khi đã có admin. Sau đó đăng nhập ở trang admin
và đổi mật khẩu định kỳ. **Không có tài khoản/mật khẩu mặc định nào trong
code hay trong `schema.sql`.**

## Cài đặt mặc định (đã seed trong `schema.sql`, đổi được trong admin)

| Nhóm | Giá trị |
|---|---|
| Bài lẻ thường / chuyên sâu | 5.000đ / 10.000đ |
| 1 danh mục / tháng | 49.000đ |
| Toàn trang tháng / quý / năm | 99.000đ / 249.000đ / 790.000đ |
| Vé ngày | 19.000đ / 24 giờ |
| Thời hạn đọc: bài lẻ / danh mục / toàn trang tháng | 30 ngày (quý 90, năm 365) |
| Bài miễn phí / tháng, xem trước miễn phí | 3 bài, 20% |
| Nạp ví tối thiểu | 20.000đ |
| Bài đề cử trên trang chủ | 3 bài |

## Giao diện (better-ui / better-motion)

- Bo góc ngoài = bo góc trong + padding (thẻ 16px = trong 8px + đệm 8px).
- Bóng đổ tạo chiều cao, viền chỉ dùng cho cấu trúc / ô nhập / trạng thái
  chọn. Ảnh bìa bài viết là khối màu + chữ (không dùng ảnh AI, không dùng
  ảnh stock): viền 1px `oklch(0 0 0 / .1)`, lệch vào 1px.
- Hover chỉ trong `@media (hover: hover)`; icon một bộ SVG duy nhất,
  `currentColor`, nét 1.5px (chữ 400) → 2.5px (chữ 700).
- Nhấn nút scale `0.96` trong 150ms ease-out; modal vào 350–450ms, ra ngắn
  hơn; entrance trang chủ stagger 100ms; chỉ transition đúng thuộc tính đổi;
  `prefers-reduced-motion` chuyển mọi chuyển động thành mờ opacity.
- Responsive: lưới 3 cột → 2 cột → 1 cột, không tràn ngang.

## Kiểm thử

```bash
node test-smoke.mjs   # 39 case, dùng node:sqlite làm D1 (cần Node >= 22)
```

Đã chạy và đạt **39/39**: paywall ẩn toàn văn với khách vãng lai, mở khóa
miễn phí, nạp ví stub + mua bằng ví, hết hạn tự khóa lại, sai mật khẩu bị
chặn, tạo admin đầu tiên + chặn tạo admin thứ hai, API key tạo/xem/thu hồi,
khóa lưu dạng hash, API không xác thực bị chặn, cả hai trang HTML đều phục vụ
được. Chưa kiểm bằng trình duyệt thật — xem `SECURITY.md` mục "Chưa kiểm".
