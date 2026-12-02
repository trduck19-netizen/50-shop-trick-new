# Cloudflare Builds — auto-deploy (nối Git)

Repo: `trduck19-netizen/50-shop-trick-new` (PUBLIC), nhánh `main`.

Cấu hình đã tạo 2026-12-02 (kiểm lại bằng API, cả 2 đều `auto_build_enabled: true`):

| Worker | Tag | Root directory | Deploy command | Build command |
|---|---|---|---|---|
| shop-trick-new (khách) | `799dee7cf7434d468194333b7fd5a02a` | `customer` | `npx wrangler deploy` | (trống) |
| shop-trick-new-admin | `95645c5037e14dc398fd61b7a128e783` | `admin` | `npx wrangler deploy` | (trống) |

- Build token riêng: `shop-trick-new build token` (`55088da8-aef0-4f9f-9f72-9d1cb4ec6bc9`).
  Worker khách dùng token `507354f9-eb3e-40f9-ad91-36599cfa1d59` do dashboard tự gán lúc Connect.
  **Cập nhật 2026-12-02 16:0x:** token riêng tạo qua API bị Builds báo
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
