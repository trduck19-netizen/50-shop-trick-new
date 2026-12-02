-- ============================================================================
-- Shop Trick New — D1 schema
-- Run in order with:  wrangler d1 execute shop-trick-new-db --file=schema.sql
--   (or the Cloudflare API D1 batch endpoint)
-- All timestamps are ISO-8601 UTC. Money is integer VND. Booleans are 0/1.
-- No secrets, keys or passwords are stored in this file. The first admin
-- account is created via POST /api/admin/setup on the admin Worker, which
-- only works while zero admin users exist.
-- ============================================================================

PRAGMA foreign_keys = ON;

-- ---------------------------------------------------------------- users
CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  email TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  password_salt TEXT NOT NULL,
  display_name TEXT NOT NULL DEFAULT '',
  role TEXT NOT NULL DEFAULT 'reader' CHECK (role IN ('reader','admin')),
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','locked')),
  wallet_balance INTEGER NOT NULL DEFAULT 0,
  free_articles_used INTEGER NOT NULL DEFAULT 0,
  free_articles_month TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_users_email ON users(email);
CREATE INDEX IF NOT EXISTS idx_users_role ON users(role);

-- ---------------------------------------------------------------- sessions
-- Session tokens are stored ONLY as SHA-256 hashes. The raw token is set
-- as a cookie (HttpOnly, Secure, SameSite=Lax) and never stored in D1.
CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash TEXT NOT NULL UNIQUE,
  expires_at TEXT NOT NULL,
  user_agent TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_token ON sessions(token_hash);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);

-- Login brute-force protection (F1): one row per email/IP key per 15-min window.
CREATE TABLE IF NOT EXISTS login_attempts (
  key TEXT PRIMARY KEY,
  count INTEGER NOT NULL DEFAULT 0,
  window_start TEXT NOT NULL,
  last_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_login_attempts_window ON login_attempts(window_start);

-- ---------------------------------------------------------------- categories
CREATE TABLE IF NOT EXISTS categories (
  id TEXT PRIMARY KEY,
  slug TEXT NOT NULL UNIQUE,
  name_vi TEXT NOT NULL,
  name_en TEXT NOT NULL,
  sort_order INTEGER NOT NULL DEFAULT 0,
  is_visible INTEGER NOT NULL DEFAULT 1,
  is_system INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_categories_order ON categories(sort_order);

-- ---------------------------------------------------------------- articles
CREATE TABLE IF NOT EXISTS articles (
  id TEXT PRIMARY KEY,
  slug TEXT NOT NULL UNIQUE,
  category_id TEXT NOT NULL REFERENCES categories(id),
  author TEXT NOT NULL DEFAULT '',
  source_name TEXT NOT NULL DEFAULT '',
  source_url TEXT NOT NULL DEFAULT '',
  image_url TEXT NOT NULL DEFAULT '',
  is_featured INTEGER NOT NULL DEFAULT 0,
  is_hot INTEGER NOT NULL DEFAULT 0,
  is_recommended INTEGER NOT NULL DEFAULT 0,
  is_breaking INTEGER NOT NULL DEFAULT 0,
  price_type TEXT NOT NULL DEFAULT 'regular' CHECK (price_type IN ('regular','indepth')),
  status TEXT NOT NULL DEFAULT 'published' CHECK (status IN ('published','draft')),
  view_count INTEGER NOT NULL DEFAULT 0,
  published_at TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_articles_category ON articles(category_id);
CREATE INDEX IF NOT EXISTS idx_articles_flags ON articles(is_featured, is_hot, is_recommended);
CREATE INDEX IF NOT EXISTS idx_articles_published ON articles(published_at DESC);

-- ---------------------------------------------------------------- article_translations
CREATE TABLE IF NOT EXISTS article_translations (
  id TEXT PRIMARY KEY,
  article_id TEXT NOT NULL REFERENCES articles(id) ON DELETE CASCADE,
  lang TEXT NOT NULL CHECK (lang IN ('vi','en')),
  title TEXT NOT NULL,
  excerpt TEXT NOT NULL,
  content TEXT NOT NULL,
  UNIQUE (article_id, lang)
);
CREATE INDEX IF NOT EXISTS idx_translations_article ON article_translations(article_id);

-- ---------------------------------------------------------------- entitlements (the centre of the paywall)
-- scope: article | category | site | daypass
-- scope_id: article id | category id | 'site' | 'daypass'
-- An entitlement is valid only when expires_at > now (checked server-side
-- on every article request). Expired rows stay as history; the article
-- auto-locks again because the check fails.
CREATE TABLE IF NOT EXISTS entitlements (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  scope TEXT NOT NULL CHECK (scope IN ('article','category','site','daypass')),
  scope_id TEXT NOT NULL,
  price_paid INTEGER NOT NULL DEFAULT 0,
  payment_method TEXT NOT NULL DEFAULT 'wallet',
  starts_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  order_id TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ent_user ON entitlements(user_id, expires_at);
CREATE INDEX IF NOT EXISTS idx_ent_scope ON entitlements(scope, scope_id, expires_at);

-- ---------------------------------------------------------------- orders
CREATE TABLE IF NOT EXISTS orders (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  type TEXT NOT NULL CHECK (type IN ('article','category','site','daypass','wallet_topup')),
  scope TEXT NOT NULL,
  scope_id TEXT NOT NULL DEFAULT '',
  amount INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','paid','expired','refunded','failed')),
  payment_provider TEXT NOT NULL DEFAULT 'wallet',
  provider_ref TEXT NOT NULL DEFAULT '',
  payment_code TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  paid_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_orders_user ON orders(user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_orders_status ON orders(status);
CREATE INDEX IF NOT EXISTS idx_orders_payment_code ON orders(payment_code);

-- ---------------------------------------------------------------- SePay webhook log
-- id = SePay transaction id (INTEGER PRIMARY KEY: INSERT OR IGNORE dedupes
-- SePay's retries of the same transaction for free).
CREATE TABLE IF NOT EXISTS sepay_webhooks (
  id INTEGER PRIMARY KEY,
  received_at TEXT NOT NULL,
  payload TEXT NOT NULL,
  matched_order_id TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'unmatched',
  note TEXT NOT NULL DEFAULT ''
);

-- ---------------------------------------------------------------- payments
CREATE TABLE IF NOT EXISTS payments (
  id TEXT PRIMARY KEY,
  order_id TEXT NOT NULL REFERENCES orders(id) ON DELETE CASCADE,
  provider TEXT NOT NULL,
  provider_ref TEXT NOT NULL DEFAULT '',
  amount INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','paid','failed','refunded')),
  raw_payload TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_payments_order ON payments(order_id);

-- ---------------------------------------------------------------- wallet_ledger
CREATE TABLE IF NOT EXISTS wallet_ledger (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  amount INTEGER NOT NULL,
  balance_after INTEGER NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('topup','purchase','refund','free_claim')),
  ref_id TEXT NOT NULL DEFAULT '',
  note TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ledger_user ON wallet_ledger(user_id, created_at DESC);

-- ---------------------------------------------------------------- api_keys
-- Full-site control keys for external tools / AI. The raw key is shown
-- ONCE at creation and NEVER stored: only key_hash (SHA-256) is kept.
-- key_prefix (e.g. stn_a1b2c3d4) is stored so keys can be identified.
CREATE TABLE IF NOT EXISTS api_keys (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  key_prefix TEXT NOT NULL UNIQUE,
  key_hash TEXT NOT NULL UNIQUE,
  scopes TEXT NOT NULL DEFAULT '["admin:full"]',
  ip_allowlist TEXT NOT NULL DEFAULT '',
  is_active INTEGER NOT NULL DEFAULT 1,
  last_used_at TEXT,
  created_at TEXT NOT NULL,
  created_by TEXT NOT NULL DEFAULT '',
  expires_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_apikeys_hash ON api_keys(key_hash);

-- ---------------------------------------------------------------- api_key_logs
CREATE TABLE IF NOT EXISTS api_key_logs (
  id TEXT PRIMARY KEY,
  key_id TEXT NOT NULL REFERENCES api_keys(id) ON DELETE CASCADE,
  method TEXT NOT NULL,
  path TEXT NOT NULL,
  status INTEGER NOT NULL DEFAULT 0,
  ip TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_apikey_logs ON api_key_logs(key_id, created_at DESC);

-- ---------------------------------------------------------------- settings
CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

-- =========================================================== seed: settings
INSERT OR IGNORE INTO settings (key, value, updated_at) VALUES
  ('site_name_vi', 'Shop Trick New', '2026-12-02T00:00:00Z'),
  ('site_name_en', 'Shop Trick New', '2026-12-02T00:00:00Z'),
  ('price_article_regular', '5000', '2026-12-02T00:00:00Z'),
  ('price_article_indepth', '10000', '2026-12-02T00:00:00Z'),
  ('price_category_month', '49000', '2026-12-02T00:00:00Z'),
  ('price_site_month', '99000', '2026-12-02T00:00:00Z'),
  ('price_site_quarter', '249000', '2026-12-02T00:00:00Z'),
  ('price_site_year', '790000', '2026-12-02T00:00:00Z'),
  ('price_daypass', '19000', '2026-12-02T00:00:00Z'),
  ('duration_article_days', '30', '2026-12-02T00:00:00Z'),
  ('duration_category_days', '30', '2026-12-02T00:00:00Z'),
  ('duration_site_month_days', '30', '2026-12-02T00:00:00Z'),
  ('duration_site_quarter_days', '90', '2026-12-02T00:00:00Z'),
  ('duration_site_year_days', '365', '2026-12-02T00:00:00Z'),
  ('duration_daypass_hours', '24', '2026-12-02T00:00:00Z'),
  ('free_articles_per_month', '3', '2026-12-02T00:00:00Z'),
  ('free_preview_percent', '20', '2026-12-02T00:00:00Z'),
  ('popup_enabled', '1', '2026-12-02T00:00:00Z'),
  ('popup_show_price', '1', '2026-12-02T00:00:00Z'),
  ('popup_show_days', '1', '2026-12-02T00:00:00Z'),
  ('popup_show_expiry', '1', '2026-12-02T00:00:00Z'),
  ('popup_show_warning', '1', '2026-12-02T00:00:00Z'),
  ('wallet_min_topup', '20000', '2026-12-02T00:00:00Z'),
  ('recommended_count', '3', '2026-12-02T00:00:00Z'),
  ('hot_window_hours', '72', '2026-12-02T00:00:00Z'),
  ('sepay_enabled', '0', '2026-12-02T00:00:00Z'),
  ('sepay_bank_account', '', '2026-12-02T00:00:00Z'),
  ('sepay_bank', '', '2026-12-02T00:00:00Z'),
  ('sepay_account_holder', '', '2026-12-02T00:00:00Z'),
  ('sepay_payment_prefix', 'STN', '2026-12-02T00:00:00Z'),
  ('sepay_webhook_secret', '', '2026-12-02T00:00:00Z'),
  ('sepay_webhook_api_key', '', '2026-12-02T00:00:00Z'),
  ('sepay_api_token', '', '2026-12-02T00:00:00Z'),
  ('sepay_api_base_url', 'https://userapi.sepay.vn/v2/transactions', '2026-12-02T00:00:00Z');

-- =========================================================== seed: categories
INSERT OR IGNORE INTO categories (id, slug, name_vi, name_en, sort_order, is_visible, is_system, created_at, updated_at) VALUES
  ('cat-kinh-te', 'kinh-te', 'Kinh tế', 'Economy', 1, 1, 0, '2026-12-02T00:00:00Z', '2026-12-02T00:00:00Z'),
  ('cat-cong-nghe', 'cong-nghe', 'Công nghệ', 'Technology', 2, 1, 0, '2026-12-02T00:00:00Z', '2026-12-02T00:00:00Z'),
  ('cat-meo', 'meo-thu-thuat', 'Mẹo & Thủ thuật', 'Tips & Tricks', 3, 1, 0, '2026-12-02T00:00:00Z', '2026-12-02T00:00:00Z'),
  ('cat-doi-song', 'doi-song', 'Đời sống', 'Lifestyle', 4, 1, 0, '2026-12-02T00:00:00Z', '2026-12-02T00:00:00Z'),
  ('cat-giai-tri', 'giai-tri', 'Giải trí', 'Entertainment', 5, 1, 0, '2026-12-02T00:00:00Z', '2026-12-02T00:00:00Z');

-- =========================================================== seed: articles
-- 12 original sample articles (written for this seed, not copied).
INSERT OR IGNORE INTO articles (id, slug, category_id, author, source_name, source_url, image_url, is_featured, is_hot, is_recommended, is_breaking, price_type, status, published_at, created_at, updated_at) VALUES
  ('art-01', 'thi-truong-chung-khoan-sang-dau-thang-12', 'cat-kinh-te', 'Ban biên tập', 'Shop Trick New', '', 'https://images.unsplash.com/photo-1611974789855-9c2a0a7236a3?w=1200&q=80&auto=format&fit=crop', 1, 1, 1, 0, 'indepth', 'published', '2026-12-02T01:00:00Z', '2026-12-02T00:00:00Z', '2026-12-02T00:00:00Z'),
  ('art-02', 'ai-tren-dien-thoai-gia-re', 'cat-cong-nghe', 'Ban biên tập', 'Shop Trick New', '', 'https://images.unsplash.com/photo-1677442136019-21780ecad995?w=1200&q=80&auto=format&fit=crop', 0, 1, 1, 0, 'regular', 'published', '2026-12-02T02:00:00Z', '2026-12-02T00:00:00Z', '2026-12-02T00:00:00Z'),
  ('art-03', 'meo-tiet-kiem-dien-mua-nong', 'cat-meo', 'Ban biên tập', 'Shop Trick New', '', 'https://images.unsplash.com/photo-1509391366360-2e959784a276?w=1200&q=80&auto=format&fit=crop', 0, 0, 1, 0, 'regular', 'published', '2026-12-01T08:00:00Z', '2026-12-02T00:00:00Z', '2026-12-02T00:00:00Z'),
  ('art-04', 'gia-vang-trong-nuoc-bien-dong', 'cat-kinh-te', 'Ban biên tập', 'Shop Trick New', '', 'https://images.unsplash.com/photo-1590283603385-17ffb3a7f29f?w=1200&q=80&auto=format&fit=crop', 0, 1, 0, 0, 'regular', 'published', '2026-12-02T03:00:00Z', '2026-12-02T00:00:00Z', '2026-12-02T00:00:00Z'),
  ('art-05', 'bao-mat-tai-khoan-ngan-hang-so', 'cat-cong-nghe', 'Ban biên tập', 'Shop Trick New', '', 'https://images.unsplash.com/photo-1563986768609-322da13575f3?w=1200&q=80&auto=format&fit=crop', 0, 1, 0, 0, 'indepth', 'published', '2026-12-01T10:00:00Z', '2026-12-02T00:00:00Z', '2026-12-02T00:00:00Z'),
  ('art-06', 'an-sang-nhanh-du-chat-cho-nguoi-di-lam', 'cat-doi-song', 'Ban biên tập', 'Shop Trick New', '', 'https://images.unsplash.com/photo-1504754524776-8f4f37790ca0?w=1200&q=80&auto=format&fit=crop', 0, 0, 0, 0, 'regular', 'published', '2026-12-01T07:00:00Z', '2026-12-02T00:00:00Z', '2026-12-02T00:00:00Z'),
  ('art-07', 'phim-viet-ra-rap-dip-cuoi-nam', 'cat-giai-tri', 'Ban biên tập', 'Shop Trick New', '', 'https://images.unsplash.com/photo-1489599849927-2ee91cede3ba?w=1200&q=80&auto=format&fit=crop', 0, 1, 0, 0, 'regular', 'published', '2026-12-01T12:00:00Z', '2026-12-02T00:00:00Z', '2026-12-02T00:00:00Z'),
  ('art-08', 'huong-dan-dang-ky-kinh-doanh-online', 'cat-kinh-te', 'Ban biên tập', 'Shop Trick New', '', 'https://images.unsplash.com/photo-1454165804606-c3d57bc86b40?w=1200&q=80&auto=format&fit=crop', 0, 0, 0, 0, 'indepth', 'published', '2026-11-30T09:00:00Z', '2026-12-02T00:00:00Z', '2026-12-02T00:00:00Z'),
  ('art-09', 'tai-nghe-chong-on-gia-tot-2026', 'cat-cong-nghe', 'Ban biên tập', 'Shop Trick New', '', 'https://images.unsplash.com/photo-1505740420928-5e560c06d30e?w=1200&q=80&auto=format&fit=crop', 0, 0, 0, 0, 'regular', 'published', '2026-11-30T14:00:00Z', '2026-12-02T00:00:00Z', '2026-12-02T00:00:00Z'),
  ('art-10', 'sap-xep-nha-nho-goi-gon-hon', 'cat-meo', 'Ban biên tập', 'Shop Trick New', '', 'https://images.unsplash.com/photo-1586023492125-27b2c045efd7?w=1200&q=80&auto=format&fit=crop', 0, 0, 0, 0, 'regular', 'published', '2026-11-29T08:00:00Z', '2026-12-02T00:00:00Z', '2026-12-02T00:00:00Z'),
  ('art-11', 'tap-the-duc-tai-nha-15-phut-moi-ngay', 'cat-doi-song', 'Ban biên tập', 'Shop Trick New', '', 'https://images.unsplash.com/photo-1518611012118-696072aa579a?w=1200&q=80&auto=format&fit=crop', 0, 0, 0, 0, 'regular', 'published', '2026-11-29T10:00:00Z', '2026-12-02T00:00:00Z', '2026-12-02T00:00:00Z'),
  ('art-12', 'nhac-viet-thang-12-co-gi-moi', 'cat-giai-tri', 'Ban biên tập', 'Shop Trick New', '', 'https://images.unsplash.com/photo-1493225457124-a3eb161ffa5f?w=1200&q=80&auto=format&fit=crop', 0, 0, 0, 0, 'regular', 'published', '2026-11-28T16:00:00Z', '2026-12-02T00:00:00Z', '2026-12-02T00:00:00Z');

-- =========================================================== seed: translations
-- Vietnamese (original) + English (translation) for each article.
INSERT OR IGNORE INTO article_translations (id, article_id, lang, title, excerpt, content) VALUES
('tr-01-vi', 'art-01', 'vi', 'Thị trường chứng khoán sáng đầu tháng 12: dòng tiền quay lại nhóm ngân hàng', 'Thanh khoản cải thiện rõ trong phiên sáng, nhóm ngân hàng và chứng khoán dẫn dắt đà tăng.', 'Phiên giao dịch sáng đầu tháng 12 ghi nhận thanh khoản cải thiện rõ so với tuần trước. Dòng tiền tập trung vào nhóm ngân hàng và chứng khoán, hai nhóm vốn hóa lớn nhất thị trường. Các nhà đầu tư cá nhân vẫn thận trọng, trong khi khối ngoại mua ròng nhẹ ở một số mã đầu ngành. Chuyên gia khuyến nghị nhà đầu tư không nên mua đuổi khi giá đã tăng nhanh trong hai phiên liên tiếp, mà nên chờ các nhịp điều chỉnh để cơ cấu danh mục. Về dài hạn, triển vọng vẫn tích cực nhờ mặt bằng lãi suất thấp và lợi nhuận doanh nghiệp niêm yết đang phục hồi. Bài viết phân tích kỹ ba kịch bản cho tháng 12, gồm kịch bản tích cực, kịch bản đi ngang và kịch bản điều chỉnh, kèm các mốc kỹ thuật cần theo dõi.' || char(10) || 'Đáng chú ý, nhóm cổ phiếu vốn hóa vừa và nhỏ cũng bắt đầu thu hút dòng tiền sau nhiều tuần bị bỏ quên. Một số mã bất động sản khu công nghiệp và bán lẻ tăng trần với thanh khoản gấp ba lần trung bình 20 phiên, cho thấy khẩu vị rủi ro của nhà đầu tư đang cải thiện.' || char(10) || 'Dù vậy, rủi ro vẫn còn. Biến động từ thị trường thế giới và áp lực tỷ giá có thể khiến dòng tiền ngoại đảo chiều bất cứ lúc nào. Nhà đầu tư nên giữ tỷ trọng cổ phiếu ở mức vừa phải và ưu tiên các doanh nghiệp có dòng tiền ổn định thay vì chạy theo sóng ngắn hạn.'),
('tr-01-en', 'art-01', 'en', 'Stock market on the first morning of December: money returns to bank stocks', 'Liquidity improved clearly in the morning session, with banks and brokers leading the gains.', 'The first morning session of December recorded clearly improved liquidity compared with last week. Money flowed into banks and brokerage stocks, the two largest groups by market capitalisation. Retail investors stayed cautious, while foreign investors bought modestly in several leading names. Analysts advise against chasing prices after two fast rising sessions, and suggest waiting for pullbacks to rebalance portfolios. The longer-term outlook remains positive thanks to low interest rates and recovering listed-company earnings. This article works through three scenarios for December — positive, sideways and correction — with the technical levels to watch.' || char(10) || 'Notably, mid- and small-cap stocks are also starting to attract money after weeks of neglect. Several industrial property and retail names hit their daily limits with volume three times the 20-session average, a sign that risk appetite is improving.' || char(10) || 'Risks remain, however. Swings in world markets and pressure on the exchange rate could reverse foreign flows at any time. Investors should keep equity exposure moderate and favour companies with steady cash flow instead of chasing short-term waves.'),
('tr-02-vi', 'art-02', 'vi', 'AI trên điện thoại giá rẻ: dùng được thật hay chỉ là quảng cáo?', 'Nhiều mẫu điện thoại tầm trung đã có tính năng AI, nhưng trải nghiệm thực tế khác nhau rất nhiều.', 'Chỉ trong một năm, tính năng AI đã xuất hiện trên cả những mẫu điện thoại tầm trung. Tuy nhiên, không phải tính năng nào cũng chạy trên máy: nhiều tác vụ vẫn cần gửi lên máy chủ, vừa chậm vừa tốn dữ liệu. Bài viết thử nghiệm bốn mẫu máy phổ biến, đo thời gian xử lý khi tóm tắt văn bản, xóa vật thể trong ảnh và dịch trực tiếp. Kết quả cho thấy chỉ hai mẫu xử lý nhanh và ổn định khi không có mạng. Người mua nên kiểm tra ba điểm trước khi quyết định: AI chạy trên máy hay trên đám mây, dung lượng bộ nhớ còn trống sau khi cập nhật, và chính sách cập nhật phần mềm của hãng.' || char(10) || 'Một điểm khác biệt nữa nằm ở quyền riêng tư. Tính năng chạy trên máy không gửi dữ liệu ra ngoài, trong khi tính năng chạy trên đám mây đồng nghĩa với việc ảnh và văn bản của người dùng được tải lên máy chủ của hãng. Với người thường xuyên xử lý tài liệu nhạy cảm, đây là yếu tố đáng cân nhắc không kém tốc độ.' || char(10) || 'Các hãng cho biết thế hệ chip tiếp theo sẽ xử lý được nhiều tác vụ AI hơn ngay trên máy, đồng thời giảm mức tiêu thụ pin. Người dùng không cần vội đổi máy ngay lúc này: chỉ cần chờ thêm một chu kỳ sản phẩm, điện thoại tầm trung sẽ có AI thực dụng hơn với mức giá không đổi.'),
('tr-02-en', 'art-02', 'en', 'AI on cheap phones: genuinely useful or just advertising?', 'Many mid-range phones now ship AI features, but the real experience varies a lot.', 'Within a year, AI features have reached even mid-range phones. Not every feature runs on the device, though: many tasks are still sent to a server, which is slow and data hungry. This article tests four popular models, measuring how long they take to summarise text, remove objects from photos and translate live. Only two models stayed fast and stable offline. Before buying, check three things: whether the AI runs on-device or in the cloud, how much storage is left after updates, and the makers software update policy.' || char(10) || 'Another difference is privacy. On-device features send no data anywhere, while cloud features mean user photos and text are uploaded to company servers. For people who often handle sensitive documents, that matters as much as speed.' || char(10) || 'Makers say the next chip generation will handle more AI tasks on the device while using less battery. There is no rush to upgrade now: after one more product cycle, mid-range phones should offer far more practical AI at the same price.'),
('tr-03-vi', 'art-03', 'vi', 'Mẹo tiết kiệm điện mùa nóng không cần mua thêm thiết bị', 'Vài thay đổi nhỏ trong thói quen dùng điều hòa và tủ lạnh có thể giảm hóa đơn điện đáng kể.', 'Hóa đơn điện mùa nóng thường tăng mạnh, nhưng phần lớn đến từ thói quen chứ không phải thiết bị cũ. Điều hòa đặt ở 26 độ kết hợp quạt sẽ mát tương đương 23 độ mà tốn ít điện hơn nhiều. Tủ lạnh không nên nhồi quá đầy vì khí lạnh không lưu thông được, và cũng không nên để quá trống. Bài viết hướng dẫn cách kiểm tra thiết bị nào đang ngốn điện nhất trong nhà chỉ bằng đồng hồ điện và một buổi tối theo dõi. Ngoài ra, việc giặt đồ vào buổi sáng và phơi nắng thay vì sấy cũng tiết kiệm một khoản nhỏ mỗi tháng, cộng dồn cả mùa hè thành con số đáng kể.' || char(10) || 'Một thiết bị hay bị bỏ quên là bình nóng lạnh. Nhiều gia đình để bình chạy cả ngày dù chỉ dùng vào buổi tối, lãng phí một lượng điện đáng kể. Chỉ cần bật trước khi dùng 30 phút và tắt sau đó, mỗi tháng có thể tiết kiệm bằng một bữa ăn gia đình.' || char(10) || 'Về lâu dài, việc thay bóng đèn cũ bằng đèn LED và dán phim cách nhiệt cho cửa kính hướng tây là hai khoản đầu tư hoàn vốn nhanh nhất. Chi phí ban đầu không lớn, nhưng hiệu quả giảm nhiệt trong nhà thấy rõ ngay từ tháng đầu tiên.'),
('tr-03-en', 'art-03', 'en', 'How to save electricity in hot weather without buying new appliances', 'Small changes in how you use air conditioning and the fridge can cut the bill noticeably.', 'Electricity bills usually jump in hot weather, but most of the increase comes from habits, not old appliances. An air conditioner set to 26 degrees with a fan feels as cool as 23 degrees and uses far less power. A fridge should not be packed full, because cold air cannot circulate, and it should not be left nearly empty either. This article shows how to find the hungriest appliance in your home using only the meter and one evening of observation. Washing in the morning and drying in the sun instead of using a dryer also saves a little each month, which adds up over a whole summer.' || char(10) || 'One often forgotten appliance is the water heater. Many families leave it running all day even though they only use it in the evening, wasting a noticeable amount of electricity. Switching it on 30 minutes before use and off afterwards can save the cost of a family meal each month.' || char(10) || 'Over the longer term, replacing old bulbs with LEDs and adding heat-blocking film to west-facing windows are the two fastest payback investments. The upfront cost is modest, but the cooler rooms are noticeable from the first month.'),
('tr-04-vi', 'art-04', 'vi', 'Giá vàng trong nước biến động: người mua nhỏ lẻ nên làm gì?', 'Chênh lệch giá mua và bán nới rộng khiến việc lướt sóng ngắn hạn rủi ro hơn trước.', 'Giá vàng trong nước tiếp tục biến động mạnh theo giá thế giới và tỷ giá. Điểm đáng chú ý là chênh lệch giữa giá mua vào và bán ra đang nới rộng, khiến người mua lướt sóng ngắn hạn rất khó có lãi. Các cửa hàng lớn khuyến nghị người mua nhỏ lẻ chỉ nên mua khi có nhu cầu tích lũy dài hạn và chia nhỏ số tiền thay vì mua một lần. Bài viết tổng hợp diễn biến giá trong 30 ngày qua, so sánh với giá vàng thế giới quy đổi và phân tích ba yếu tố sẽ quyết định hướng đi tiếp theo: lãi suất đồng đô la, nhu cầu vàng vật chất và tâm lý phòng thủ của nhà đầu tư.' || char(10) || 'So với đầu năm, giá vàng trong nước đã tăng đáng kể, nhưng mức tăng này không đồng đều giữa các thời điểm. Những người mua vào lúc giá đỉnh ngắn hạn và bán ra khi thị trường điều chỉnh là nhóm chịu thiệt nhiều nhất, trong khi người mua đều đặn theo tháng ít bị ảnh hưởng bởi biến động.' || char(10) || 'Giới phân tích cho rằng vàng vẫn giữ vai trò phòng thủ trong danh mục, nhưng tỷ trọng hợp lý chỉ nên ở mức vừa phải. Thay vì dồn toàn bộ tiền nhàn rỗi vào vàng, nhà đầu tư cá nhân nên phân bổ sang các kênh khác để giảm rủi ro khi giá đảo chiều.'),
('tr-04-en', 'art-04', 'en', 'Domestic gold prices swing: what should small buyers do?', 'A wider buy-sell spread makes short-term trading riskier than before.', 'Domestic gold prices keep swinging with world prices and the exchange rate. The notable point is the widening gap between buying and selling prices, which makes short-term trading hard to profit from. Large shops advise small buyers to purchase only for long-term saving, and to split the amount instead of buying all at once. This article summarises price moves over the past 30 days, compares them with converted world prices, and analyses the three factors that will decide the next direction: dollar interest rates, physical gold demand and defensive investor sentiment.' || char(10) || 'Compared with the start of the year, domestic gold prices are up markedly, but the gains have not been even. People who bought at short-term peaks and sold during corrections lost the most, while steady monthly buyers were barely affected by the swings.' || char(10) || 'Analysts say gold still plays a defensive role in a portfolio, but only at a moderate weight. Rather than putting all spare cash into gold, retail investors should spread it across other channels to reduce risk when prices turn.'),
('tr-05-vi', 'art-05', 'vi', 'Bảo mật tài khoản ngân hàng số: 7 thói quen nhiều người vẫn làm sai', 'Mất tiền thường bắt đầu từ một tin nhắn giả mạo, không phải từ lỗi của ngân hàng.', 'Hầu hết vụ mất tiền qua ngân hàng số bắt đầu từ một tin nhắn hoặc cuộc gọi giả mạo, không phải từ hệ thống ngân hàng bị xâm nhập. Bài viết liệt kê bảy thói quen nhiều người vẫn làm sai: dùng chung mật khẩu cho email và ngân hàng, bấm vào đường link trong tin nhắn, chia sẻ mã OTP cho người tự xưng là nhân viên ngân hàng, và đăng nhập trên mạng công cộng không có xác thực hai lớp. Bài viết hướng dẫn từng bước bật xác thực hai lớp, đặt hạn mức chuyển khoản theo ngày và kiểm tra lịch sử đăng nhập. Cuối bài là bảng kiểm tra nhanh để độc giả tự đánh giá tài khoản của mình trong năm phút.' || char(10) || 'Một thói quen nguy hiểm khác là lưu mật khẩu ngân hàng trong ghi chú điện thoại hoặc ảnh chụp màn hình. Khi điện thoại bị mất hoặc bị cài phần mềm độc hại, toàn bộ thông tin này lộ ra cùng lúc. Cách an toàn hơn là dùng trình quản lý mật khẩu có khóa bằng vân tay hoặc khuôn mặt.' || char(10) || 'Các ngân hàng cho biết họ không bao giờ gọi điện yêu cầu cung cấp mã OTP hay mật khẩu. Bất kỳ cuộc gọi nào yêu cầu thông tin này đều là lừa đảo, dù số điện thoại hiển thị có giống số tổng đài đến đâu. Cách xử lý đúng là cúp máy và gọi lại số tổng đài chính thức để kiểm tra.'),
('tr-05-en', 'art-05', 'en', 'Digital banking security: 7 habits many people still get wrong', 'Losing money usually starts with a fake message, not a bank system failure.', 'Most cases of money lost through digital banking start with a fake message or call, not with the bank system being breached. This article lists seven habits people still get wrong: reusing one password for email and banking, tapping links in messages, sharing one-time codes with someone claiming to be bank staff, and signing in on public networks without two-factor authentication. It walks through turning on two-factor authentication, setting a daily transfer limit and checking sign-in history step by step. A five-minute checklist at the end lets readers score their own account.' || char(10) || 'Another dangerous habit is storing banking passwords in phone notes or screenshots. If the phone is lost or infected with malware, all of that information is exposed at once. A safer option is a password manager locked by fingerprint or face recognition.' || char(10) || 'Banks say they never call to ask for one-time codes or passwords. Any call requesting that information is a scam, no matter how closely the displayed number resembles the official hotline. The right response is to hang up and call the official number back to verify.'),
('tr-06-vi', 'art-06', 'vi', 'Ăn sáng nhanh mà đủ chất cho người đi làm', 'Bữa sáng không cần cầu kỳ, chỉ cần đủ đạm, chất xơ và chuẩn bị trước từ tối hôm trước.', 'Nhiều người đi làm bỏ bữa sáng vì thiếu thời gian, rồi ăn bù vào buổi trưa với đồ nhiều dầu mỡ. Bài viết gợi ý năm thực đơn chuẩn bị trong mười phút, đủ đạm và chất xơ, có thể chuẩn bị từ tối hôm trước. Ví dụ: trứng luộc với bánh mì nguyên cám và trái cây, hoặc sữa chua với yến mạch và hạt. Bài viết cũng phân tích vì sao cà phê đen lúc đói không tốt cho dạ dày và nên ăn nhẹ trước khi uống. Các thực đơn đều tính theo nguyên liệu dễ mua ở chợ và siêu thị Việt Nam, với chi phí dưới 20.000 đồng mỗi bữa.' || char(10) || 'Với người hay dậy muộn, giải pháp là chuẩn bị sẵn từ tối: luộc trứng, cắt sẵn trái cây và để yến mạch trong lọ. Buổi sáng chỉ cần ba phút lắp ráp là có bữa ăn đầy đủ, thay vì nhịn đói rồi uống cà phê khi bụng rỗng.' || char(10) || 'Trẻ em đi học cũng cần bữa sáng đủ chất không kém người lớn. Một bữa sáng có đạm và tinh bột chậm giúp trẻ tập trung tốt hơn trong hai tiết học đầu tiên, theo nhiều nghiên cứu về dinh dưỡng học đường. Phụ huynh có thể áp dụng cùng thực đơn cho cả gia đình để tiết kiệm thời gian.'),
('tr-06-en', 'art-06', 'en', 'Fast, nutritious breakfasts for office workers', 'Breakfast does not need to be fancy — just enough protein and fibre, prepared the night before.', 'Many workers skip breakfast for lack of time, then overeat greasy food at lunch. This article suggests five menus that take ten minutes to prepare, with enough protein and fibre, most of it ready the night before. Examples include boiled eggs with wholemeal bread and fruit, or yoghurt with oats and nuts. It also explains why black coffee on an empty stomach is hard on digestion and why a light bite first helps. Every menu uses ingredients easy to buy at Vietnamese markets and supermarkets, costing under 20,000 dong per meal.' || char(10) || 'For people who wake up late, the fix is to prepare the night before: boil eggs, cut fruit and keep oats in a jar. In the morning, three minutes of assembly produces a complete meal instead of skipping breakfast and drinking coffee on an empty stomach.' || char(10) || 'School children need a nutritious breakfast just as much as adults. A breakfast with protein and slow carbohydrates helps children concentrate better during the first two lessons, according to several school nutrition studies. Parents can use the same menus for the whole family to save time.'),
('tr-07-vi', 'art-07', 'vi', 'Phim Việt ra rạp dịp cuối năm: khán giả chờ gì?', 'Ba phim Việt lớn ra mắt cùng một tháng, cạnh tranh trực tiếp ở cả phòng vé lẫn mạng xã hội.', 'Dịp cuối năm nay có ba phim Việt quy mô lớn ra mắt chỉ trong một tháng, tạo nên cuộc cạnh tranh hiếm thấy ở phòng vé. Bài viết tổng hợp nội dung, dàn diễn viên và lịch chiếu của từng phim, cùng phản ứng ban đầu từ các buổi chiếu thử. Khán giả đang chờ đợi nhất ở khâu kịch bản, sau nhiều phim bị chê vì câu chuyện yếu dù hình ảnh đẹp. Bài viết cũng phân tích chiến lược phát hành: phim nào chọn chiếu sớm để tạo hiệu ứng truyền miệng, phim nào giữ suất chiếu cuối tuần. Cuối bài là lịch chiếu gợi ý cho gia đình và nhóm bạn.' || char(10) || 'Giới chuyên môn đánh giá cao sự đa dạng thể loại trong đợt này: có phim tâm lý gia đình, phim hành động và phim hài tình huống. Sự đa dạng này giúp các phim tránh giẫm chân nhau, dù ra mắt sát ngày. Nhà phát hành kỳ vọng tổng doanh thu cả ba phim sẽ vượt kỷ lục của cùng kỳ năm ngoái.' || char(10) || 'Một yếu tố mới là các phim đều đầu tư mạnh vào quảng bá trên mạng xã hội với các đoạn clip hậu trường và thử thách tương tác. Cách làm này giúp phim tiếp cận khán giả trẻ, nhóm chiếm tỷ trọng lớn nhất trong doanh thu phòng vé hiện nay.'),
('tr-07-en', 'art-07', 'en', 'Vietnamese films hitting cinemas at year end: what are audiences waiting for?', 'Three big Vietnamese films open in the same month, competing directly at the box office and on social media.', 'Three large-scale Vietnamese films open within a single month this year end, creating rare competition at the box office. This article summarises each film story, cast and schedule, plus early reactions from preview screenings. Audiences care most about the script, after many films were criticised for weak stories despite good visuals. It also analyses release strategy: which film opens early to build word of mouth, and which saves its weekend slots. A suggested viewing schedule for families and friend groups closes the article.' || char(10) || 'Critics welcome the range of genres this season: a family drama, an action film and a situational comedy. That variety helps the films avoid stepping on each other despite opening close together. Distributors expect the three films combined to beat the same period last year.' || char(10) || 'A new factor is heavy social media promotion, with behind-the-scenes clips and interactive challenges. That approach reaches young audiences, the group that now accounts for the largest share of box office revenue.'),
('tr-08-vi', 'art-08', 'vi', 'Hướng dẫn đăng ký kinh doanh online cho người mới bắt đầu', 'Bán hàng online vẫn cần đăng ký đúng quy định, và thủ tục hiện nay đã đơn giản hơn nhiều.', 'Nhiều người bán hàng online nghĩ rằng quy mô nhỏ thì không cần đăng ký, nhưng quy định hiện nay đã rõ ràng hơn và thủ tục cũng đơn giản hơn trước. Bài viết hướng dẫn từng bước: chọn loại hình đăng ký phù hợp với quy mô, chuẩn bị giấy tờ cần thiết, nộp hồ sơ trực tuyến và nhận kết quả. Bài viết cũng giải thích nghĩa vụ thuế cơ bản, cách xuất hóa đơn cho khách hàng doanh nghiệp và những sai sót thường gặp khiến hồ sơ bị trả lại. Cuối bài là bảng so sánh chi phí và thời gian xử lý của từng hình thức đăng ký để người đọc chọn đúng ngay từ đầu.' || char(10) || 'Sau khi đăng ký, người bán cần lưu ý việc kê khai thuế theo quý và lưu trữ hóa đơn đầy đủ. Nhiều người mới chỉ quan tâm đến thủ tục ban đầu mà quên mất nghĩa vụ này, dẫn đến bị phạt khi cơ quan thuế kiểm tra. Bài viết liệt kê các mốc thời gian kê khai quan trọng trong năm để người bán chủ động.' || char(10) || 'Với người bán trên sàn thương mại điện tử, một số sàn đã hỗ trợ khấu trừ và kê khai thay cho người bán. Tuy nhiên, người bán vẫn phải tự đối chiếu số liệu để tránh sai lệch. Bài viết hướng dẫn cách tải báo cáo doanh thu từ sàn và đối chiếu với sổ sách của mình.'),
('tr-08-en', 'art-08', 'en', 'A beginner guide to registering an online business', 'Selling online still requires proper registration, and the procedure is now much simpler.', 'Many online sellers assume small scale means no registration is needed, but the rules are now clearer and the procedure simpler than before. This article walks through each step: choosing the registration type that fits your scale, preparing the required documents, filing online and receiving the result. It also explains basic tax duties, how to issue invoices to business customers, and the common mistakes that get applications returned. A comparison table of costs and processing times for each registration type helps readers choose correctly from the start.' || char(10) || 'After registering, sellers need to remember quarterly tax filing and keeping full invoices. Many newcomers focus only on the initial procedure and forget this duty, then face fines during tax checks. This article lists the key filing deadlines of the year so sellers can plan ahead.' || char(10) || 'For sellers on e-commerce platforms, some platforms now withhold and file tax for the seller. Sellers still need to reconcile the figures themselves to avoid errors. This article explains how to download revenue reports from a platform and match them against personal records.'),
('tr-09-vi', 'art-09', 'vi', 'Tai nghe chống ồn giá tốt 2026: chọn sao cho không phí tiền?', 'Chống ồn tốt không chỉ nằm ở thông số, mà ở độ vừa tai và chất lượng micro khi gọi điện.', 'Tai nghe chống ồn đã rẻ hơn nhiều, nhưng không phải mẫu nào cũng đáng mua. Bài viết thử năm mẫu tai nghe phổ biến ở mức giá dưới hai triệu đồng trong ba môi trường: văn phòng, xe buýt và quán cà phê ồn ào. Kết quả cho thấy khả năng chống ồn khi nghe nhạc và khi gọi điện là hai chuyện khác nhau, và độ vừa tai ảnh hưởng lớn đến hiệu quả. Bài viết hướng dẫn cách thử tai nghe tại cửa hàng trong năm phút, cách kiểm tra micro bằng một cuộc gọi thử và những mẫu nên tránh vì pin nhanh chai sau vài tháng sử dụng.' || char(10) || 'Một tiêu chí ít được chú ý là độ trễ khi xem video và chơi game. Một số mẫu tai nghe giá rẻ có độ trễ cao, khiến tiếng và hình lệch nhau rõ rệt. Bài viết đo độ trễ của từng mẫu và chỉ ra hai mẫu có chế độ độ trễ thấp thực sự hiệu quả, không chỉ ghi trên quảng cáo.' || char(10) || 'Cuối cùng, chính sách bảo hành cũng đáng cân nhắc. Tai nghe là thiết bị dễ hỏng pin và bản lề hộp sạc, vì vậy hãng có trung tâm bảo hành trong nước và thời gian sửa chữa nhanh sẽ tiết kiệm nhiều rắc rối hơn mức chênh lệch vài trăm nghìn đồng lúc mua.'),
('tr-09-en', 'art-09', 'en', 'Best-value noise-cancelling earphones in 2026: how to choose without wasting money?', 'Good noise cancelling is not only about specifications — fit and call microphone quality matter just as much.', 'Noise-cancelling earphones have become much cheaper, but not every model is worth buying. This article tests five popular models under two million dong in three settings: an office, a bus and a noisy cafe. Results show that noise cancelling while listening to music and while calling are two different things, and fit strongly affects performance. It explains how to test earphones in a shop in five minutes, how to check the microphone with a test call, and which models to avoid because their batteries wear out quickly after a few months.' || char(10) || 'One overlooked criterion is latency when watching video or gaming. Some cheap models lag noticeably, so sound and picture fall out of sync. This article measures latency for each model and identifies two whose low-latency mode genuinely works, not just on paper.' || char(10) || 'Finally, the warranty policy deserves attention. Earphones are prone to battery wear and charging case hinge damage, so a maker with local service centres and fast repair times saves more trouble than the few hundred thousand dong saved at purchase.'),
('tr-10-vi', 'art-10', 'vi', 'Sắp xếp nhà nhỏ cho gọn hơn mà không cần mua thêm đồ', 'Nhà gọn không phải nhờ nhiều hộp đựng, mà nhờ bớt đồ và đặt đúng chỗ.', 'Nhiều người mua thêm hộp đựng và kệ với hy vọng nhà sẽ gọn, nhưng vài tuần sau mọi thứ lại bừa bộn như cũ. Bài viết hướng dẫn phương pháp sắp xếp theo ba bước: bớt đồ không dùng trong ba tháng qua, gom đồ cùng loại về một chỗ, và đặt đồ dùng hàng ngày ở vị trí lấy được bằng một tay. Bài viết minh họa với ba không gian hay bừa nhất là bếp, bàn làm việc và tủ quần áo, kèm thời gian thực hiện cho từng khu vực. Chỉ với một buổi cuối tuần, hầu hết gia đình có thể dọn xong mà không tốn thêm tiền mua đồ đựng mới.' || char(10) || 'Nguyên tắc một tay rất hữu ích trong bếp: đồ dùng hàng ngày như dao, thớt và gia vị nên đặt trong tầm với mà không cần kiễng chân hay cúi xuống. Đồ ít dùng như khuôn bánh hay máy làm sữa hạt có thể cất lên kệ cao, nhường chỗ cho đồ dùng thường xuyên.' || char(10) || 'Với tủ quần áo, cách sắp xếp theo mùa và theo tần suất sử dụng giúp buổi sáng chọn đồ nhanh hơn hẳn. Quần áo mặc thường xuyên treo ở tầm mắt, đồ trái mùa gấp gọn cất vào hộp phía trên. Chỉ riêng thay đổi này đã giúp nhiều gia đình rút ngắn thời gian chuẩn bị buổi sáng xuống một nửa.'),
('tr-10-en', 'art-10', 'en', 'How to organise a small home without buying more storage', 'A tidy home comes from fewer things in the right places, not from more boxes.', 'Many people buy extra boxes and shelves hoping the home will stay tidy, but within weeks everything is messy again. This article explains a three-step method: remove things unused for three months, group similar items together, and place daily items where they can be reached with one hand. It illustrates the method in the three messiest spaces — the kitchen, the desk and the wardrobe — with the time each area takes. Most families can finish in one weekend without spending money on new storage.' || char(10) || 'The one-hand rule is especially useful in the kitchen: daily tools such as knives, cutting boards and spices should be reachable without stretching or bending. Rarely used items like cake moulds or nut milk makers can go on high shelves, leaving room for everyday tools.' || char(10) || 'For wardrobes, arranging by season and frequency of use makes morning choices much faster. Everyday clothes hang at eye level, while off-season items fold into boxes above. That single change has helped many families halve their morning preparation time.'),
('tr-11-vi', 'art-11', 'vi', 'Tập thể dục tại nhà 15 phút mỗi ngày cho người bận rộn', 'Không cần dụng cụ đắt tiền, chỉ cần một lịch tập cố định và bài tập đúng kỹ thuật.', 'Bài viết xây dựng lịch tập 15 phút mỗi ngày, chia theo từng ngày trong tuần: hai ngày tập sức bền, hai ngày tập linh hoạt, hai ngày tập nhẹ và một ngày nghỉ. Mỗi bài tập đều có hướng dẫn kỹ thuật bằng lời để tránh chấn thương, đặc biệt là tư thế lưng và đầu gối. Bài viết cũng giải thích vì sao tập ngắn nhưng đều đặn hiệu quả hơn tập dài rồi bỏ giữa chừng, và cách theo dõi tiến bộ chỉ bằng một cuốn sổ tay. Cuối bài là bảng lịch tập có thể in ra và dán lên tường.' || char(10) || 'Điểm mấu chốt của lịch tập này là không cần dụng cụ, chỉ cần một tấm thảm và khoảng trống bằng hai sải tay. Các bài tập dùng trọng lượng cơ thể như squat, chống đẩy và plank đủ để duy trì sức khỏe cho người ít vận động, miễn là thực hiện đúng kỹ thuật và đều đặn.' || char(10) || 'Người mới bắt đầu nên tập với cường độ vừa phải trong hai tuần đầu, sau đó mới tăng dần số lần lặp. Dấu hiệu cho thấy lịch tập đang hiệu quả không phải là mệt lả sau mỗi buổi, mà là ngủ ngon hơn và ít đau lưng hơn sau khoảng một tháng duy trì.'),
('tr-11-en', 'art-11', 'en', 'A 15-minute daily home workout for busy people', 'No expensive equipment is needed — just a fixed schedule and correct technique.', 'This article builds a 15-minute daily routine, split across the week: two days of strength, two days of flexibility, two light days and one rest day. Every exercise includes written technique guidance to avoid injury, especially for the back and knees. It explains why short but regular workouts beat long sessions that get abandoned, and how to track progress with just a notebook. A printable weekly schedule at the end can be stuck on the wall.' || char(10) || 'The key point of this routine is that it needs no equipment, only a mat and space as wide as two arm spans. Bodyweight moves such as squats, push-ups and planks are enough to maintain health for sedentary people, as long as technique is correct and practice is regular.' || char(10) || 'Beginners should train at moderate intensity for the first two weeks, then increase repetitions gradually. The sign that the routine is working is not exhaustion after each session, but better sleep and less back pain after about a month.'),
('tr-12-vi', 'art-12', 'vi', 'Nhạc Việt tháng 12 có gì mới?', 'Tháng 12 có nhiều sản phẩm mới từ các nghệ sĩ trẻ, từ ballad đến nhạc điện tử.', 'Tháng 12 là thời điểm nhiều nghệ sĩ Việt tung sản phẩm mới để khép lại một năm. Bài viết điểm qua các ca khúc đáng nghe nhất, từ ballad nhẹ nhàng đến nhạc điện tử sôi động, kèm thông tin về ê kíp sản xuất và câu chuyện đằng sau mỗi bài hát. Bài viết cũng tổng hợp các buổi diễn trực tiếp trong tháng và gợi ý playlist cho từng tâm trạng: làm việc tập trung, lái xe buổi tối và tụ họp bạn bè cuối tuần. Cuối bài là bình chọn của độc giả về ca khúc được yêu thích nhất tháng.' || char(10) || 'Đáng chú ý, nhiều sản phẩm tháng này đến từ các nghệ sĩ độc lập thay vì công ty giải trí lớn. Nhờ chi phí sản xuất giảm và kênh phát hành trực tuyến, nghệ sĩ trẻ có thể ra mắt sản phẩm chất lượng mà không cần hậu thuẫn lớn. Xu hướng này đang làm cho thị trường nhạc Việt đa dạng hơn rõ rệt.' || char(10) || 'Về mặt nghe nhìn, các MV tháng 12 cũng được đầu tư kỹ hơn, với nhiều cảnh quay ngoại cảnh và câu chuyện gắn với không khí cuối năm. Bài viết chọn ra ba MV có hình ảnh ấn tượng nhất tháng để độc giả thưởng thức kèm theo danh sách phát.'),
('tr-12-en', 'art-12', 'en', 'What is new in Vietnamese music this December?', 'December brings many new releases from young artists, from ballads to electronic music.', 'December is when many Vietnamese artists release new work to close the year. This article rounds up the most listenable new songs, from gentle ballads to energetic electronic tracks, with notes on the production teams and the stories behind each song. It also lists live shows during the month and suggests playlists for different moods: focused work, evening driving and weekend gatherings with friends. A reader vote for the favourite song of the month closes the article.' || char(10) || 'Notably, many releases this month come from independent artists rather than large entertainment companies. With lower production costs and online distribution, young artists can release quality work without major backing. That trend is making the Vietnamese music market clearly more diverse.' || char(10) || 'Visually, December music videos are also more carefully produced, with more outdoor scenes and stories tied to the year-end mood. This article picks the three most striking videos of the month to enjoy alongside the playlist.');
