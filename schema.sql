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
  created_at TEXT NOT NULL,
  paid_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_orders_user ON orders(user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_orders_status ON orders(status);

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
  ('hot_window_hours', '72', '2026-12-02T00:00:00Z');

-- =========================================================== seed: categories
INSERT OR IGNORE INTO categories (id, slug, name_vi, name_en, sort_order, is_visible, is_system, created_at, updated_at) VALUES
  ('cat-kinh-te', 'kinh-te', 'Kinh tế', 'Economy', 1, 1, 0, '2026-12-02T00:00:00Z', '2026-12-02T00:00:00Z'),
  ('cat-cong-nghe', 'cong-nghe', 'Công nghệ', 'Technology', 2, 1, 0, '2026-12-02T00:00:00Z', '2026-12-02T00:00:00Z'),
  ('cat-meo', 'meo-thu-thuat', 'Mẹo & Thủ thuật', 'Tips & Tricks', 3, 1, 0, '2026-12-02T00:00:00Z', '2026-12-02T00:00:00Z'),
  ('cat-doi-song', 'doi-song', 'Đời sống', 'Lifestyle', 4, 1, 0, '2026-12-02T00:00:00Z', '2026-12-02T00:00:00Z'),
  ('cat-giai-tri', 'giai-tri', 'Giải trí', 'Entertainment', 5, 1, 0, '2026-12-02T00:00:00Z', '2026-12-02T00:00:00Z');

-- =========================================================== seed: articles
-- 12 original sample articles (written for this seed, not copied).
INSERT OR IGNORE INTO articles (id, slug, category_id, author, source_name, source_url, is_featured, is_hot, is_recommended, is_breaking, price_type, status, published_at, created_at, updated_at) VALUES
  ('art-01', 'thi-truong-chung-khoan-sang-dau-thang-12', 'cat-kinh-te', 'Ban biên tập', 'Shop Trick New', '', 1, 1, 1, 0, 'indepth', 'published', '2026-12-02T01:00:00Z', '2026-12-02T00:00:00Z', '2026-12-02T00:00:00Z'),
  ('art-02', 'ai-tren-dien-thoai-gia-re', 'cat-cong-nghe', 'Ban biên tập', 'Shop Trick New', '', 0, 1, 1, 0, 'regular', 'published', '2026-12-02T02:00:00Z', '2026-12-02T00:00:00Z', '2026-12-02T00:00:00Z'),
  ('art-03', 'meo-tiet-kiem-dien-mua-nong', 'cat-meo', 'Ban biên tập', 'Shop Trick New', '', 0, 0, 1, 0, 'regular', 'published', '2026-12-01T08:00:00Z', '2026-12-02T00:00:00Z', '2026-12-02T00:00:00Z'),
  ('art-04', 'gia-vang-trong-nuoc-bien-dong', 'cat-kinh-te', 'Ban biên tập', 'Shop Trick New', '', 0, 1, 0, 0, 'regular', 'published', '2026-12-02T03:00:00Z', '2026-12-02T00:00:00Z', '2026-12-02T00:00:00Z'),
  ('art-05', 'bao-mat-tai-khoan-ngan-hang-so', 'cat-cong-nghe', 'Ban biên tập', 'Shop Trick New', '', 0, 1, 0, 0, 'indepth', 'published', '2026-12-01T10:00:00Z', '2026-12-02T00:00:00Z', '2026-12-02T00:00:00Z'),
  ('art-06', 'an-sang-nhanh-du-chat-cho-nguoi-di-lam', 'cat-doi-song', 'Ban biên tập', 'Shop Trick New', '', 0, 0, 0, 0, 'regular', 'published', '2026-12-01T07:00:00Z', '2026-12-02T00:00:00Z', '2026-12-02T00:00:00Z'),
  ('art-07', 'phim-viet-ra-rap-dip-cuoi-nam', 'cat-giai-tri', 'Ban biên tập', 'Shop Trick New', '', 0, 1, 0, 0, 'regular', 'published', '2026-12-01T12:00:00Z', '2026-12-02T00:00:00Z', '2026-12-02T00:00:00Z'),
  ('art-08', 'huong-dan-dang-ky-kinh-doanh-online', 'cat-kinh-te', 'Ban biên tập', 'Shop Trick New', '', 0, 0, 0, 0, 'indepth', 'published', '2026-11-30T09:00:00Z', '2026-12-02T00:00:00Z', '2026-12-02T00:00:00Z'),
  ('art-09', 'tai-nghe-chong-on-gia-tot-2026', 'cat-cong-nghe', 'Ban biên tập', 'Shop Trick New', '', 0, 0, 0, 0, 'regular', 'published', '2026-11-30T14:00:00Z', '2026-12-02T00:00:00Z', '2026-12-02T00:00:00Z'),
  ('art-10', 'sap-xep-nha-nho-goi-gon-hon', 'cat-meo', 'Ban biên tập', 'Shop Trick New', '', 0, 0, 0, 0, 'regular', 'published', '2026-11-29T08:00:00Z', '2026-12-02T00:00:00Z', '2026-12-02T00:00:00Z'),
  ('art-11', 'tap-the-duc-tai-nha-15-phut-moi-ngay', 'cat-doi-song', 'Ban biên tập', 'Shop Trick New', '', 0, 0, 0, 0, 'regular', 'published', '2026-11-29T10:00:00Z', '2026-12-02T00:00:00Z', '2026-12-02T00:00:00Z'),
  ('art-12', 'nhac-viet-thang-12-co-gi-moi', 'cat-giai-tri', 'Ban biên tập', 'Shop Trick New', '', 0, 0, 0, 0, 'regular', 'published', '2026-11-28T16:00:00Z', '2026-12-02T00:00:00Z', '2026-12-02T00:00:00Z');

-- =========================================================== seed: translations
-- Vietnamese (original) + English (translation) for each article.
INSERT OR IGNORE INTO article_translations (id, article_id, lang, title, excerpt, content) VALUES
('tr-01-vi', 'art-01', 'vi', 'Thị trường chứng khoán sáng đầu tháng 12: dòng tiền quay lại nhóm ngân hàng', 'Thanh khoản cải thiện rõ trong phiên sáng, nhóm ngân hàng và chứng khoán dẫn dắt đà tăng.', 'Phiên giao dịch sáng đầu tháng 12 ghi nhận thanh khoản cải thiện rõ so với tuần trước. Dòng tiền tập trung vào nhóm ngân hàng và chứng khoán, hai nhóm vốn hóa lớn nhất thị trường. Các nhà đầu tư cá nhân vẫn thận trọng, trong khi khối ngoại mua ròng nhẹ ở một số mã đầu ngành. Chuyên gia khuyến nghị nhà đầu tư không nên mua đuổi khi giá đã tăng nhanh trong hai phiên liên tiếp, mà nên chờ các nhịp điều chỉnh để cơ cấu danh mục. Về dài hạn, triển vọng vẫn tích cực nhờ mặt bằng lãi suất thấp và lợi nhuận doanh nghiệp niêm yết đang phục hồi. Bài viết phân tích kỹ ba kịch bản cho tháng 12, gồm kịch bản tích cực, kịch bản đi ngang và kịch bản điều chỉnh, kèm các mốc kỹ thuật cần theo dõi.'),
('tr-01-en', 'art-01', 'en', 'Stock market on the first morning of December: money returns to bank stocks', 'Liquidity improved clearly in the morning session, with banks and brokers leading the gains.', 'The first morning session of December recorded clearly improved liquidity compared with last week. Money flowed into banks and brokerage stocks, the two largest groups by market capitalisation. Retail investors stayed cautious, while foreign investors bought modestly in several leading names. Analysts advise against chasing prices after two fast rising sessions, and suggest waiting for pullbacks to rebalance portfolios. The longer-term outlook remains positive thanks to low interest rates and recovering listed-company earnings. This article works through three scenarios for December — positive, sideways and correction — with the technical levels to watch.'),
('tr-02-vi', 'art-02', 'vi', 'AI trên điện thoại giá rẻ: dùng được thật hay chỉ là quảng cáo?', 'Nhiều mẫu điện thoại tầm trung đã có tính năng AI, nhưng trải nghiệm thực tế khác nhau rất nhiều.', 'Chỉ trong một năm, tính năng AI đã xuất hiện trên cả những mẫu điện thoại tầm trung. Tuy nhiên, không phải tính năng nào cũng chạy trên máy: nhiều tác vụ vẫn cần gửi lên máy chủ, vừa chậm vừa tốn dữ liệu. Bài viết thử nghiệm bốn mẫu máy phổ biến, đo thời gian xử lý khi tóm tắt văn bản, xóa vật thể trong ảnh và dịch trực tiếp. Kết quả cho thấy chỉ hai mẫu xử lý nhanh và ổn định khi không có mạng. Người mua nên kiểm tra ba điểm trước khi quyết định: AI chạy trên máy hay trên đám mây, dung lượng bộ nhớ còn trống sau khi cập nhật, và chính sách cập nhật phần mềm của hãng.'),
('tr-02-en', 'art-02', 'en', 'AI on cheap phones: genuinely useful or just advertising?', 'Many mid-range phones now ship AI features, but the real experience varies a lot.', 'Within a year, AI features have reached even mid-range phones. Not every feature runs on the device, though: many tasks are still sent to a server, which is slow and data hungry. This article tests four popular models, measuring how long they take to summarise text, remove objects from photos and translate live. Only two models stayed fast and stable offline. Before buying, check three things: whether the AI runs on-device or in the cloud, how much storage is left after updates, and the makers software update policy.'),
('tr-03-vi', 'art-03', 'vi', 'Mẹo tiết kiệm điện mùa nóng không cần mua thêm thiết bị', 'Vài thay đổi nhỏ trong thói quen dùng điều hòa và tủ lạnh có thể giảm hóa đơn điện đáng kể.', 'Hóa đơn điện mùa nóng thường tăng mạnh, nhưng phần lớn đến từ thói quen chứ không phải thiết bị cũ. Điều hòa đặt ở 26 độ kết hợp quạt sẽ mát tương đương 23 độ mà tốn ít điện hơn nhiều. Tủ lạnh không nên nhồi quá đầy vì khí lạnh không lưu thông được, và cũng không nên để quá trống. Bài viết hướng dẫn cách kiểm tra thiết bị nào đang ngốn điện nhất trong nhà chỉ bằng đồng hồ điện và một buổi tối theo dõi. Ngoài ra, việc giặt đồ vào buổi sáng và phơi nắng thay vì sấy cũng tiết kiệm một khoản nhỏ mỗi tháng, cộng dồn cả mùa hè thành con số đáng kể.'),
('tr-03-en', 'art-03', 'en', 'How to save electricity in hot weather without buying new appliances', 'Small changes in how you use air conditioning and the fridge can cut the bill noticeably.', 'Electricity bills usually jump in hot weather, but most of the increase comes from habits, not old appliances. An air conditioner set to 26 degrees with a fan feels as cool as 23 degrees and uses far less power. A fridge should not be packed full, because cold air cannot circulate, and it should not be left nearly empty either. This article shows how to find the hungriest appliance in your home using only the meter and one evening of observation. Washing in the morning and drying in the sun instead of using a dryer also saves a little each month, which adds up over a whole summer.'),
('tr-04-vi', 'art-04', 'vi', 'Giá vàng trong nước biến động: người mua nhỏ lẻ nên làm gì?', 'Chênh lệch giá mua và bán nới rộng khiến việc lướt sóng ngắn hạn rủi ro hơn trước.', 'Giá vàng trong nước tiếp tục biến động mạnh theo giá thế giới và tỷ giá. Điểm đáng chú ý là chênh lệch giữa giá mua vào và bán ra đang nới rộng, khiến người mua lướt sóng ngắn hạn rất khó có lãi. Các cửa hàng lớn khuyến nghị người mua nhỏ lẻ chỉ nên mua khi có nhu cầu tích lũy dài hạn và chia nhỏ số tiền thay vì mua một lần. Bài viết tổng hợp diễn biến giá trong 30 ngày qua, so sánh với giá vàng thế giới quy đổi và phân tích ba yếu tố sẽ quyết định hướng đi tiếp theo: lãi suất đồng đô la, nhu cầu vàng vật chất và tâm lý phòng thủ của nhà đầu tư.'),
('tr-04-en', 'art-04', 'en', 'Domestic gold prices swing: what should small buyers do?', 'A wider buy-sell spread makes short-term trading riskier than before.', 'Domestic gold prices keep swinging with world prices and the exchange rate. The notable point is the widening gap between buying and selling prices, which makes short-term trading hard to profit from. Large shops advise small buyers to purchase only for long-term saving, and to split the amount instead of buying all at once. This article summarises price moves over the past 30 days, compares them with converted world prices, and analyses the three factors that will decide the next direction: dollar interest rates, physical gold demand and defensive investor sentiment.'),
('tr-05-vi', 'art-05', 'vi', 'Bảo mật tài khoản ngân hàng số: 7 thói quen nhiều người vẫn làm sai', 'Mất tiền thường bắt đầu từ một tin nhắn giả mạo, không phải từ lỗi của ngân hàng.', 'Hầu hết vụ mất tiền qua ngân hàng số bắt đầu từ một tin nhắn hoặc cuộc gọi giả mạo, không phải từ hệ thống ngân hàng bị xâm nhập. Bài viết liệt kê bảy thói quen nhiều người vẫn làm sai: dùng chung mật khẩu cho email và ngân hàng, bấm vào đường link trong tin nhắn, chia sẻ mã OTP cho người tự xưng là nhân viên ngân hàng, và đăng nhập trên mạng công cộng không có xác thực hai lớp. Bài viết hướng dẫn từng bước bật xác thực hai lớp, đặt hạn mức chuyển khoản theo ngày và kiểm tra lịch sử đăng nhập. Cuối bài là bảng kiểm tra nhanh để độc giả tự đánh giá tài khoản của mình trong năm phút.'),
('tr-05-en', 'art-05', 'en', 'Digital banking security: 7 habits many people still get wrong', 'Losing money usually starts with a fake message, not a bank system failure.', 'Most cases of money lost through digital banking start with a fake message or call, not with the bank system being breached. This article lists seven habits people still get wrong: reusing one password for email and banking, tapping links in messages, sharing one-time codes with someone claiming to be bank staff, and signing in on public networks without two-factor authentication. It walks through turning on two-factor authentication, setting a daily transfer limit and checking sign-in history step by step. A five-minute checklist at the end lets readers score their own account.'),
('tr-06-vi', 'art-06', 'vi', 'Ăn sáng nhanh mà đủ chất cho người đi làm', 'Bữa sáng không cần cầu kỳ, chỉ cần đủ đạm, chất xơ và chuẩn bị trước từ tối hôm trước.', 'Nhiều người đi làm bỏ bữa sáng vì thiếu thời gian, rồi ăn bù vào buổi trưa với đồ nhiều dầu mỡ. Bài viết gợi ý năm thực đơn chuẩn bị trong mười phút, đủ đạm và chất xơ, có thể chuẩn bị từ tối hôm trước. Ví dụ: trứng luộc với bánh mì nguyên cám và trái cây, hoặc sữa chua với yến mạch và hạt. Bài viết cũng phân tích vì sao cà phê đen lúc đói không tốt cho dạ dày và nên ăn nhẹ trước khi uống. Các thực đơn đều tính theo nguyên liệu dễ mua ở chợ và siêu thị Việt Nam, với chi phí dưới 20.000 đồng mỗi bữa.'),
('tr-06-en', 'art-06', 'en', 'Fast, nutritious breakfasts for office workers', 'Breakfast does not need to be fancy — just enough protein and fibre, prepared the night before.', 'Many workers skip breakfast for lack of time, then overeat greasy food at lunch. This article suggests five menus that take ten minutes to prepare, with enough protein and fibre, most of it ready the night before. Examples include boiled eggs with wholemeal bread and fruit, or yoghurt with oats and nuts. It also explains why black coffee on an empty stomach is hard on digestion and why a light bite first helps. Every menu uses ingredients easy to buy at Vietnamese markets and supermarkets, costing under 20,000 dong per meal.'),
('tr-07-vi', 'art-07', 'vi', 'Phim Việt ra rạp dịp cuối năm: khán giả chờ gì?', 'Ba phim Việt lớn ra mắt cùng một tháng, cạnh tranh trực tiếp ở cả phòng vé lẫn mạng xã hội.', 'Dịp cuối năm nay có ba phim Việt quy mô lớn ra mắt chỉ trong một tháng, tạo nên cuộc cạnh tranh hiếm thấy ở phòng vé. Bài viết tổng hợp nội dung, dàn diễn viên và lịch chiếu của từng phim, cùng phản ứng ban đầu từ các buổi chiếu thử. Khán giả đang chờ đợi nhất ở khâu kịch bản, sau nhiều phim bị chê vì câu chuyện yếu dù hình ảnh đẹp. Bài viết cũng phân tích chiến lược phát hành: phim nào chọn chiếu sớm để tạo hiệu ứng truyền miệng, phim nào giữ suất chiếu cuối tuần. Cuối bài là lịch chiếu gợi ý cho gia đình và nhóm bạn.'),
('tr-07-en', 'art-07', 'en', 'Vietnamese films hitting cinemas at year end: what are audiences waiting for?', 'Three big Vietnamese films open in the same month, competing directly at the box office and on social media.', 'Three large-scale Vietnamese films open within a single month this year end, creating rare competition at the box office. This article summarises each film story, cast and schedule, plus early reactions from preview screenings. Audiences care most about the script, after many films were criticised for weak stories despite good visuals. It also analyses release strategy: which film opens early to build word of mouth, and which saves its weekend slots. A suggested viewing schedule for families and friend groups closes the article.'),
('tr-08-vi', 'art-08', 'vi', 'Hướng dẫn đăng ký kinh doanh online cho người mới bắt đầu', 'Bán hàng online vẫn cần đăng ký đúng quy định, và thủ tục hiện nay đã đơn giản hơn nhiều.', 'Nhiều người bán hàng online nghĩ rằng quy mô nhỏ thì không cần đăng ký, nhưng quy định hiện nay đã rõ ràng hơn và thủ tục cũng đơn giản hơn trước. Bài viết hướng dẫn từng bước: chọn loại hình đăng ký phù hợp với quy mô, chuẩn bị giấy tờ cần thiết, nộp hồ sơ trực tuyến và nhận kết quả. Bài viết cũng giải thích nghĩa vụ thuế cơ bản, cách xuất hóa đơn cho khách hàng doanh nghiệp và những sai sót thường gặp khiến hồ sơ bị trả lại. Cuối bài là bảng so sánh chi phí và thời gian xử lý của từng hình thức đăng ký để người đọc chọn đúng ngay từ đầu.'),
('tr-08-en', 'art-08', 'en', 'A beginner guide to registering an online business', 'Selling online still requires proper registration, and the procedure is now much simpler.', 'Many online sellers assume small scale means no registration is needed, but the rules are now clearer and the procedure simpler than before. This article walks through each step: choosing the registration type that fits your scale, preparing the required documents, filing online and receiving the result. It also explains basic tax duties, how to issue invoices to business customers, and the common mistakes that get applications returned. A comparison table of costs and processing times for each registration type helps readers choose correctly from the start.'),
('tr-09-vi', 'art-09', 'vi', 'Tai nghe chống ồn giá tốt 2026: chọn sao cho không phí tiền?', 'Chống ồn tốt không chỉ nằm ở thông số, mà ở độ vừa tai và chất lượng micro khi gọi điện.', 'Tai nghe chống ồn đã rẻ hơn nhiều, nhưng không phải mẫu nào cũng đáng mua. Bài viết thử năm mẫu tai nghe phổ biến ở mức giá dưới hai triệu đồng trong ba môi trường: văn phòng, xe buýt và quán cà phê ồn ào. Kết quả cho thấy khả năng chống ồn khi nghe nhạc và khi gọi điện là hai chuyện khác nhau, và độ vừa tai ảnh hưởng lớn đến hiệu quả. Bài viết hướng dẫn cách thử tai nghe tại cửa hàng trong năm phút, cách kiểm tra micro bằng một cuộc gọi thử và những mẫu nên tránh vì pin nhanh chai sau vài tháng sử dụng.'),
('tr-09-en', 'art-09', 'en', 'Best-value noise-cancelling earphones in 2026: how to choose without wasting money?', 'Good noise cancelling is not only about specifications — fit and call microphone quality matter just as much.', 'Noise-cancelling earphones have become much cheaper, but not every model is worth buying. This article tests five popular models under two million dong in three settings: an office, a bus and a noisy cafe. Results show that noise cancelling while listening to music and while calling are two different things, and fit strongly affects performance. It explains how to test earphones in a shop in five minutes, how to check the microphone with a test call, and which models to avoid because their batteries wear out quickly after a few months.'),
('tr-10-vi', 'art-10', 'vi', 'Sắp xếp nhà nhỏ cho gọn hơn mà không cần mua thêm đồ', 'Nhà gọn không phải nhờ nhiều hộp đựng, mà nhờ bớt đồ và đặt đúng chỗ.', 'Nhiều người mua thêm hộp đựng và kệ với hy vọng nhà sẽ gọn, nhưng vài tuần sau mọi thứ lại bừa bộn như cũ. Bài viết hướng dẫn phương pháp sắp xếp theo ba bước: bớt đồ không dùng trong ba tháng qua, gom đồ cùng loại về một chỗ, và đặt đồ dùng hàng ngày ở vị trí lấy được bằng một tay. Bài viết minh họa với ba không gian hay bừa nhất là bếp, bàn làm việc và tủ quần áo, kèm thời gian thực hiện cho từng khu vực. Chỉ với một buổi cuối tuần, hầu hết gia đình có thể dọn xong mà không tốn thêm tiền mua đồ đựng mới.'),
('tr-10-en', 'art-10', 'en', 'How to organise a small home without buying more storage', 'A tidy home comes from fewer things in the right places, not from more boxes.', 'Many people buy extra boxes and shelves hoping the home will stay tidy, but within weeks everything is messy again. This article explains a three-step method: remove things unused for three months, group similar items together, and place daily items where they can be reached with one hand. It illustrates the method in the three messiest spaces — the kitchen, the desk and the wardrobe — with the time each area takes. Most families can finish in one weekend without spending money on new storage.'),
('tr-11-vi', 'art-11', 'vi', 'Tập thể dục tại nhà 15 phút mỗi ngày cho người bận rộn', 'Không cần dụng cụ đắt tiền, chỉ cần một lịch tập cố định và bài tập đúng kỹ thuật.', 'Bài viết xây dựng lịch tập 15 phút mỗi ngày, chia theo từng ngày trong tuần: hai ngày tập sức bền, hai ngày tập linh hoạt, hai ngày tập nhẹ và một ngày nghỉ. Mỗi bài tập đều có hướng dẫn kỹ thuật bằng lời để tránh chấn thương, đặc biệt là tư thế lưng và đầu gối. Bài viết cũng giải thích vì sao tập ngắn nhưng đều đặn hiệu quả hơn tập dài rồi bỏ giữa chừng, và cách theo dõi tiến bộ chỉ bằng một cuốn sổ tay. Cuối bài là bảng lịch tập có thể in ra và dán lên tường.'),
('tr-11-en', 'art-11', 'en', 'A 15-minute daily home workout for busy people', 'No expensive equipment is needed — just a fixed schedule and correct technique.', 'This article builds a 15-minute daily routine, split across the week: two days of strength, two days of flexibility, two light days and one rest day. Every exercise includes written technique guidance to avoid injury, especially for the back and knees. It explains why short but regular workouts beat long sessions that get abandoned, and how to track progress with just a notebook. A printable weekly schedule at the end can be stuck on the wall.'),
('tr-12-vi', 'art-12', 'vi', 'Nhạc Việt tháng 12 có gì mới?', 'Tháng 12 có nhiều sản phẩm mới từ các nghệ sĩ trẻ, từ ballad đến nhạc điện tử.', 'Tháng 12 là thời điểm nhiều nghệ sĩ Việt tung sản phẩm mới để khép lại một năm. Bài viết điểm qua các ca khúc đáng nghe nhất, từ ballad nhẹ nhàng đến nhạc điện tử sôi động, kèm thông tin về ê kíp sản xuất và câu chuyện đằng sau mỗi bài hát. Bài viết cũng tổng hợp các buổi diễn trực tiếp trong tháng và gợi ý playlist cho từng tâm trạng: làm việc tập trung, lái xe buổi tối và tụ họp bạn bè cuối tuần. Cuối bài là bình chọn của độc giả về ca khúc được yêu thích nhất tháng.'),
('tr-12-en', 'art-12', 'en', 'What is new in Vietnamese music this December?', 'December brings many new releases from young artists, from ballads to electronic music.', 'December is when many Vietnamese artists release new work to close the year. This article rounds up the most listenable new songs, from gentle ballads to energetic electronic tracks, with notes on the production teams and the stories behind each song. It also lists live shows during the month and suggests playlists for different moods: focused work, evening driving and weekend gatherings with friends. A reader vote for the favourite song of the month closes the article.');
