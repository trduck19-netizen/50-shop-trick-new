// ============================================================================
// Shop Trick New — Admin Worker (quản trị)
// ONE self-contained Worker: serves the admin HTML (inline) + JSON API.
// Deploy as a Cloudflare Worker with a D1 database bound as `DB`.
// Architecture: Workers + D1. NOT Pages. No build step, no npm deps.
// Auth: (1) admin session cookie (email + password, hashed server-side);
// (2) X-API-Key header for external tools / AI with scope admin:full.
// API keys are shown ONCE at creation and stored ONLY as SHA-256 hashes.
// ============================================================================

const COOKIE = 'stn_admin_session';
const SESSION_DAYS = 1; // admin sessions are short-lived on purpose

// ------------------------------------------------------------------ helpers
function uid(prefix) {
  return prefix + '_' + crypto.randomUUID().replace(/-/g, '').slice(0, 20);
}
function nowISO() { return new Date().toISOString(); }
function addMs(iso, ms) { return new Date(new Date(iso).getTime() + ms).toISOString(); }
async function sha256Hex(text) {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('');
}
function randomToken() {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function randomKey() {
  const bytes = new Uint8Array(24);
  crypto.getRandomValues(bytes);
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return 'stn_' + btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function randomSalt() {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return [...bytes].map(b => b.toString(16).padStart(2, '0')).join('');
}
async function hashPassword(password, salt) {
  return 'pbkdf2$' + PBKDF2_ITERATIONS + '$' + await pbkdf2Hex(password, salt, PBKDF2_ITERATIONS);
}

// ---- login hardening: PBKDF2 passwords + brute-force rate limiting ----
const PBKDF2_ITERATIONS = 100000;
const LOGIN_LIMIT_WINDOW_MS = 15 * 60 * 1000;
const LOGIN_LIMIT_MAX = 5;
function hexToBytes(hex) { const h = String(hex || ''); const out = new Uint8Array(Math.floor(h.length / 2)); for (let i = 0; i < out.length; i++) out[i] = parseInt(h.slice(i * 2, i * 2 + 2), 16) || 0; return out; }
function bytesToHex(bytes) { return [...new Uint8Array(bytes)].map(b => b.toString(16).padStart(2, '0')).join(''); }
async function pbkdf2Hex(password, saltHex, iterations) {
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt: hexToBytes(saltHex), iterations: iterations || PBKDF2_ITERATIONS, hash: 'SHA-256' }, key, 256);
  return bytesToHex(bits);
}
async function hashPasswordLegacy(password, salt) { return sha256Hex(salt + ':' + password); }
function timingSafeEqualHex(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}
async function verifyPassword(password, user) {
  const stored = user.password_hash || '';
  if (stored.startsWith('pbkdf2$')) {
    const parts = stored.split('$');
    const iterations = parseInt(parts[1] || '', 10);
    if (parts.length !== 3 || !Number.isFinite(iterations) || iterations <= 0) return { ok: false, legacy: false, needsUpgrade: false };
    const derived = await pbkdf2Hex(password, user.password_salt, iterations);
    return { ok: timingSafeEqualHex(derived, parts[2]), legacy: false, needsUpgrade: iterations !== PBKDF2_ITERATIONS };
  }
  const legacy = await hashPasswordLegacy(password, user.password_salt);
  return { ok: timingSafeEqualHex(legacy, stored), legacy: true, needsUpgrade: true };
}
async function migratePasswordHash(env, user, password) {
  const salt = randomSalt();
  const hash = await hashPassword(password, salt);
  await env.DB.prepare('UPDATE users SET password_hash = ?, password_salt = ?, updated_at = ? WHERE id = ?').bind(hash, salt, nowISO(), user.id).run();
}
function rateLimitIp(request) { return request.headers.get('CF-Connecting-IP') || ''; }
function loginLimitKeys(email, ip) {
  const keys = ['email:' + String(email || '').toLowerCase()];
  if (ip) keys.push('ip:' + ip);
  return keys;
}
async function loginLimitWaitMin(env, email, ip) {
  const now = Date.now();
  for (const key of loginLimitKeys(email, ip)) {
    const row = await env.DB.prepare('SELECT count, window_start FROM login_attempts WHERE key = ?').bind(key).first();
    if (!row) continue;
    const start = new Date(row.window_start).getTime();
    if (Number.isFinite(start) && now - start < LOGIN_LIMIT_WINDOW_MS && (row.count || 0) >= LOGIN_LIMIT_MAX) {
      return Math.max(1, Math.ceil((start + LOGIN_LIMIT_WINDOW_MS - now) / 60000));
    }
  }
  return 0;
}
async function recordLoginFailure(env, email, ip) {
  const now = nowISO();
  for (const key of loginLimitKeys(email, ip)) {
    const row = await env.DB.prepare('SELECT count, window_start FROM login_attempts WHERE key = ?').bind(key).first();
    const start = row ? new Date(row.window_start).getTime() : NaN;
    if (!row || !Number.isFinite(start) || Date.now() - start >= LOGIN_LIMIT_WINDOW_MS) {
      await env.DB.prepare('INSERT OR REPLACE INTO login_attempts (key, count, window_start, last_at) VALUES (?, 1, ?, ?)').bind(key, now, now).run();
    } else {
      await env.DB.prepare('UPDATE login_attempts SET count = count + 1, last_at = ? WHERE key = ?').bind(now, key).run();
    }
  }
}
async function clearLoginFailures(env, email) {
  await env.DB.prepare('DELETE FROM login_attempts WHERE key = ?').bind('email:' + String(email || '').toLowerCase()).run();
}

function escapeHtml(s) {
  return String(s == null ? '' : s)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}
const SECURITY_HEADERS = {
  'Content-Security-Policy': "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; img-src 'self' https: data:; font-src 'self' https://fonts.gstatic.com data:; connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'",
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
};
function json(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { ...SECURITY_HEADERS, 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...extraHeaders },
  });
}
function bad(message, status = 400) { return json({ ok: false, error: message }, status); }
async function readJson(request) { try { return await request.json(); } catch { return {}; } }
function parseCookies(request) {
  const out = {};
  const header = request.headers.get('Cookie') || '';
  for (const part of header.split(';')) {
    const i = part.indexOf('=');
    if (i > 0) {
      let v = part.slice(i + 1).trim();
      try { v = decodeURIComponent(v); } catch { /* malformed cookie: keep raw value */ }
      out[part.slice(0, i).trim()] = v;
    }
  }
  return out;
}
function sessionCookie(token, expiresAt) {
  return COOKIE + '=' + token + '; Path=/; HttpOnly; Secure; SameSite=Lax; Expires=' + new Date(expiresAt).toUTCString();
}
function clearSessionCookie() {
  return COOKIE + '=; Path=/; HttpOnly; Secure; SameSite=Lax; Expires=Thu, 01 Jan 1970 00:00:00 GMT';
}
function vnd(n) { return Number(n || 0).toLocaleString('vi-VN') + 'đ'; }
function clientIp(request) {
  return request.headers.get('CF-Connecting-IP') || request.headers.get('X-Forwarded-For') || '';
}

// ------------------------------------------------------------------ auth
async function getSessionAdmin(env, request) {
  const token = parseCookies(request)[COOKIE];
  if (!token) return null;
  const tokenHash = await sha256Hex(token);
  const row = await env.DB.prepare(
    'SELECT s.expires_at AS exp, u.* FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ? AND u.role = ?'
  ).bind(tokenHash, 'admin').first();
  if (!row) return null;
  if (new Date(row.exp).getTime() <= Date.now()) {
    await env.DB.prepare('DELETE FROM sessions WHERE token_hash = ?').bind(tokenHash).run().catch(() => {});
    return null;
  }
  if (row.status === 'locked') return null;
  return row;
}
async function getApiKeyAuth(env, request) {
  const key = request.headers.get('X-API-Key');
  if (!key) return null;
  const keyHash = await sha256Hex(key);
  const row = await env.DB.prepare('SELECT * FROM api_keys WHERE key_hash = ? AND is_active = 1').bind(keyHash).first();
  if (!row) return null;
  if (row.expires_at && new Date(row.expires_at).getTime() <= Date.now()) return null;
  let scopes = [];
  try { scopes = JSON.parse(row.scopes || '[]'); } catch { scopes = []; }
  if (!scopes.includes('admin:full') && !scopes.includes('*')) return null;
  if (row.ip_allowlist) {
    const allowed = row.ip_allowlist.split(',').map(s => s.trim()).filter(Boolean);
    // F8: fail closed — trust only CF-Connecting-IP (X-Forwarded-For is client-set).
    const ip = request.headers.get('CF-Connecting-IP') || '';
    if (allowed.length && (!ip || !allowed.includes(ip))) return null;
  }
  return row;
}
async function logApiKeyUse(env, ctx, keyRow, request, status) {
  try {
    const url = new URL(request.url);
    await env.DB.prepare(
      'INSERT INTO api_key_logs (id, key_id, method, path, status, ip, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)'
    ).bind(uid('akl'), keyRow.id, request.method, url.pathname, status, clientIp(request), nowISO()).run();
    await env.DB.prepare('UPDATE api_keys SET last_used_at = ? WHERE id = ?').bind(nowISO(), keyRow.id).run();
  } catch { /* logging must never break the request */ }
}
// Returns { admin } (session user) or { key } (API key) or { error }.
async function requireAdmin(env, request, ctx) {
  const admin = await getSessionAdmin(env, request);
  if (admin) return { admin };
  const key = await getApiKeyAuth(env, request);
  if (key) {
    if (ctx && ctx.waitUntil) ctx.waitUntil(logApiKeyUse(env, ctx, key, request, 200));
    return { key, apiKey: true };
  }
  return { error: bad('Bạn cần đăng nhập quản trị hoặc dùng API key toàn quyền.', 401) };
}
async function createSession(env, user, request) {
  const token = randomToken();
  const tokenHash = await sha256Hex(token);
  const expiresAt = addMs(nowISO(), SESSION_DAYS * 86400000);
  await env.DB.prepare(
    'INSERT INTO sessions (id, user_id, token_hash, expires_at, user_agent, created_at) VALUES (?, ?, ?, ?, ?, ?)'
  ).bind(uid('ses'), user.id, tokenHash, expiresAt, request.headers.get('User-Agent') || '', nowISO()).run();
  // F11: one live session per account + drop expired sessions.
  await env.DB.prepare('DELETE FROM sessions WHERE expires_at <= ?').bind(nowISO()).run();
  await env.DB.prepare('DELETE FROM sessions WHERE user_id = ? AND token_hash != ?').bind(user.id, tokenHash).run();
  return { token, expiresAt };
}
async function getSettingsMap(env) {
  const rows = await env.DB.prepare('SELECT key, value FROM settings').all();
  const s = {};
  for (const r of (rows.results || [])) s[r.key] = r.value;
  return s;
}
const NUMERIC_SETTINGS = new Set([
  'price_article_regular', 'price_article_indepth', 'price_category_month',
  'price_site_month', 'price_site_quarter', 'price_site_year', 'price_daypass',
  'duration_article_days', 'duration_category_days', 'duration_site_month_days',
  'duration_site_quarter_days', 'duration_site_year_days', 'duration_daypass_hours',
  'free_articles_per_month', 'free_preview_percent', 'wallet_min_topup',
  'recommended_count', 'hot_window_hours',
]);
const FLAG_SETTINGS = new Set([
  'popup_enabled', 'popup_show_price', 'popup_show_days', 'popup_show_expiry', 'popup_show_warning',
  'sepay_enabled',
]);
const TEXT_SETTINGS = new Set([
  'sepay_bank_account', 'sepay_bank', 'sepay_account_holder', 'sepay_payment_prefix',
  'sepay_webhook_secret', 'sepay_webhook_api_key', 'sepay_api_token', 'sepay_api_base_url',
]);
// Webhook/API secrets: only a password session may read or write them.
// (F9 precedent: key management is session-only. An admin:full API key can
// still set the non-secret SePay fields, but never the secrets.)
const SECRET_SETTINGS = new Set(['sepay_webhook_secret', 'sepay_webhook_api_key', 'sepay_api_token']);
const ALLOWED_SETTINGS = new Set([...NUMERIC_SETTINGS, ...FLAG_SETTINGS, ...TEXT_SETTINGS, 'site_name_vi', 'site_name_en']);

// ------------------------------------------------------------------ admin API

// F4: CSRF defense-in-depth (SameSite=Lax is the first layer). Browsers always
// send Origin on POST; a foreign Origin/Referer is rejected. Requests without
// either header (curl, API keys) are allowed — they carry no ambient cookie auth.
function csrfOriginOk(request) {
  const self = new URL(request.url).origin;
  const origin = request.headers.get('Origin') || '';
  if (origin) return origin === self;
  const referer = request.headers.get('Referer') || '';
  if (referer) { try { return new URL(referer).origin === self; } catch { return false; } }
  return true;
}
// Mirror of the customer worker's fulfillPaidOrder (same behavior, same
// idempotency: only the first caller flips pending -> paid). Kept in sync
// with customer/worker.js — update both when the logic changes.
async function fulfillPaidOrder(env, order, settings, providerRef) {
  const num = (v, d) => { const n = parseInt(v, 10); return Number.isFinite(n) ? n : d; };
  const now = nowISO();
  const upd = await env.DB.prepare(
    "UPDATE orders SET status = 'paid', provider_ref = ?, paid_at = ? WHERE id = ? AND status = 'pending'"
  ).bind(providerRef || '', now, order.id).run();
  if (!upd.meta || upd.meta.changes !== 1) return { ok: false, already: true };
  if (order.type === 'wallet_topup') {
    const fresh = await env.DB.prepare('SELECT wallet_balance FROM users WHERE id = ?').bind(order.user_id).first();
    const newBalance = (fresh ? fresh.wallet_balance : 0) + order.amount;
    await env.DB.batch([
      env.DB.prepare('UPDATE users SET wallet_balance = ?, updated_at = ? WHERE id = ?').bind(newBalance, now, order.user_id),
      env.DB.prepare('INSERT INTO wallet_ledger (id, user_id, amount, balance_after, kind, ref_id, note, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)').bind(uid('led'), order.user_id, order.amount, newBalance, 'topup', order.id, 'Nạp ví qua SePay', now),
    ]);
    return { ok: true, balance: newBalance };
  }
  let ms = 0;
  if (order.type === 'article') ms = num(settings.duration_article_days, 30) * 86400000;
  else if (order.type === 'category') ms = num(settings.duration_category_days, 30) * 86400000;
  else if (order.type === 'daypass') ms = num(settings.duration_daypass_hours, 24) * 3600000;
  else if (order.type === 'site') {
    if (order.amount === num(settings.price_site_quarter, 249000)) ms = num(settings.duration_site_quarter_days, 90) * 86400000;
    else if (order.amount === num(settings.price_site_year, 790000)) ms = num(settings.duration_site_year_days, 365) * 86400000;
    else ms = num(settings.duration_site_month_days, 30) * 86400000;
  }
  const entId = uid('ent');
  const expiresAt = new Date(Date.now() + ms).toISOString();
  await env.DB.prepare(
    'INSERT INTO entitlements (id, user_id, scope, scope_id, price_paid, payment_method, starts_at, expires_at, order_id, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)'
  ).bind(entId, order.user_id, order.type, order.scope_id, order.amount, 'sepay', now, expiresAt, order.id, now).run();
  return { ok: true, entitlement: { id: entId, scope: order.type, scope_id: order.scope_id, price_paid: order.amount, starts_at: now, expires_at: expiresAt } };
}
async function handleAdminApi(env, request, url, ctx) {
  const path = url.pathname;
  const method = request.method;
  if (method !== 'GET' && method !== 'HEAD' && method !== 'OPTIONS' && !csrfOriginOk(request)) {
    return bad('Yêu cầu bị chặn: nguồn gốc không hợp lệ.', 403);
  }

  if (path === '/api/admin/health' && method === 'GET') return json({ ok: true, service: 'shop-trick-new-admin', time: nowISO() });

  if (path === '/api/admin/setup-status' && method === 'GET') {
    const row = await env.DB.prepare("SELECT COUNT(*) AS n FROM users WHERE role = 'admin'").first();
    return json({ ok: true, needs_setup: (row ? row.n : 0) === 0 });
  }

  // First-admin setup. Works ONLY while zero admin users exist.
  if (path === '/api/admin/setup' && method === 'POST') {
    const count = await env.DB.prepare("SELECT COUNT(*) AS n FROM users WHERE role = 'admin'").first();
    if (count && count.n > 0) return bad('Tài khoản quản trị đã tồn tại. Không thể tạo thêm bằng cách này.', 403);
    const body = await readJson(request);
    const email = String(body.email || '').trim().toLowerCase();
    const password = String(body.password || '');
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return bad('Email không hợp lệ.');
    if (password.length < 10) return bad('Mật khẩu quản trị phải có ít nhất 10 ký tự.');
    const salt = randomSalt();
    const hash = await hashPassword(password, salt);
    const now = nowISO();
    const userId = uid('usr');
    // F15: conditional INSERT closes the double-setup race (two concurrent
    // setup calls can no longer both create an admin).
    const ins = await env.DB.prepare(
      "INSERT INTO users (id, email, password_hash, password_salt, display_name, role, status, wallet_balance, created_at, updated_at) SELECT ?, ?, ?, ?, ?, 'admin', 'active', 0, ?, ? WHERE NOT EXISTS (SELECT 1 FROM users WHERE role = 'admin')"
    ).bind(userId, email, hash, salt, String(body.display_name || 'Quản trị').slice(0, 80), now, now).run();
    if (!ins.meta || ins.meta.changes === 0) return bad('Tài khoản quản trị đã tồn tại. Không thể tạo thêm bằng cách này.', 403);
    return json({ ok: true, message: 'Đã tạo tài khoản quản trị. Hãy đăng nhập ngay và đổi mật khẩu định kỳ.' }, 201);
  }

  if (path === '/api/admin/login' && method === 'POST') {
    const body = await readJson(request);
    const email = String(body.email || '').trim().toLowerCase();
    const password = String(body.password || '');
    const ip = rateLimitIp(request);
    const waitMin = await loginLimitWaitMin(env, email, ip).catch(() => 0);
    if (waitMin > 0) return bad('Đăng nhập sai quá nhiều lần. Vui lòng thử lại sau ' + waitMin + ' phút.', 429);
    const user = await env.DB.prepare('SELECT * FROM users WHERE email = ? AND role = ?').bind(email, 'admin').first();
    if (!user) {
      await hashPassword('__dummy__' + email, '00'.repeat(16)).catch(() => {});
      await recordLoginFailure(env, email, ip).catch(() => {});
      return bad('Email hoặc mật khẩu không đúng.', 401);
    }
    if (user.status === 'locked') return bad('Tài khoản quản trị đã bị khóa.', 403);
    const check = await verifyPassword(password, user);
    if (!check.ok) {
      await recordLoginFailure(env, email, ip).catch(() => {});
      return bad('Email hoặc mật khẩu không đúng.', 401);
    }
    if (check.legacy || check.needsUpgrade) await migratePasswordHash(env, user, password).catch(() => {});
    await clearLoginFailures(env, email).catch(() => {});
    const s = await createSession(env, user, request);
    return json({ ok: true, user: { id: user.id, email: user.email, display_name: user.display_name, role: user.role } }, 200, { 'Set-Cookie': sessionCookie(s.token, s.expiresAt) });
  }

  if (path === '/api/admin/logout' && method === 'POST') {
    const token = parseCookies(request)[COOKIE];
    if (token) {
      await env.DB.prepare('DELETE FROM sessions WHERE token_hash = ?').bind(await sha256Hex(token)).run();
    }
    return json({ ok: true }, 200, { 'Set-Cookie': clearSessionCookie() });
  }

  // ---- everything below requires admin session OR full API key ----
  const auth = await requireAdmin(env, request, ctx);
  if (auth.error) return auth.error;

  if (path === '/api/admin/me' && method === 'GET') {
    if (auth.apiKey) return json({ ok: true, via: 'api_key', key_id: auth.key.id, key_name: auth.key.name });
    return json({ ok: true, via: 'session', user: { id: auth.admin.id, email: auth.admin.email, display_name: auth.admin.display_name, role: auth.admin.role } });
  }

  if (path === '/api/admin/stats' && method === 'GET') {
    const users = await env.DB.prepare('SELECT COUNT(*) AS n FROM users WHERE role = ?').bind('reader').first();
    const admins = await env.DB.prepare('SELECT COUNT(*) AS n FROM users WHERE role = ?').bind('admin').first();
    const articles = await env.DB.prepare('SELECT COUNT(*) AS n FROM articles').first();
    const published = await env.DB.prepare("SELECT COUNT(*) AS n FROM articles WHERE status = 'published'").first();
    const revenue = await env.DB.prepare("SELECT COALESCE(SUM(amount),0) AS total FROM orders WHERE status = 'paid'").first();
    const activeEnt = await env.DB.prepare('SELECT COUNT(*) AS n FROM entitlements WHERE expires_at > ?').bind(nowISO()).first();
    const expiredEnt = await env.DB.prepare('SELECT COUNT(*) AS n FROM entitlements WHERE expires_at <= ?').bind(nowISO()).first();
    const orders7 = await env.DB.prepare("SELECT DATE(created_at) AS d, COUNT(*) AS orders, COALESCE(SUM(CASE WHEN status='paid' THEN amount ELSE 0 END),0) AS revenue FROM orders WHERE created_at >= ? GROUP BY DATE(created_at) ORDER BY d DESC LIMIT 7").bind(addMs(nowISO(), -7 * 86400000)).all();
    const topArticles = await env.DB.prepare("SELECT a.slug, t.title, a.view_count FROM articles a JOIN article_translations t ON t.article_id = a.id AND t.lang = 'vi' ORDER BY a.view_count DESC LIMIT 5").all();
    return json({
      ok: true,
      stats: {
        readers: users ? users.n : 0, admins: admins ? admins.n : 0,
        articles: articles ? articles.n : 0, published: published ? published.n : 0,
        revenue_total: revenue ? revenue.total : 0,
        entitlements_active: activeEnt ? activeEnt.n : 0,
        entitlements_expired: expiredEnt ? expiredEnt.n : 0,
        orders_last_7_days: orders7.results || [],
        top_articles: topArticles.results || [],
      },
    });
  }

  // ---- categories ----
  if (path === '/api/admin/categories' && method === 'GET') {
    const rows = await env.DB.prepare('SELECT * FROM categories ORDER BY sort_order ASC').all();
    return json({ ok: true, items: rows.results || [] });
  }
  if (path === '/api/admin/categories' && method === 'POST') {
    const body = await readJson(request);
    const slug = String(body.slug || '').trim().toLowerCase().replace(/[^a-z0-9-]/g, '-').replace(/-+/g, '-');
    if (!slug || !body.name_vi) return bad('Thiếu slug hoặc tên tiếng Việt.');
    const now = nowISO();
    const id = uid('cat');
    try {
      await env.DB.prepare(
        'INSERT INTO categories (id, slug, name_vi, name_en, sort_order, is_visible, is_system, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?)'
      ).bind(id, slug, String(body.name_vi).slice(0, 80), String(body.name_en || body.name_vi).slice(0, 80), parseInt(body.sort_order, 10) || 99, body.is_visible === false ? 0 : 1, now, now).run();
    } catch { return bad('Slug đã tồn tại.', 409); }
    return json({ ok: true, id }, 201);
  }
  const catMatch = path.match(/^\/api\/admin\/categories\/([a-z0-9_-]+)$/);
  if (catMatch && (method === 'PUT' || method === 'DELETE')) {
    const id = catMatch[1];
    if (method === 'DELETE') {
      const used = await env.DB.prepare('SELECT COUNT(*) AS n FROM articles WHERE category_id = ?').bind(id).first();
      if (used && used.n > 0) return bad('Danh mục còn bài viết, không thể xóa. Hãy chuyển bài sang mục khác trước.', 409);
      await env.DB.prepare('DELETE FROM categories WHERE id = ?').bind(id).run();
      return json({ ok: true });
    }
    const body = await readJson(request);
    const now = nowISO();
    await env.DB.prepare(
      'UPDATE categories SET name_vi = COALESCE(?, name_vi), name_en = COALESCE(?, name_en), sort_order = COALESCE(?, sort_order), is_visible = COALESCE(?, is_visible), updated_at = ? WHERE id = ?'
    ).bind(
      body.name_vi != null ? String(body.name_vi).slice(0, 80) : null,
      body.name_en != null ? String(body.name_en).slice(0, 80) : null,
      body.sort_order != null ? parseInt(body.sort_order, 10) : null,
      body.is_visible != null ? (body.is_visible ? 1 : 0) : null,
      now, id,
    ).run();
    return json({ ok: true });
  }

  // ---- articles ----
  if (path === '/api/admin/articles' && method === 'GET') {
    const lang = url.searchParams.get('lang') === 'en' ? 'en' : 'vi';
    const rows = await env.DB.prepare(
      "SELECT a.*, t.title, t.excerpt, c.slug AS category_slug, c.name_vi AS category_name_vi, c.name_en AS category_name_en FROM articles a JOIN article_translations t ON t.article_id = a.id AND t.lang = ? JOIN categories c ON c.id = a.category_id ORDER BY a.published_at DESC LIMIT 100"
    ).bind(lang).all();
    return json({ ok: true, items: (rows.results || []).map(function (r) { r.category_name = lang === 'en' ? (r.category_name_en || r.category_name_vi) : (r.category_name_vi || r.category_name_en); return r; }) });
  }
  if (path === '/api/admin/articles' && method === 'POST') {
    const body = await readJson(request);
    if (!body.slug || !body.category_id || !body.title_vi || !body.content_vi) return bad('Thiếu slug, danh mục, tiêu đề hoặc nội dung tiếng Việt.');
    if (body.is_recommended) {
      const n = await env.DB.prepare('SELECT COUNT(*) AS n FROM articles WHERE is_recommended = 1').first();
      const max = parseInt((await getSettingsMap(env)).recommended_count || '3', 10);
      if (n && n.n >= max) return bad('Khối Đề cử đã đủ ' + max + ' bài. Hãy bỏ cờ Đề cử ở một bài khác trước.', 409);
    }
    const slug = String(body.slug).trim().toLowerCase().replace(/[^a-z0-9-]/g, '-');
    const now = nowISO();
    const id = uid('art');
    const publishedAt = body.published_at || now;
    try {
      await env.DB.batch([
        env.DB.prepare('INSERT INTO articles (id, slug, category_id, author, source_name, source_url, is_featured, is_hot, is_recommended, is_breaking, price_type, status, published_at, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)').bind(
          id, slug, body.category_id, String(body.author || 'Ban biên tập').slice(0, 80),
          String(body.source_name || 'Shop Trick New').slice(0, 120), String(body.source_url || ''),
          body.is_featured ? 1 : 0, body.is_hot ? 1 : 0, body.is_recommended ? 1 : 0, body.is_breaking ? 1 : 0,
          body.price_type === 'indepth' ? 'indepth' : 'regular',
          body.status === 'draft' ? 'draft' : 'published', publishedAt, now, now),
        env.DB.prepare('INSERT INTO article_translations (id, article_id, lang, title, excerpt, content) VALUES (?, ?, ?, ?, ?, ?)').bind(uid('tr'), id, 'vi', body.title_vi, body.excerpt_vi || '', body.content_vi),
        env.DB.prepare('INSERT INTO article_translations (id, article_id, lang, title, excerpt, content) VALUES (?, ?, ?, ?, ?, ?)').bind(uid('tr'), id, 'en', body.title_en || body.title_vi, body.excerpt_en || body.excerpt_vi || '', body.content_en || body.content_vi),
      ]);
    } catch { return bad('Slug đã tồn tại.', 409); }
    return json({ ok: true, id }, 201);
  }
  const artMatch = path.match(/^\/api\/admin\/articles\/([a-z0-9_-]+)$/);
  if (artMatch && (method === 'PUT' || method === 'DELETE')) {
    const id = artMatch[1];
    if (method === 'DELETE') {
      await env.DB.batch([
        env.DB.prepare('DELETE FROM article_translations WHERE article_id = ?').bind(id),
        env.DB.prepare('DELETE FROM articles WHERE id = ?').bind(id),
      ]);
      return json({ ok: true });
    }
    const body = await readJson(request);
    if (body.is_recommended) {
      const n = await env.DB.prepare('SELECT COUNT(*) AS n FROM articles WHERE is_recommended = 1 AND id != ?').bind(id).first();
      const max = parseInt((await getSettingsMap(env)).recommended_count || '3', 10);
      if (n && n.n >= max) return bad('Khối Đề cử đã đủ ' + max + ' bài.', 409);
    }
    const now = nowISO();
    await env.DB.prepare(
      'UPDATE articles SET category_id = COALESCE(?, category_id), author = COALESCE(?, author), source_name = COALESCE(?, source_name), source_url = COALESCE(?, source_url), is_featured = COALESCE(?, is_featured), is_hot = COALESCE(?, is_hot), is_recommended = COALESCE(?, is_recommended), is_breaking = COALESCE(?, is_breaking), price_type = COALESCE(?, price_type), status = COALESCE(?, status), updated_at = ? WHERE id = ?'
    ).bind(
      body.category_id || null, body.author || null, body.source_name || null, body.source_url || null,
      body.is_featured != null ? (body.is_featured ? 1 : 0) : null,
      body.is_hot != null ? (body.is_hot ? 1 : 0) : null,
      body.is_recommended != null ? (body.is_recommended ? 1 : 0) : null,
      body.is_breaking != null ? (body.is_breaking ? 1 : 0) : null,
      body.price_type || null, body.status || null, now, id,
    ).run();
    if (body.title_vi || body.content_vi) {
      await env.DB.prepare('UPDATE article_translations SET title = COALESCE(?, title), excerpt = COALESCE(?, excerpt), content = COALESCE(?, content) WHERE article_id = ? AND lang = ?').bind(body.title_vi || null, body.excerpt_vi || null, body.content_vi || null, id, 'vi').run();
    }
    if (body.title_en || body.content_en) {
      await env.DB.prepare('UPDATE article_translations SET title = COALESCE(?, title), excerpt = COALESCE(?, excerpt), content = COALESCE(?, content) WHERE article_id = ? AND lang = ?').bind(body.title_en || null, body.excerpt_en || null, body.content_en || null, id, 'en').run();
    }
    return json({ ok: true });
  }

  // ---- settings (prices, durations, popup, general) ----
  if (path === '/api/admin/settings' && method === 'GET') {
    const s = await getSettingsMap(env);
    if (auth.apiKey) for (const k of SECRET_SETTINGS) if (s[k]) s[k] = '••••••••';
    return json({ ok: true, settings: s });
  }
  if (path === '/api/admin/settings' && method === 'PUT') {
    const body = await readJson(request);
    const incoming = body.settings || body;
    // SePay secrets are session-only (F9 precedent): an API key may set the
    // non-secret SePay fields, but never the secrets.
    if (auth.apiKey && Object.keys(incoming).some(k => SECRET_SETTINGS.has(k))) {
      return bad('Khóa bí mật của SePay chỉ đổi được khi đăng nhập bằng mật khẩu quản trị.', 403);
    }
    const now = nowISO();
    const stmts = [];
    for (const [key, raw] of Object.entries(incoming)) {
      if (!/^[a-z0-9_]+$/.test(key) || !ALLOWED_SETTINGS.has(key)) continue;
      let value = String(raw);
      if (NUMERIC_SETTINGS.has(key)) {
        const n = parseInt(value, 10);
        if (!Number.isFinite(n) || n < 0) return bad('Giá trị không hợp lệ cho ' + key + '.');
        if (key === 'recommended_count' && (n < 1 || n > 10)) return bad('Số bài đề cử phải từ 1 đến 10.');
        value = String(n);
      } else if (FLAG_SETTINGS.has(key)) {
        value = (value === '1' || value === 'true' || value === true) ? '1' : '0';
      } else if (TEXT_SETTINGS.has(key)) {
        value = value.trim();
        if (key === 'sepay_bank_account' && value && !/^[A-Za-z0-9]{6,19}$/.test(value)) return bad('Số tài khoản SePay chỉ gồm chữ và số, 6–19 ký tự.');
        if (key === 'sepay_payment_prefix') { value = value.toUpperCase().replace(/[^A-Z0-9]/g, ''); if (!value || value.length > 6) return bad('Tiền tố mã thanh toán SePay: 2–6 ký tự chữ/số.'); }
        if (key === 'sepay_bank') value = value.slice(0, 40);
        if (key === 'sepay_account_holder') value = value.slice(0, 80);
        if (key === 'sepay_api_base_url' && value && !value.startsWith('https://')) return bad('SePay API base URL phải bắt đầu bằng https://.');
      }
      stmts.push(env.DB.prepare('INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at').bind(key, value, now));
    }
    if (stmts.length) await env.DB.batch(stmts);
    return json({ ok: true, updated: stmts.length });
  }

  // ---- SePay webhook log (read-only) ----
  if (path === '/api/admin/sepay-webhooks' && method === 'GET') {
    const rows = await env.DB.prepare('SELECT id, received_at, matched_order_id, status, note FROM sepay_webhooks ORDER BY received_at DESC LIMIT 20').all();
    return json({ ok: true, items: rows.results || [] });
  }
  // ---- Manual confirm of a pending SePay order (missed webhook fallback).
  // Session-only: confirming moves real money state, like key management.
  if (path.startsWith('/api/admin/orders/') && path.endsWith('/confirm-paid') && method === 'POST') {
    if (auth.apiKey) return bad('Xác nhận đã nhận tiền chỉ dùng được khi đăng nhập bằng mật khẩu quản trị.', 403);
    const orderId = decodeURIComponent(path.slice('/api/admin/orders/'.length, -'/confirm-paid'.length));
    const order = await env.DB.prepare("SELECT * FROM orders WHERE id = ? AND payment_provider = 'sepay'").bind(orderId).first();
    if (!order) return bad('Không tìm thấy đơn SePay.', 404);
    if (order.status !== 'pending') return bad('Đơn này không còn ở trạng thái chờ.', 400);
    const settings = await getSettingsMap(env);
    const res = await fulfillPaidOrder(env, order, settings, 'manual:' + (auth.admin ? auth.admin.email : 'admin'));
    if (!res.ok) return bad('Đơn đã được xử lý trước đó.', 409);
    return json({ ok: true, order_id: order.id, entitlement: res.entitlement || null, balance: res.balance ?? null });
  }

  // ---- users ----
  if (path === '/api/admin/users' && method === 'GET') {
    const rows = await env.DB.prepare('SELECT id, email, display_name, role, status, wallet_balance, free_articles_used, free_articles_month, created_at FROM users ORDER BY created_at DESC LIMIT 200').all();
    return json({ ok: true, items: rows.results || [] });
  }
  const userLockMatch = path.match(/^\/api\/admin\/users\/([a-z0-9_-]+)\/(lock|unlock)$/);
  if (userLockMatch && method === 'POST') {
    const id = userLockMatch[1];
    const action = userLockMatch[2];
    const target = await env.DB.prepare('SELECT * FROM users WHERE id = ?').bind(id).first();
    if (!target) return bad('Không tìm thấy người dùng.', 404);
    if (target.role === 'admin' && action === 'lock') return bad('Không thể khóa tài khoản quản trị khác bằng API này. Hãy dùng quy trình nội bộ.', 403);
    await env.DB.prepare('UPDATE users SET status = ?, updated_at = ? WHERE id = ?').bind(action === 'lock' ? 'locked' : 'active', nowISO(), id).run();
    if (action === 'lock') await env.DB.prepare('DELETE FROM sessions WHERE user_id = ?').bind(id).run();
    return json({ ok: true });
  }

  // ---- orders / payments ----
  if (path === '/api/admin/orders' && method === 'GET') {
    const rows = await env.DB.prepare('SELECT o.*, u.email FROM orders o JOIN users u ON u.id = o.user_id ORDER BY o.created_at DESC LIMIT 100').all();
    return json({ ok: true, items: rows.results || [] });
  }
  if (path === '/api/admin/payments' && method === 'GET') {
    const rows = await env.DB.prepare('SELECT * FROM payments ORDER BY created_at DESC LIMIT 100').all();
    return json({ ok: true, items: rows.results || [] });
  }

  // ---- entitlements expiring / expired (auto-lock watch) ----
  if (path === '/api/admin/entitlements' && method === 'GET') {
    const filter = url.searchParams.get('filter') || 'expiring';
    const now = nowISO();
    let rows;
    if (filter === 'expired') {
      rows = await env.DB.prepare("SELECT e.*, u.email FROM entitlements e JOIN users u ON u.id = e.user_id WHERE e.expires_at <= ? ORDER BY e.expires_at DESC LIMIT 100").bind(now).all();
    } else if (filter === 'active') {
      rows = await env.DB.prepare("SELECT e.*, u.email FROM entitlements e JOIN users u ON u.id = e.user_id WHERE e.expires_at > ? ORDER BY e.expires_at ASC LIMIT 100").bind(now).all();
    } else {
      rows = await env.DB.prepare("SELECT e.*, u.email FROM entitlements e JOIN users u ON u.id = e.user_id WHERE e.expires_at > ? AND e.expires_at <= ? ORDER BY e.expires_at ASC LIMIT 100").bind(now, addMs(now, 3 * 86400000)).all();
    }
    return json({ ok: true, filter, items: rows.results || [] });
  }

  // ---- API keys (full site control) ----
  if (path === '/api/admin/api-keys' && method === 'GET') {
    const rows = await env.DB.prepare('SELECT id, name, key_prefix, scopes, ip_allowlist, is_active, last_used_at, created_at, created_by, expires_at FROM api_keys ORDER BY created_at DESC').all();
    return json({ ok: true, items: rows.results || [] });
  }
  if (path === '/api/admin/api-keys' && method === 'POST') {
    if (auth.apiKey) return bad('Quản lý API key chỉ dùng được khi đăng nhập bằng mật khẩu quản trị.', 403);
    const body = await readJson(request);
    const name = String(body.name || '').trim().slice(0, 80);
    if (!name) return bad('Thiếu tên khóa.');
    const scopes = Array.isArray(body.scopes) && body.scopes.length ? body.scopes : ['admin:full'];
    const allowedScopes = ['admin:full', 'articles:write', 'articles:read', 'users:read', 'settings:write'];
    for (const s of scopes) if (!allowedScopes.includes(s)) return bad('Phạm vi không hợp lệ: ' + s);
    const key = randomKey();
    const prefix = key.slice(0, 12);
    const keyHash = await sha256Hex(key);
    const now = nowISO();
    const id = uid('ak');
    const createdBy = auth.admin ? auth.admin.email : ('api-key:' + (auth.key ? auth.key.id : 'system'));
    await env.DB.prepare(
      'INSERT INTO api_keys (id, name, key_prefix, key_hash, scopes, ip_allowlist, is_active, created_at, created_by, expires_at) VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?, ?)'
    ).bind(id, name, prefix, keyHash, JSON.stringify(scopes), String(body.ip_allowlist || ''), now, createdBy, body.expires_at || null).run();
    // The raw key is returned ONCE. It is never stored and never returned again.
    return json({ ok: true, id, key, key_prefix: prefix, warning: 'Chỉ hiển thị một lần. Hãy lưu khóa ngay — hệ thống không lưu khóa gốc.' }, 201);
  }
  const keyMatch = path.match(/^\/api\/admin\/api-keys\/([a-z0-9_-]+)\/(revoke|rotate|logs)$/);
  if (keyMatch && method === 'POST' && (keyMatch[2] === 'revoke' || keyMatch[2] === 'rotate')) {
    if (auth.apiKey) return bad('Quản lý API key chỉ dùng được khi đăng nhập bằng mật khẩu quản trị.', 403);
    const id = keyMatch[1];
    const action = keyMatch[2];
    const row = await env.DB.prepare('SELECT * FROM api_keys WHERE id = ?').bind(id).first();
    if (!row) return bad('Không tìm thấy API key.', 404);
    await env.DB.prepare('UPDATE api_keys SET is_active = 0 WHERE id = ?').bind(id).run();
    if (action === 'revoke') return json({ ok: true, message: 'Đã thu hồi khóa.' });
    const key = randomKey();
    const prefix = key.slice(0, 12);
    const keyHash = await sha256Hex(key);
    const now = nowISO();
    const newId = uid('ak');
    const createdBy = auth.admin ? auth.admin.email : ('api-key:' + (auth.key ? auth.key.id : 'system'));
    await env.DB.prepare(
      'INSERT INTO api_keys (id, name, key_prefix, key_hash, scopes, ip_allowlist, is_active, created_at, created_by, expires_at) VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?, ?)'
    ).bind(newId, row.name + ' (xoay mới)', prefix, keyHash, row.scopes, row.ip_allowlist, now, createdBy, row.expires_at).run();
    return json({ ok: true, id: newId, key, key_prefix: prefix, warning: 'Chỉ hiển thị một lần. Khóa cũ đã bị thu hồi.' }, 201);
  }
  if (keyMatch && method === 'GET' && keyMatch[2] === 'logs') {
    const rows = await env.DB.prepare('SELECT * FROM api_key_logs WHERE key_id = ? ORDER BY created_at DESC LIMIT 100').bind(keyMatch[1]).all();
    return json({ ok: true, items: rows.results || [] });
  }
  const keyDelMatch = path.match(/^\/api\/admin\/api-keys\/([a-z0-9_-]+)$/);
  if (keyDelMatch && method === 'DELETE') {
    if (auth.apiKey) return bad('Quản lý API key chỉ dùng được khi đăng nhập bằng mật khẩu quản trị.', 403);
    await env.DB.batch([
      env.DB.prepare('DELETE FROM api_key_logs WHERE key_id = ?').bind(keyDelMatch[1]),
      env.DB.prepare('DELETE FROM api_keys WHERE id = ?').bind(keyDelMatch[1]),
    ]);
    return json({ ok: true });
  }

  return bad('Không tìm thấy API.', 404);
}

// ------------------------------------------------------------------ admin HTML
const ADMIN_CSS = `
:root{--bg:#faf9f6;--surface:#fff;--surface-muted:#f3f1ec;--text:#1c1a17;--muted:#57534a;
--border:#e6e2da;--accent:#b3261e;--accent-ink:#fff;--gold:#8a6d1b;--green:#1d6b3c;
--radius-outer:16px;--radius-inner:8px;
--shadow-1:0 1px 2px oklch(0 0 0 / .06),0 4px 16px oklch(0 0 0 / .06);
--shadow-2:0 2px 6px oklch(0 0 0 / .08),0 16px 40px oklch(0 0 0 / .12);--ease:cubic-bezier(.2,0,0,1)}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font-family:"Be Vietnam Pro",system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;font-size:16px;line-height:1.6;-webkit-tap-highlight-color:transparent}
h1,h2,h3{font-family:Georgia,"Noto Serif",serif;line-height:1.3;margin:0 0 8px}
a{color:inherit}
button{font:inherit;cursor:pointer;background:none;border:0;transition-property:transform,opacity,background-color;transition-duration:150ms;transition-timing-function:ease-out}
button:not(:disabled):active{transform:scale(.96)}
input,select,textarea{font:inherit;color:inherit}
.wrap{max-width:1180px;margin:0 auto;padding:0 16px}
.topbar{position:sticky;top:0;z-index:40;background:var(--surface);border-bottom:1px solid var(--border)}
.topbar-in{display:flex;align-items:center;gap:14px;height:56px}
.brand{font-family:Georgia,serif;font-weight:700;font-size:20px;white-space:nowrap}
.brand span{color:var(--accent)}
.btn{display:inline-flex;align-items:center;gap:8px;padding:9px 16px;border-radius:999px;font-weight:600;background:var(--accent);color:var(--accent-ink);border:1px solid transparent;transition-property:transform,opacity,background-color;transition-duration:150ms;transition-timing-function:ease-out}
.btn.secondary{background:var(--surface);color:var(--text);border-color:var(--border)}
.btn.danger{background:#fff;color:var(--accent);border-color:var(--accent)}
.btn.small{padding:6px 12px;font-size:14px}
.btn:disabled{opacity:.5;cursor:not-allowed;transform:none}
@media (hover:hover){ .btn:hover:not(:disabled){opacity:.92} }
.layout{display:grid;grid-template-columns:220px 1fr;gap:20px;padding:20px 0 40px}
.side{background:var(--surface);border-radius:var(--radius-outer);border:1px solid transparent;box-shadow:var(--shadow-1);padding:10px;align-self:start;position:sticky;top:76px}
.side button{display:block;width:100%;text-align:left;padding:10px 12px;border-radius:10px;font-weight:500;transition-property:background-color;transition-duration:150ms;transition-timing-function:ease-out}
.side button.active{background:var(--text);color:var(--surface)}
@media (hover:hover){ .side button:hover:not(.active){background:var(--surface-muted)} }
.panel{background:var(--surface);border-radius:var(--radius-outer);border:1px solid transparent;box-shadow:var(--shadow-1);padding:18px;margin-bottom:16px}
.panel h2{font-size:20px}
.stat-grid{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin-bottom:16px}
.stat{background:var(--surface);border-radius:var(--radius-outer);padding:16px;border:1px solid transparent;box-shadow:var(--shadow-1)}
.stat .n{font-size:26px;font-weight:700;font-family:Georgia,serif}
.stat .l{color:var(--muted);font-size:14px}
table{width:100%;border-collapse:collapse;font-size:15px}
th,td{text-align:left;padding:9px 8px;border-bottom:1px solid var(--border);vertical-align:middle}
th{color:var(--muted);font-weight:600}
.articles td:nth-child(4),.articles td:last-child{white-space:nowrap}
.field{margin:10px 0}
.field label{display:block;font-weight:600;font-size:14px;margin-bottom:5px}
.field input,.field select,.field textarea{width:100%;padding:9px 11px;border:1px solid var(--border);border-radius:var(--radius-inner);background:var(--surface)}
.field textarea{min-height:120px;resize:vertical}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:12px}
.badge{display:inline-flex;align-items:center;gap:4px;padding:2px 9px;border-radius:999px;font-size:13px;font-weight:700;background:var(--surface-muted)}
.badge.red{background:#fdeceb;color:var(--accent)}
.badge.green{background:#e6f4ea;color:var(--green)}
.badge.gold{background:#fff4d6;color:var(--gold)}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:14px;word-break:break-all}
.notice{border:1px solid var(--border);border-radius:12px;padding:12px 14px;background:var(--surface-muted);font-size:15px}
.warn{color:var(--gold);font-weight:600}
.modal-back{position:fixed;inset:0;background:oklch(0 0 0 / .5);display:none;align-items:flex-start;justify-content:center;padding:24px 16px;z-index:100;overflow-y:auto;overscroll-behavior:contain}
.modal-back.open{display:flex}
.modal{background:var(--surface);border-radius:20px;border:1px solid transparent;box-shadow:var(--shadow-2);width:100%;max-width:560px;padding:24px;transform:scale(.98);opacity:0;transition-property:transform,opacity;transition-duration:350ms;transition-timing-function:var(--ease)}
.modal-back.open .modal{transform:scale(1);opacity:1}
.toast{position:fixed;left:50%;bottom:24px;transform:translateX(-50%) translateY(12px);background:var(--text);color:var(--surface);padding:10px 18px;border-radius:999px;opacity:0;pointer-events:none;z-index:200;transition-property:opacity,transform;transition-duration:250ms;transition-timing-function:ease-out}
.toast.show{opacity:1;transform:translateX(-50%) translateY(0)}
.login-box{max-width:440px;margin:80px auto;background:var(--surface);border-radius:var(--radius-outer);padding:28px;border:1px solid transparent;box-shadow:var(--shadow-2)}
@media (max-width:860px){.layout{grid-template-columns:1fr}.side{position:static;display:flex;overflow-x:auto;gap:4px}.side button{white-space:nowrap;width:auto}.stat-grid{grid-template-columns:1fr 1fr}.grid2{grid-template-columns:1fr}}
@media (prefers-reduced-motion:reduce){*,*::before,*::after{animation-duration:.01ms !important;transition-duration:.01ms !important}}
`;

const ADMIN_BODY = `
<div id="loginView" hidden>
  <div class="login-box">
    <h1>Shop Trick New <span style="color:var(--accent)">Admin</span></h1>
    <p style="color:var(--muted)">Cổng đăng nhập quản trị. Phiên quản trị chỉ có hiệu lực 24 giờ.</p>
    <div id="setupBox" hidden>
      <div class="notice"><b>Chưa có tài khoản quản trị.</b> Hãy tạo tài khoản quản trị đầu tiên (mật khẩu ít nhất 10 ký tự). Bước này chỉ hoạt động khi chưa có admin nào.</div>
      <div class="field"><label>Email quản trị</label><input id="setupEmail" type="email" autocomplete="email" placeholder="admin@shoptricknew.vn"></div>
      <div class="field"><label>Mật khẩu</label><input id="setupPass" type="password" autocomplete="new-password" placeholder="Ít nhất 10 ký tự"></div>
      <button class="btn" onclick="doSetup()">Tạo tài khoản quản trị</button>
    </div>
    <div id="loginBox">
      <div class="field"><label>Email</label><input id="loginEmail" type="email" autocomplete="username"></div>
      <div class="field"><label>Mật khẩu</label><input id="loginPass" type="password" autocomplete="current-password"></div>
      <button class="btn" onclick="doLogin()">Đăng nhập</button>
      <p style="color:var(--muted);font-size:14px" id="loginErr"></p>
    </div>
  </div>
</div>
<div id="appView" hidden>
  <header class="topbar"><div class="wrap topbar-in">
    <span class="brand">Shop Trick <span>New</span> · Admin</span>
    <span style="margin-left:auto;color:var(--muted);font-size:14px" id="adminWho"></span>
    <button class="btn secondary small" onclick="doLogout()">Đăng xuất</button>
  </div></header>
  <div class="wrap layout">
    <nav class="side" id="sideNav">
      <button data-panel="dashboard" class="active" onclick="showPanel('dashboard')">Tổng quan</button>
      <button data-panel="categories" onclick="showPanel('categories')">Mục tin &amp; thanh ghim</button>
      <button data-panel="articles" onclick="showPanel('articles')">Bài viết</button>
      <button data-panel="pricing" onclick="showPanel('pricing')">Giá &amp; thời hạn mở khóa</button>
      <button data-panel="popup" onclick="showPanel('popup')">Bảng thông báo trước khi mua</button>
      <button data-panel="users" onclick="showPanel('users')">Người dùng</button>
      <button data-panel="payments" onclick="showPanel('payments')">Thanh toán &amp; đơn hàng</button>
      <button data-panel="apikeys" onclick="showPanel('apikeys')">API Key</button>
      <button data-panel="settings" onclick="showPanel('settings')">Thiết lập</button>
    </nav>
    <main>
      <section id="panel-dashboard"><div class="stat-grid" id="statGrid"></div>
        <div class="panel"><h2>Bài đọc nhiều nhất</h2><div id="topArticles"></div></div>
        <div class="panel"><h2>Quyền đọc sắp hết hạn (3 ngày tới)</h2><div id="expiringBox"></div></div>
      </section>
      <section id="panel-categories" hidden><div class="panel"><h2>Mục tin &amp; thanh ghim</h2>
        <p style="color:var(--muted)">Mục “Tất cả” luôn đứng đầu trang khách và không thể xóa hay ẩn. Các mục dưới đây đổi tên, thêm, bớt, ẩn/hiện và sắp xếp thứ tự được — thay đổi áp dụng ngay.</p>
        <div id="catTable"></div>
        <h3 style="margin-top:16px">Thêm mục mới</h3>
        <div class="grid2"><div class="field"><label>Slug (không dấu, gạch ngang)</label><input id="newCatSlug" placeholder="vi-du-muc-moi"></div>
        <div class="field"><label>Thứ tự</label><input id="newCatOrder" type="number" value="99"></div></div>
        <div class="grid2"><div class="field"><label>Tên tiếng Việt</label><input id="newCatVi" placeholder="Tên mục"></div>
        <div class="field"><label>Tên tiếng Anh</label><input id="newCatEn" placeholder="Category name"></div></div>
        <button class="btn" onclick="createCategory()">Thêm mục</button></div>
        <div class="panel"><h2>Xem trước thanh ghim trang khách</h2><div id="navPreview" class="notice"></div></div>
      </section>
      <section id="panel-articles" hidden><div class="panel"><h2>Bài viết</h2>
        <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:12px"><button class="btn" onclick="openArticleForm()">+ Viết bài mới</button>
        <span class="badge">Đề cử tối đa <span id="recMax">3</span> bài</span></div>
        <div id="articleTable"></div></div>
        <div class="panel" id="articleFormPanel" hidden><h2 id="articleFormTitle">Bài viết mới</h2>
        <div class="grid2"><div class="field"><label>Slug</label><input id="fSlug" placeholder="tieu-de-bai-viet"></div>
        <div class="field"><label>Danh mục</label><select id="fCat"></select></div></div>
        <div class="field"><label>Tiêu đề tiếng Việt</label><input id="fTitleVi"></div>
        <div class="field"><label>Tóm tắt tiếng Việt</label><input id="fExcerptVi"></div>
        <div class="field"><label>Nội dung tiếng Việt</label><textarea id="fContentVi"></textarea></div>
        <div class="field"><label>Tiêu đề tiếng Anh</label><input id="fTitleEn"></div>
        <div class="field"><label>Nội dung tiếng Anh</label><textarea id="fContentEn"></textarea></div>
        <div class="grid2"><div class="field"><label>Tác giả</label><input id="fAuthor" value="Ban biên tập"></div>
        <div class="field"><label>Loại giá</label><select id="fPriceType"><option value="regular">Thường — 5.000đ</option><option value="indepth">Chuyên sâu — 10.000đ</option></select></div></div>
        <div class="field"><label>Nguồn (tên + đường dẫn, bắt buộc với bài viết lại)</label><input id="fSourceName" placeholder="Tên nguồn"><input id="fSourceUrl" placeholder="https://..." style="margin-top:6px"></div>
        <label><input type="checkbox" id="fFeatured"> Nổi bật</label>
        <label><input type="checkbox" id="fHot"> Hot</label>
        <label><input type="checkbox" id="fRecommended"> Đề cử</label>
        <label><input type="checkbox" id="fBreaking"> Tin nóng</label>
        <div style="margin-top:12px;display:flex;gap:8px"><button class="btn" onclick="saveArticle()">Lưu bài viết</button><button class="btn secondary" onclick="closeArticleForm()">Hủy</button></div>
        </div>
      </section>
      <section id="panel-pricing" hidden><div class="panel"><h2>Giá &amp; thời hạn mở khóa</h2>
        <p style="color:var(--muted)">Giá và số ngày đọc đều cài được ở đây. Hết hạn, quyền đọc tự khóa lại với tài khoản đó.</p>
        <div id="priceForm"></div>
        <button class="btn" onclick="savePricing()">Lưu giá &amp; thời hạn</button></div>
      </section>
      <section id="panel-popup" hidden><div class="panel"><h2>Bảng thông báo nổi trước khi mua</h2>
        <p style="color:var(--muted)">Bảng này hiện trước khi độc giả xác nhận mua, ghi rõ giá, thời hạn đọc, ngày bắt đầu, ngày hết hạn và cảnh báo tự khóa khi hết hạn.</p>
        <div id="popupForm"></div>
        <div style="display:flex;gap:8px;flex-wrap:wrap"><button class="btn" onclick="savePopup()">Lưu cài đặt bảng thông báo</button>
        <button class="btn secondary" onclick="previewPopup()">Xem thử bảng thông báo</button></div></div>
      </section>
      <section id="panel-users" hidden><div class="panel"><h2>Người dùng</h2><div id="userTable"></div></div></section>
      <section id="panel-payments" hidden><div class="panel"><h2>Đơn hàng &amp; thanh toán</h2>
        <p style="color:var(--muted)">SePay đã chạy thật khi được bật ở dưới. MoMo, ZaloPay, VNPay vẫn ở chế độ stub — đơn được ghi lại ở trạng thái chờ, chưa trừ tiền thật.</p>
        <h3 style="margin-top:16px">SePay — VietQR thật</h3>
        <p style="color:var(--muted)">Điền tài khoản ngân hàng của bạn vào đây, lưu lại, rồi tạo webhook trên my.sepay.vn trỏ về URL bên dưới. Từ lúc đó, độc giả quét mã VietQR là tiền về thẳng tài khoản của bạn và đơn tự mở khóa — bạn không cần làm gì thêm.</p>
        <div class="notice mono" id="sepayWebhookUrl"></div>
        <div id="sepayForm"></div>
        <button class="btn" onclick="saveSepay()">Lưu cài đặt SePay</button>
        <div id="sepayLog" style="margin-top:16px"></div>
        <div id="orderTable"></div></div>
      </section>
      <section id="panel-apikeys" hidden><div class="panel"><h2>API Key — toàn quyền quản lý web</h2>
        <p class="warn">Khóa toàn quyền có thể đọc, tạo, sửa và xóa toàn bộ nội dung, người dùng và thiết lập qua API. Chỉ tạo khóa cho tool / AI mà bạn tin tưởng, giới hạn IP nếu được, và xoay khóa định kỳ.</p>
        <p style="color:var(--muted)">Khóa gốc chỉ hiển thị <b>một lần</b> khi tạo. Hệ thống chỉ lưu hàm băm SHA-256, không lưu khóa gốc.</p>
        <div class="grid2"><div class="field"><label>Tên khóa</label><input id="newKeyName" placeholder="Ví dụ: Tool đăng bài tự động"></div>
        <div class="field"><label>Giới hạn IP (tùy chọn, cách nhau bằng dấu phẩy)</label><input id="newKeyIp" placeholder="203.0.113.10"></div></div>
        <button class="btn" onclick="createApiKey()">Tạo API key mới</button>
        <div id="newKeyBox" style="margin-top:12px"></div>
        <div id="apiKeyTable" style="margin-top:16px"></div>
        <h3 style="margin-top:16px">Kết nối từ tool / AI</h3>
        <div class="notice mono">Base URL: https://&lt;admin-worker-cua-ban&gt;/api/admin<br>Header: X-API-Key: &lt;khoa-cua-ban&gt;<br>Ví dụ: curl -H "X-API-Key: $STN_KEY" https://&lt;admin-worker&gt;/api/admin/articles</div>
      </div></section>
      <section id="panel-settings" hidden><div class="panel"><h2>Thiết lập chung</h2>
        <p style="color:var(--muted)">Kiến trúc: Cloudflare Workers + Static Assets, D1 làm cơ sở dữ liệu, R2 lưu ảnh. Dự án mới không dùng Pages.</p>
        <div id="settingsForm"></div>
        <button class="btn" onclick="saveSettings()">Lưu thiết lập</button></div>
      </section>
    </main>
  </div>
</div>
<div class="modal-back" id="modalBack"><div class="modal" role="dialog" aria-modal="true" id="modalBox"></div></div>
<div class="toast" id="toast"></div>
`;

const ADMIN_JS = `
var S = { settings: {}, categories: [], articles: [] };
function esc(s) { return String(s == null ? '' : s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;'); }
function vnd(n) { return Number(n || 0).toLocaleString('vi-VN') + 'đ'; }
function toast(m) { var el = document.getElementById('toast'); el.textContent = m; el.classList.add('show'); setTimeout(function () { el.classList.remove('show'); }, 3200); }
function api(p, o) { o = o || {}; o.headers = o.headers || {}; o.headers['Content-Type'] = 'application/json'; return fetch(p, o).then(function (r) { return r.json(); }); }
function openModal(h) { document.getElementById('modalBox').innerHTML = h; document.getElementById('modalBack').classList.add('open'); }
function closeModal() { document.getElementById('modalBack').classList.remove('open'); }
var confirmCb = null;
function confirmModal(msg, yesLabel, cb) {
  confirmCb = cb;
  openModal('<h2>Xác nhận</h2><p>' + esc(msg) + '</p><div style="margin-top:14px;text-align:right"><button class="btn secondary" onclick="closeModal()">Hủy</button> <button class="btn danger" id="confirmYesBtn">' + esc(yesLabel || 'Đồng ý') + '</button></div>');
  document.getElementById('confirmYesBtn').onclick = function () { closeModal(); var f = confirmCb; confirmCb = null; if (f) f(); };
}
function labelOf(m, v) { return (m && m[v]) ? m[v] : v; }
document.getElementById('modalBack').addEventListener('click', function (e) { if (e.target === this) closeModal(); });
function showPanel(name) {
  document.querySelectorAll('#sideNav button').forEach(function (b) { b.classList.toggle('active', b.dataset.panel === name); });
  ['dashboard', 'categories', 'articles', 'pricing', 'popup', 'users', 'payments', 'apikeys', 'settings'].forEach(function (p) {
    document.getElementById('panel-' + p).hidden = p !== name;
  });
  if (name === 'dashboard') loadDashboard();
  if (name === 'categories') loadCategories();
  if (name === 'articles') loadArticles();
  if (name === 'pricing') loadPricing();
  if (name === 'popup') loadPopup();
  if (name === 'users') loadUsers();
  if (name === 'payments') { loadOrders(); loadSepay(); }
  if (name === 'apikeys') loadApiKeys();
  if (name === 'settings') loadSettingsForm();
}
function doSetup() {
  var email = document.getElementById('setupEmail').value.trim();
  var pass = document.getElementById('setupPass').value;
  api('/api/admin/setup', { method: 'POST', body: JSON.stringify({ email: email, password: pass, display_name: 'Quản trị' }) }).then(function (d) {
    if (!d.ok) { toast(d.error || 'Không tạo được.'); return; }
    toast('Đã tạo tài khoản quản trị. Hãy đăng nhập.');
    document.getElementById('setupBox').hidden = true;
    document.getElementById('loginBox').hidden = false;
  });
}
function doLogin() {
  var email = document.getElementById('loginEmail').value.trim();
  var pass = document.getElementById('loginPass').value;
  api('/api/admin/login', { method: 'POST', body: JSON.stringify({ email: email, password: pass }) }).then(function (d) {
    if (!d.ok) { document.getElementById('loginErr').textContent = d.error || 'Lỗi đăng nhập.'; return; }
    enterApp(d.user);
  });
}
function doLogout() { api('/api/admin/logout', { method: 'POST' }).then(function () { location.reload(); }); }
function enterApp(user) {
  document.getElementById('loginView').hidden = true;
  document.getElementById('appView').hidden = false;
  document.getElementById('adminWho').textContent = user ? user.email : '';
  loadSettings().then(function () { loadDashboard(); });
}
function loadSettings() {
  return api('/api/admin/settings').then(function (d) { if (d.ok) { S.settings = d.settings; var m = document.getElementById('recMax'); if (m) m.textContent = d.settings.recommended_count || '3'; } });
}
function loadDashboard() {
  api('/api/admin/stats').then(function (d) {
    if (!d.ok) return;
    var s = d.stats;
    document.getElementById('statGrid').innerHTML =
      '<div class="stat"><div class="n">' + s.readers + '</div><div class="l">Độc giả</div></div>'
      + '<div class="stat"><div class="n">' + s.published + ' / ' + s.articles + '</div><div class="l">Bài đã đăng / tổng</div></div>'
      + '<div class="stat"><div class="n">' + vnd(s.revenue_total) + '</div><div class="l">Doanh thu đã thu</div></div>'
      + '<div class="stat"><div class="n">' + s.entitlements_active + '</div><div class="l">Quyền đọc đang hiệu lực</div></div>';
    var h = '';
    (s.top_articles || []).forEach(function (a) { h += '<p><b>' + esc(a.title) + '</b> — ' + a.view_count + ' lượt xem</p>'; });
    document.getElementById('topArticles').innerHTML = h || '<p>Chưa có dữ liệu.</p>';
  });
  api('/api/admin/entitlements?filter=expiring').then(function (d) {
    var h = '';
    (d.items || []).forEach(function (e) {
      h += '<p><b>' + esc(e.email) + '</b> — ' + esc(e.scope) + ' ' + esc(e.scope_id) + ' · hết hạn ' + new Date(e.expires_at).toLocaleString('vi-VN') + '</p>';
    });
    document.getElementById('expiringBox').innerHTML = h || '<p>Không có quyền đọc nào sắp hết hạn trong 3 ngày tới.</p>';
  });
}
function loadCategories() {
  api('/api/admin/categories').then(function (d) {
    if (!d.ok) return;
    S.categories = d.items;
    var h = '<table><tr><th>Tên VI</th><th>Tên EN</th><th>Slug</th><th>Thứ tự</th><th>Hiển thị</th><th></th></tr>';
    d.items.forEach(function (c) {
      h += '<tr><td><input value="' + esc(c.name_vi) + '" data-f="name_vi" data-id="' + c.id + '" style="width:130px"></td>'
        + '<td><input value="' + esc(c.name_en) + '" data-f="name_en" data-id="' + c.id + '" style="width:130px"></td>'
        + '<td class="mono">' + esc(c.slug) + '</td>'
        + '<td><input type="number" value="' + c.sort_order + '" data-f="sort_order" data-id="' + c.id + '" style="width:60px"></td>'
        + '<td><input type="checkbox" ' + (c.is_visible ? 'checked' : '') + ' data-f="is_visible" data-id="' + c.id + '"></td>'
        + '<td><button class="btn secondary small" onclick="saveCategory(\\'' + c.id + '\\')">Lưu</button> <button class="btn danger small" onclick="deleteCategory(\\'' + c.id + '\\')">Xóa</button></td></tr>';
    });
    h += '</table>';
    document.getElementById('catTable').innerHTML = h;
    var nav = '<b>Tất cả</b>';
    d.items.filter(function (c) { return c.is_visible; }).forEach(function (c) { nav += ' · ' + esc(c.name_vi); });
    document.getElementById('navPreview').innerHTML = nav;
    var sel = document.getElementById('fCat');
    sel.innerHTML = d.items.map(function (c) { return '<option value="' + c.id + '">' + esc(c.name_vi) + '</option>'; }).join('');
  });
}
function collectCatRow(id) {
  var out = {};
  document.querySelectorAll('[data-id="' + id + '"]').forEach(function (el) {
    if (el.dataset.f === 'is_visible') out.is_visible = el.checked;
    else if (el.dataset.f === 'sort_order') out.sort_order = parseInt(el.value, 10);
    else out[el.dataset.f] = el.value;
  });
  return out;
}
function saveCategory(id) {
  api('/api/admin/categories/' + id, { method: 'PUT', body: JSON.stringify(collectCatRow(id)) }).then(function (d) {
    if (!d.ok) { toast(d.error || 'Lưu không thành công.'); return; }
    toast('Đã lưu mục.'); loadCategories();
  });
}
function deleteCategory(id) {
  confirmModal('Xóa mục này? Bài viết trong mục sẽ chặn việc xóa.', 'Xóa', function () {
    api('/api/admin/categories/' + id, { method: 'DELETE' }).then(function (d) {
      if (!d.ok) { toast(d.error || 'Không xóa được.'); return; }
      toast('Đã xóa mục.'); loadCategories();
    });
  });
}
function createCategory() {
  var body = { slug: document.getElementById('newCatSlug').value.trim(), name_vi: document.getElementById('newCatVi').value.trim(), name_en: document.getElementById('newCatEn').value.trim(), sort_order: document.getElementById('newCatOrder').value, is_visible: true };
  api('/api/admin/categories', { method: 'POST', body: JSON.stringify(body) }).then(function (d) {
    if (!d.ok) { toast(d.error || 'Thêm không thành công.'); return; }
    toast('Đã thêm mục.'); loadCategories();
  });
}
function loadArticles() {
  api('/api/admin/articles?lang=vi').then(function (d) {
    if (!d.ok) return;
    S.articles = d.items;
    var h = '<table class="articles"><tr><th>Tiêu đề</th><th>Mục</th><th>Cờ</th><th>Trạng thái</th><th></th></tr>';
    d.items.forEach(function (a) {
      var flags = [];
      if (a.is_featured) flags.push('Nổi bật');
      if (a.is_hot) flags.push('Hot');
      if (a.is_recommended) flags.push('Đề cử');
      h += '<tr><td>' + esc(a.title) + '<br><span style="color:var(--muted)">' + esc(a.slug) + '</span></td><td>' + esc(a.category_name || a.category_slug) + '</td><td>' + flags.join(', ') + '</td><td>' + esc(labelOf({ published: 'Đã xuất bản', draft: 'Nháp', archived: 'Đã lưu trữ' }, a.status)) + '</td>'
        + '<td><button class="btn secondary small" onclick="toggleFlag(\\'' + a.id + '\\', \\'is_recommended\\', ' + (a.is_recommended ? 'false' : 'true') + ')">' + (a.is_recommended ? 'Bỏ đề cử' : 'Đề cử') + '</button> '
        + '<button class="btn secondary small" onclick="toggleFlag(\\'' + a.id + '\\', \\'is_featured\\', ' + (a.is_featured ? 'false' : 'true') + ')">' + (a.is_featured ? 'Bỏ nổi bật' : 'Nổi bật') + '</button> '
        + '<button class="btn danger small" onclick="deleteArticle(\\'' + a.id + '\\')">Xóa</button></td></tr>';
    });
    h += '</table>';
    document.getElementById('articleTable').innerHTML = h;
  });
}
function toggleFlag(id, flag, val) {
  var body = {}; body[flag] = val;
  api('/api/admin/articles/' + id, { method: 'PUT', body: JSON.stringify(body) }).then(function (d) {
    if (!d.ok) { toast(d.error || 'Không cập nhật được.'); return; }
    toast('Đã cập nhật.'); loadArticles();
  });
}
function deleteArticle(id) {
  confirmModal('Xóa bài viết này?', 'Xóa', function () {
    api('/api/admin/articles/' + id, { method: 'DELETE' }).then(function (d) { if (d.ok) { toast('Đã xóa.'); loadArticles(); } });
  });
}
function openArticleForm() { document.getElementById('articleFormPanel').hidden = false; window.scrollTo({ top: document.getElementById('articleFormPanel').offsetTop - 80 }); }
function closeArticleForm() { document.getElementById('articleFormPanel').hidden = true; }
function saveArticle() {
  var body = {
    slug: document.getElementById('fSlug').value.trim(),
    category_id: document.getElementById('fCat').value,
    title_vi: document.getElementById('fTitleVi').value.trim(),
    excerpt_vi: document.getElementById('fExcerptVi').value.trim(),
    content_vi: document.getElementById('fContentVi').value.trim(),
    title_en: document.getElementById('fTitleEn').value.trim(),
    content_en: document.getElementById('fContentEn').value.trim(),
    author: document.getElementById('fAuthor').value.trim(),
    price_type: document.getElementById('fPriceType').value,
    source_name: document.getElementById('fSourceName').value.trim(),
    source_url: document.getElementById('fSourceUrl').value.trim(),
    is_featured: document.getElementById('fFeatured').checked,
    is_hot: document.getElementById('fHot').checked,
    is_recommended: document.getElementById('fRecommended').checked,
    is_breaking: document.getElementById('fBreaking').checked,
    status: 'published'
  };
  api('/api/admin/articles', { method: 'POST', body: JSON.stringify(body) }).then(function (d) {
    if (!d.ok) { toast(d.error || 'Lưu không thành công.'); return; }
    toast('Đã đăng bài.'); closeArticleForm(); loadArticles();
  });
}
function priceField(key, label) {
  return '<div class="field"><label>' + label + '</label><input type="number" id="set-' + key + '" value="' + esc(S.settings[key] || '') + '"></div>';
}
function loadPricing() {
  var s = S.settings;
  document.getElementById('priceForm').innerHTML =
    '<h3>Giá (VNĐ)</h3><div class="grid2">'
    + priceField('price_article_regular', 'Bài lẻ thường')
    + priceField('price_article_indepth', 'Bài lẻ chuyên sâu')
    + priceField('price_category_month', '1 danh mục / tháng')
    + priceField('price_site_month', 'Toàn trang / tháng')
    + priceField('price_site_quarter', 'Toàn trang / quý')
    + priceField('price_site_year', 'Toàn trang / năm')
    + priceField('price_daypass', 'Vé ngày 24 giờ')
    + priceField('wallet_min_topup', 'Nạp ví tối thiểu') + '</div>'
    + '<h3>Thời hạn đọc</h3><div class="grid2">'
    + priceField('duration_article_days', 'Bài lẻ (ngày)')
    + priceField('duration_category_days', 'Danh mục (ngày)')
    + priceField('duration_site_month_days', 'Toàn trang tháng (ngày)')
    + priceField('duration_site_quarter_days', 'Toàn trang quý (ngày)')
    + priceField('duration_site_year_days', 'Toàn trang năm (ngày)')
    + priceField('duration_daypass_hours', 'Vé ngày (giờ)')
    + priceField('free_articles_per_month', 'Bài miễn phí / tháng')
    + priceField('free_preview_percent', 'Xem trước miễn phí (%)') + '</div>';
}
function collectSettings(keys) {
  var out = {};
  keys.forEach(function (k) { var el = document.getElementById('set-' + k); if (el) out[k] = el.value; });
  return out;
}
function savePricing() {
  var keys = ['price_article_regular', 'price_article_indepth', 'price_category_month', 'price_site_month', 'price_site_quarter', 'price_site_year', 'price_daypass', 'wallet_min_topup', 'duration_article_days', 'duration_category_days', 'duration_site_month_days', 'duration_site_quarter_days', 'duration_site_year_days', 'duration_daypass_hours', 'free_articles_per_month', 'free_preview_percent'];
  api('/api/admin/settings', { method: 'PUT', body: JSON.stringify({ settings: collectSettings(keys) }) }).then(function (d) {
    if (!d.ok) { toast(d.error || 'Lưu không thành công.'); return; }
    toast('Đã lưu giá & thời hạn.'); loadSettings();
  });
}
function flagField(key, label) {
  return '<label style="display:block;margin:8px 0"><input type="checkbox" id="set-' + key + '" ' + (S.settings[key] === '1' ? 'checked' : '') + '> ' + label + '</label>';
}
function loadPopup() {
  document.getElementById('popupForm').innerHTML =
    flagField('popup_enabled', 'Bật bảng thông báo trước khi mua')
    + flagField('popup_show_price', 'Hiện giá')
    + flagField('popup_show_days', 'Hiện số ngày đọc')
    + flagField('popup_show_expiry', 'Hiện ngày hết hạn cụ thể')
    + flagField('popup_show_warning', 'Hiện cảnh báo hết hạn sẽ tự khóa lại');
}
function savePopup() {
  var out = {};
  ['popup_enabled', 'popup_show_price', 'popup_show_days', 'popup_show_expiry', 'popup_show_warning'].forEach(function (k) {
    var el = document.getElementById('set-' + k); if (el) out[k] = el.checked ? '1' : '0';
  });
  api('/api/admin/settings', { method: 'PUT', body: JSON.stringify({ settings: out }) }).then(function (d) {
    if (!d.ok) { toast(d.error || 'Lưu không thành công.'); return; }
    toast('Đã lưu cài đặt bảng thông báo.'); loadSettings();
  });
}
function previewPopup() {
  var s = S.settings;
  var days = parseInt(s.duration_article_days || '30', 10);
  var start = new Date();
  var end = new Date(start.getTime() + days * 86400000);
  openModal('<h2>Xem thử bảng thông báo</h2><p>Đây đúng là bảng độc giả sẽ thấy trước khi mua 1 bài viết.</p>'
    + '<div class="notice"><p><b>Giá:</b> ' + vnd(s.price_article_regular) + '</p><p><b>Thời hạn đọc:</b> ' + days + ' ngày</p><p><b>Bắt đầu:</b> ' + start.toLocaleString('vi-VN') + '</p><p><b>Hết hạn:</b> ' + end.toLocaleString('vi-VN') + '</p>'
    + '<p class="warn">Hết thời hạn, bài viết sẽ tự khóa lại với tài khoản của bạn.</p></div>'
    + '<div style="margin-top:14px;text-align:right"><button class="btn secondary" onclick="closeModal()">Đóng</button></div>');
}
function loadUsers() {
  api('/api/admin/users').then(function (d) {
    if (!d.ok) return;
    var h = '<table><tr><th>Email</th><th>Tên</th><th>Vai trò</th><th>Ví</th><th>Trạng thái</th><th></th></tr>';
    d.items.forEach(function (u) {
      h += '<tr><td>' + esc(u.email) + '</td><td>' + esc(u.display_name) + '</td><td>' + esc(labelOf({ admin: 'Quản trị', reader: 'Độc giả' }, u.role)) + '</td><td>' + vnd(u.wallet_balance) + '</td><td>' + (u.status === 'locked' ? '<span class="badge red">Đã khóa</span>' : '<span class="badge green">Hoạt động</span>') + '</td><td>'
        + (u.role === 'reader' ? (u.status === 'locked' ? '<button class="btn secondary small" onclick="setUserLock(\\'' + u.id + '\\', \\'unlock\\')">Mở khóa</button>' : '<button class="btn danger small" onclick="setUserLock(\\'' + u.id + '\\', \\'lock\\')">Khóa</button>') : '')
        + '</td></tr>';
    });
    h += '</table>';
    document.getElementById('userTable').innerHTML = h;
  });
}
function setUserLock(id, action) {
  api('/api/admin/users/' + id + '/' + action, { method: 'POST' }).then(function (d) {
    if (!d.ok) { toast(d.error || 'Không cập nhật được.'); return; }
    toast(action === 'lock' ? 'Đã khóa tài khoản.' : 'Đã mở khóa tài khoản.'); loadUsers();
  });
}
function loadOrders() {
  api('/api/admin/orders').then(function (d) {
    if (!d.ok) return;
    var h = '<table><tr><th>Đơn</th><th>Người mua</th><th>Loại</th><th>Số tiền</th><th>Cổng</th><th>Mã TT</th><th>Trạng thái</th><th>Ngày</th><th></th></tr>';
    (d.items || []).forEach(function (o) {
      h += '<tr><td class="mono">' + esc(o.id) + '</td><td>' + esc(o.email) + '</td><td>' + esc(labelOf({ article: 'Mua bài viết', wallet_topup: 'Nạp ví', category: 'Mở danh mục', site: 'Gói toàn trang', daypass: 'Vé ngày' }, o.type)) + '</td><td>' + vnd(o.amount) + '</td><td>' + esc(labelOf({ wallet: 'Ví', sepay: 'SePay', momo: 'MoMo', zalopay: 'ZaloPay', vnpay: 'VNPay', stub: 'Giả lập' }, o.payment_provider)) + '</td><td class="mono">' + esc(o.payment_code || '—') + '</td><td>' + esc(labelOf({ paid: 'Đã thanh toán', pending: 'Chờ thanh toán', failed: 'Thất bại', refunded: 'Đã hoàn tiền' }, o.status)) + '</td><td>' + new Date(o.created_at).toLocaleString('vi-VN') + '</td><td>'
        + (o.payment_provider === 'sepay' && o.status === 'pending' ? '<button class="btn secondary small" onclick="confirmSepayOrder(\\'' + o.id + '\\')">Đã nhận tiền</button>' : '')
        + '</td></tr>';
    });
    h += '</table>';
    document.getElementById('orderTable').innerHTML = h || '<p>Chưa có đơn hàng.</p>';
  });
}
function confirmSepayOrder(id) {
  confirmModal('Đã nhận được tiền chuyển khoản SePay cho đơn này? Đơn sẽ được mở khóa ngay.', 'Đã nhận tiền', function () {
    api('/api/admin/orders/' + id + '/confirm-paid', { method: 'POST' }).then(function (d) {
      if (!d.ok) { toast(d.error || 'Xác nhận không thành công.'); return; }
      toast('Đã xác nhận thanh toán, đơn đã mở khóa.'); loadOrders();
    });
  });
}
function sepaySecretRow(key, label) {
  var v = S.settings[key] || '';
  var masked = v ? 'Đã lưu: ••••••••' + (v.length > 4 && v !== '••••••••' ? v.slice(-4) : '') : 'Chưa có';
  return '<div class="field"><label>' + label + '</label><input type="password" id="set-' + key + '" placeholder="Nhập khóa mới (để trống = giữ nguyên)" autocomplete="off"><div class="meta">' + masked + '</div></div>';
}
function loadSepay() {
  loadSettings().then(function () {
    var s = S.settings;
    // The webhook lives on the customer worker; this URL stays valid even
    // after a custom domain is attached to the reader site.
    document.getElementById('sepayWebhookUrl').textContent = 'Webhook URL (dán vào my.sepay.vn → Webhooks): https://shop-trick-new.synqpe.workers.dev/api/webhooks/sepay';
    document.getElementById('sepayForm').innerHTML =
      '<label style="display:block;margin:8px 0"><input type="checkbox" id="set-sepay_enabled" ' + (s.sepay_enabled === '1' ? 'checked' : '') + '> Bật cổng SePay</label>'
      + '<div class="grid2"><div class="field"><label>Số tài khoản nhận tiền</label><input id="set-sepay_bank_account" value="' + esc(s.sepay_bank_account || '') + '" placeholder="VD: 1017588888"></div>'
      + '<div class="field"><label>Ngân hàng (VD: Vietcombank, VCB, 970436)</label><input id="set-sepay_bank" value="' + esc(s.sepay_bank || '') + '"></div>'
      + '<div class="field"><label>Tên chủ tài khoản (hiện trên mã QR)</label><input id="set-sepay_account_holder" value="' + esc(s.sepay_account_holder || '') + '"></div>'
      + '<div class="field"><label>Tiền tố mã thanh toán (2–6 ký tự, VD: STN)</label><input id="set-sepay_payment_prefix" value="' + esc(s.sepay_payment_prefix || 'STN') + '"></div></div>'
      + '<div class="grid2">' + sepaySecretRow('sepay_webhook_secret', 'Webhook secret (HMAC-SHA256 — tạo trong my.sepay.vn)') + sepaySecretRow('sepay_webhook_api_key', 'Webhook API key (nếu dùng xác thực API Key)') + '</div>'
      + '<p class="meta">Trên my.sepay.vn tạo webhook: sự kiện <b>Có tiền vào</b>, URL ở trên, tài khoản đúng số tài khoản nhận tiền, bộ lọc tiền tố đúng tiền tố mã thanh toán, xác thực <b>HMAC-SHA256</b> (dán secret vào đây) hoặc <b>API Key</b> (dán key vào đây), định dạng dữ liệu <b>JSON</b>. Dùng nút <b>Gửi thử</b> trên SePay để kiểm tra webhook đã tới web chưa — lần gửi thử sẽ hiện trong nhật ký bên dưới. Lưu ý: webhook SePay không hỗ trợ tài khoản chỉ dùng QR tĩnh NAPAS.</p>';
    api('/api/admin/sepay-webhooks').then(function (d) {
      var h = '<h3>Nhật ký webhook SePay (20 lần gần nhất)</h3>';
      if (d.ok && (d.items || []).length) {
        h += '<table><tr><th>Mã giao dịch</th><th>Thời gian</th><th>Đơn</th><th>Trạng thái</th><th>Ghi chú</th></tr>';
        d.items.forEach(function (w) { h += '<tr><td class="mono">' + esc(w.id) + '</td><td>' + esc(w.received_at) + '</td><td class="mono">' + esc(w.matched_order_id || '—') + '</td><td>' + esc(w.status) + '</td><td>' + esc(w.note || '') + '</td></tr>'; });
        h += '</table>';
      } else h += '<p class="meta">Chưa có webhook nào.</p>';
      document.getElementById('sepayLog').innerHTML = h;
    });
  });
}
function saveSepay() {
  var out = {};
  out.sepay_enabled = document.getElementById('set-sepay_enabled').checked ? '1' : '0';
  ['sepay_bank_account', 'sepay_bank', 'sepay_account_holder', 'sepay_payment_prefix'].forEach(function (k) { var el = document.getElementById('set-' + k); if (el) out[k] = el.value; });
  ['sepay_webhook_secret', 'sepay_webhook_api_key'].forEach(function (k) { var el = document.getElementById('set-' + k); if (el && el.value) out[k] = el.value; });
  api('/api/admin/settings', { method: 'PUT', body: JSON.stringify({ settings: out }) }).then(function (d) {
    if (!d.ok) { toast(d.error || 'Lưu không thành công.'); return; }
    toast('Đã lưu cài đặt SePay. Trang khách nhận cấu hình mới trong tối đa 30 giây.'); loadSettings().then(loadSepay);
  });
}
function loadApiKeys() {
  api('/api/admin/api-keys').then(function (d) {
    if (!d.ok) return;
    var h = '<table><tr><th>Tên</th><th>Tiền tố</th><th>Phạm vi</th><th>IP giới hạn</th><th>Dùng lần cuối</th><th>Trạng thái</th><th></th></tr>';
    (d.items || []).forEach(function (k) {
      var scopes = ''; try { scopes = JSON.parse(k.scopes || '[]').join(', '); } catch (e) { scopes = k.scopes; }
      h += '<tr><td>' + esc(k.name) + '</td><td class="mono">' + esc(k.key_prefix) + '…</td><td>' + esc(scopes) + '</td><td>' + esc(k.ip_allowlist || '—') + '</td><td>' + (k.last_used_at ? new Date(k.last_used_at).toLocaleString('vi-VN') : '—') + '</td><td>' + (k.is_active ? '<span class="badge green">Đang bật</span>' : '<span class="badge red">Đã thu hồi</span>') + '</td><td>'
        + (k.is_active ? '<button class="btn secondary small" onclick="rotateApiKey(\\'' + k.id + '\\')">Xoay</button> <button class="btn danger small" onclick="revokeApiKey(\\'' + k.id + '\\')">Thu hồi</button>' : '')
        + '</td></tr>';
    });
    h += '</table>';
    document.getElementById('apiKeyTable').innerHTML = h || '<p>Chưa có API key nào.</p>';
  });
}
function createApiKey() {
  var body = { name: document.getElementById('newKeyName').value.trim(), scopes: ['admin:full'], ip_allowlist: document.getElementById('newKeyIp').value.trim() };
  api('/api/admin/api-keys', { method: 'POST', body: JSON.stringify(body) }).then(function (d) {
    if (!d.ok) { toast(d.error || 'Tạo không thành công.'); return; }
    document.getElementById('newKeyBox').innerHTML = '<div class="notice"><b>Khóa mới — chỉ hiển thị một lần:</b><p class="mono">' + esc(d.key) + '</p><p class="warn">Hãy sao chép và lưu ngay. Hệ thống không lưu khóa gốc và sẽ không hiện lại.</p></div>';
    loadApiKeys();
  });
}
function revokeApiKey(id) {
  confirmModal('Thu hồi khóa này? Tool / AI đang dùng khóa sẽ mất quyền ngay.', 'Thu hồi', function () {
    api('/api/admin/api-keys/' + id + '/revoke', { method: 'POST' }).then(function (d) { if (d.ok) { toast('Đã thu hồi khóa.'); loadApiKeys(); } });
  });
}
function rotateApiKey(id) {
  confirmModal('Xoay khóa: khóa cũ bị thu hồi ngay và tạo khóa mới.', 'Xoay khóa', function () {
    api('/api/admin/api-keys/' + id + '/rotate', { method: 'POST' }).then(function (d) {
      if (!d.ok) { toast(d.error || 'Xoay không thành công.'); return; }
      document.getElementById('newKeyBox').innerHTML = '<div class="notice"><b>Khóa mới sau khi xoay — chỉ hiển thị một lần:</b><p class="mono">' + esc(d.key) + '</p></div>';
      toast('Đã xoay khóa.'); loadApiKeys();
    });
  });
}
function loadSettingsForm() {
  var s = S.settings;
  document.getElementById('settingsForm').innerHTML =
    '<div class="field"><label>Tên trang (VI)</label><input id="set-site_name_vi" value="' + esc(s.site_name_vi || '') + '"></div>'
    + '<div class="field"><label>Tên trang (EN)</label><input id="set-site_name_en" value="' + esc(s.site_name_en || '') + '"></div>'
    + '<div class="field"><label>Số bài đề cử trên trang chủ</label><input id="set-recommended_count" type="number" value="' + esc(s.recommended_count || '3') + '"></div>';
}
function saveSettings() {
  var out = {};
  ['site_name_vi', 'site_name_en', 'recommended_count'].forEach(function (k) { var el = document.getElementById('set-' + k); if (el) out[k] = el.value; });
  api('/api/admin/settings', { method: 'PUT', body: JSON.stringify({ settings: out }) }).then(function (d) {
    if (!d.ok) { toast(d.error || 'Lưu không thành công.'); return; }
    toast('Đã lưu thiết lập.'); loadSettings();
  });
}
api('/api/admin/setup-status').then(function (d) {
  if (d.ok && d.needs_setup) { document.getElementById('setupBox').hidden = false; }
  // Do not re-show the login card if /api/admin/me already put us in the app
  // (the two requests race; whichever resolves last used to win).
  if (document.getElementById('appView').hidden) document.getElementById('loginView').hidden = false;
});
api('/api/admin/me').then(function (d) {
  if (d.ok && d.user) enterApp(d.user);
  else if (d.ok && d.via === 'api_key') { document.getElementById('loginView').hidden = true; document.getElementById('appView').hidden = false; loadSettings().then(function () { loadDashboard(); }); }
});
`;

// ------------------------------------------------------------------ router
function renderAdminPage() {
  return '<!DOCTYPE html><html lang="vi"><head><meta charset="utf-8">'
    + '<meta name="viewport" content="width=device-width, initial-scale=1">'
    + '<title>Shop Trick New — Quản trị</title>'
    + '<meta name="robots" content="noindex, nofollow">'
    + '<link rel="preconnect" href="https://fonts.googleapis.com">'
    + '<style>' + ADMIN_CSS + '</style></head><body>'
    + ADMIN_BODY
    + '<script>' + ADMIN_JS + '</' + 'script></body></html>';
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    if (url.pathname.startsWith('/api/admin/')) {
      try {
        return await handleAdminApi(env, request, url, ctx);
      } catch (e) {
        console.error('[500]', url.pathname, e && e.stack ? e.stack : e);
        return json({ ok: false, error: 'Lỗi máy chủ. Vui lòng thử lại sau.', code: 'internal_error' }, 500);
      }
    }
    return new Response(renderAdminPage(), { headers: { ...SECURITY_HEADERS, 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' } });
  },
};
