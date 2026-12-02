// ============================================================================
// Shop Trick New — Customer Worker (reader site)
// ONE self-contained Worker: serves the reader HTML (inline) + JSON API.
// Deploy as a Cloudflare Worker with Static Assets pattern: this script IS
// the app (no build step, no npm deps). Bind a D1 database as `DB`.
// Architecture: Workers + D1 (+ R2 for images in production). NOT Pages.
// Paywall is enforced SERVER-SIDE in articleDetail(): the full body is only
// returned when a valid, unexpired entitlement exists. The client never
// receives the full text of a locked article.
// ============================================================================

const COOKIE = 'stn_session';
const SESSION_DAYS = 30;

// ------------------------------------------------------------------ helpers
function uid(prefix) {
  return prefix + '_' + crypto.randomUUID().replace(/-/g, '').slice(0, 20);
}
function nowISO() { return new Date().toISOString(); }
function addMs(iso, ms) { return new Date(new Date(iso).getTime() + ms).toISOString(); }
function monthKey(d) {
  const t = new Date(d);
  return t.getUTCFullYear() + '-' + String(t.getUTCMonth() + 1).padStart(2, '0');
}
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
async function readJson(request) {
  try { return await request.json(); } catch { return {}; }
}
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
  // HttpOnly + Secure + SameSite=Lax. Secure requires HTTPS (Workers are HTTPS).
  return COOKIE + '=' + token + '; Path=/; HttpOnly; Secure; SameSite=Lax; Expires=' + new Date(expiresAt).toUTCString();
}
function clearSessionCookie() {
  return COOKIE + '=; Path=/; HttpOnly; Secure; SameSite=Lax; Expires=Thu, 01 Jan 1970 00:00:00 GMT';
}
function vnd(n) {
  return Number(n || 0).toLocaleString('vi-VN') + 'đ';
}
function fmtDate(iso, lang) {
  try {
    return new Date(iso).toLocaleString(lang === 'en' ? 'en-GB' : 'vi-VN', {
      day: '2-digit', month: '2-digit', year: 'numeric', hour: '2-digit', minute: '2-digit',
    });
  } catch { return iso; }
}
function daysRemaining(expiresAt) {
  const ms = new Date(expiresAt).getTime() - Date.now();
  if (ms <= 0) return 0;
  return Math.ceil(ms / 86400000);
}

// ------------------------------------------------------------------ settings
// Settings change rarely; cache them briefly per isolate so the hot list
// endpoints do not pay a D1 round trip for the settings table on every call.
// Admin edits take at most 30s to show on the customer site.
let settingsCache = { at: 0, data: null };
async function getSettings(env) {
  if (settingsCache.data && Date.now() - settingsCache.at < 30000) return settingsCache.data;
  const rows = await env.DB.prepare('SELECT key, value FROM settings').all();
  const s = {};
  for (const r of (rows.results || [])) s[r.key] = r.value;
  const num = (k, d) => { const v = parseInt(s[k], 10); return Number.isFinite(v) ? v : d; };
  const out = {
    siteNameVi: s.site_name_vi || 'Shop Trick New',
    siteNameEn: s.site_name_en || 'Shop Trick New',
    priceArticleRegular: num('price_article_regular', 5000),
    priceArticleIndepth: num('price_article_indepth', 10000),
    priceCategoryMonth: num('price_category_month', 49000),
    priceSiteMonth: num('price_site_month', 99000),
    priceSiteQuarter: num('price_site_quarter', 249000),
    priceSiteYear: num('price_site_year', 790000),
    priceDaypass: num('price_daypass', 19000),
    durationArticleDays: num('duration_article_days', 30),
    durationCategoryDays: num('duration_category_days', 30),
    durationSiteMonthDays: num('duration_site_month_days', 30),
    durationSiteQuarterDays: num('duration_site_quarter_days', 90),
    durationSiteYearDays: num('duration_site_year_days', 365),
    durationDaypassHours: num('duration_daypass_hours', 24),
    freeArticlesPerMonth: num('free_articles_per_month', 3),
    freePreviewPercent: num('free_preview_percent', 20),
    popupEnabled: s.popup_enabled !== '0',
    popupShowPrice: s.popup_show_price !== '0',
    popupShowDays: s.popup_show_days !== '0',
    popupShowExpiry: s.popup_show_expiry !== '0',
    popupShowWarning: s.popup_show_warning !== '0',
    walletMinTopup: num('wallet_min_topup', 20000),
    recommendedCount: num('recommended_count', 3),
    // SePay (real VietQR gateway). Secrets are NOT in this object — the
    // webhook handler reads them straight from D1. Bank account + bank are
    // public by design: they are printed on the payment QR.
    sepayEnabled: s.sepay_enabled === '1',
    sepayBankAccount: (s.sepay_bank_account || '').trim(),
    sepayBank: (s.sepay_bank || '').trim(),
    sepayAccountHolder: (s.sepay_account_holder || '').trim(),
    sepayPaymentPrefix: ((s.sepay_payment_prefix || 'STN').toUpperCase().replace(/[^A-Z0-9]/g, '') || 'STN'),
    sepayConfigured: s.sepay_enabled === '1' && !!(s.sepay_bank_account || '').trim() && !!(s.sepay_bank || '').trim(),
  };
  settingsCache = { at: Date.now(), data: out };
  return out;
}
function publicSettings(s) {
  return {
    siteNameVi: s.siteNameVi, siteNameEn: s.siteNameEn,
    priceArticleRegular: s.priceArticleRegular, priceArticleIndepth: s.priceArticleIndepth,
    priceCategoryMonth: s.priceCategoryMonth, priceSiteMonth: s.priceSiteMonth,
    priceSiteQuarter: s.priceSiteQuarter, priceSiteYear: s.priceSiteYear,
    priceDaypass: s.priceDaypass, durationArticleDays: s.durationArticleDays,
    durationCategoryDays: s.durationCategoryDays, durationSiteMonthDays: s.durationSiteMonthDays,
    durationSiteQuarterDays: s.durationSiteQuarterDays, durationSiteYearDays: s.durationSiteYearDays,
    durationDaypassHours: s.durationDaypassHours, freeArticlesPerMonth: s.freeArticlesPerMonth,
    freePreviewPercent: s.freePreviewPercent, popupEnabled: s.popupEnabled,
    popupShowPrice: s.popupShowPrice, popupShowDays: s.popupShowDays,
    popupShowExpiry: s.popupShowExpiry, popupShowWarning: s.popupShowWarning,
    walletMinTopup: s.walletMinTopup, recommendedCount: s.recommendedCount,
    sepayConfigured: s.sepayConfigured, sepayBank: s.sepayBank,
    sepayBankAccount: s.sepayBankAccount, sepayAccountHolder: s.sepayAccountHolder,
  };
}

// ------------------------------------------------------------------ auth
async function getSessionUser(env, request) {
  const token = parseCookies(request)[COOKIE];
  if (!token) return null;
  const tokenHash = await sha256Hex(token);
  const row = await env.DB.prepare(
    'SELECT s.expires_at AS exp, u.* FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ?'
  ).bind(tokenHash).first();
  if (!row) return null;
  if (new Date(row.exp).getTime() <= Date.now()) {
    await env.DB.prepare('DELETE FROM sessions WHERE token_hash = ?').bind(tokenHash).run().catch(() => {});
    return null;
  }
  if (row.status === 'locked') return null;
  return row;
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
function publicUser(u) {
  if (!u) return null;
  return {
    id: u.id, email: u.email, display_name: u.display_name, role: u.role,
    wallet_balance: u.wallet_balance, free_articles_used: u.free_articles_used,
    free_articles_month: u.free_articles_month, created_at: u.created_at,
  };
}
async function requireUser(env, request) {
  const user = await getSessionUser(env, request);
  if (!user) return { error: bad('Bạn cần đăng nhập.', 401) };
  return { user };
}

// ------------------------------------------------------------------ paywall
// Server-side entitlement check. Expired rows never unlock (auto-lock).
async function findValidEntitlement(env, userId, article) {
  const now = nowISO();
  const rows = await env.DB.prepare(
    "SELECT * FROM entitlements WHERE user_id = ? AND expires_at > ? ORDER BY expires_at DESC"
  ).bind(userId, now).all();
  for (const e of (rows.results || [])) {
    if (e.scope === 'site' || e.scope === 'daypass') return e;
    if (e.scope === 'category' && e.scope_id === article.category_id) return e;
    if (e.scope === 'article' && e.scope_id === article.id) return e;
  }
  return null;
}
async function hasValidEntitlement(env, userId, scopes) {
  const rows = await env.DB.prepare(
    "SELECT * FROM entitlements WHERE user_id = ? AND expires_at > ? ORDER BY expires_at DESC"
  ).bind(userId, nowISO()).all();
  for (const e of (rows.results || [])) if (scopes.includes(e.scope)) return e;
  return null;
}
function excerptOf(content, percent) {
  const p = Math.max(5, Math.min(50, percent || 20));
  const cut = Math.floor(content.length * (p / 100));
  let text = content.slice(0, cut);
  const lastSpace = text.lastIndexOf(' ');
  if (lastSpace > 40) text = text.slice(0, lastSpace);
  return text + '…';
}
function unlockOffer(article, settings, lang) {
  // Price + duration + expiry preview for the pre-purchase notice popup.
  const now = new Date();
  const mk = (scope, scopeId, labelVi, labelEn, price, days, hours) => {
    const ms = hours ? hours * 3600000 : days * 86400000;
    const expiry = new Date(now.getTime() + ms);
    return {
      scope, scope_id: scopeId, label: lang === 'en' ? labelEn : labelVi,
      price, days: days || null, hours: hours || null,
      starts_at: now.toISOString(), expires_at: expiry.toISOString(),
    };
  };
  const articlePrice = article.price_type === 'indepth' ? settings.priceArticleIndepth : settings.priceArticleRegular;
  return [
    mk('article', article.id, 'Mở 1 bài viết này', 'Unlock this article', articlePrice, settings.durationArticleDays, 0),
    mk('category', article.category_id, 'Mở cả danh mục', 'Unlock this category', settings.priceCategoryMonth, settings.durationCategoryDays, 0),
    mk('daypass', 'daypass', 'Vé ngày toàn trang', 'Day pass — whole site', settings.priceDaypass, 0, settings.durationDaypassHours),
    mk('site', 'site', 'Gói tháng toàn trang', 'Monthly — whole site', settings.priceSiteMonth, settings.durationSiteMonthDays, 0),
  ];
}
// ------------------------------------------------------------------ SePay
// Real VietQR gateway (docs.sepay.vn): the reader scans a QR generated by
// qr.sepay.vn (acc/bank/amount/des=payment code); SePay watches the bank
// account and POSTs a webhook when the money arrives; we verify it and
// fulfill the order. No hosted checkout, no SePay API call at order time.
function sepayQrUrl(settings, amount, code) {
  const q = new URLSearchParams({
    acc: settings.sepayBankAccount, bank: settings.sepayBank,
    amount: String(amount), des: code, template: 'compact', showinfo: 'true',
  });
  if (settings.sepayAccountHolder) q.set('holder', settings.sepayAccountHolder);
  q.set('store', 'Shop Trick New');
  return 'https://qr.sepay.vn/img?' + q.toString();
}
async function genPaymentCode(env, prefix) {
  const now = new Date();
  const yymmdd = String(now.getUTCFullYear()).slice(2) + String(now.getUTCMonth() + 1).padStart(2, '0') + String(now.getUTCDate()).padStart(2, '0');
  for (let i = 0; i < 5; i++) {
    const rnd = String(Math.floor(Math.random() * 10000)).padStart(4, '0');
    const code = prefix + yymmdd + rnd;
    const taken = await env.DB.prepare('SELECT id FROM orders WHERE payment_code = ?').bind(code).first();
    if (!taken) return code;
  }
  return prefix + yymmdd + String(Date.now() % 100000).padStart(5, '0');
}
// Idempotent fulfillment of a PAID order (SePay webhook or admin manual
// confirm). Only the first caller wins: the conditional UPDATE flips the
// order pending -> paid; a retry finds status != pending and does nothing.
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
  // Unlock order: duration from settings. For a whole-site plan the plan is
  // inferred from the amount (month / quarter / year prices are distinct);
  // an unknown amount falls back to the monthly duration.
  let ms = 0;
  if (order.type === 'article') ms = num(settings.durationArticleDays, 30) * 86400000;
  else if (order.type === 'category') ms = num(settings.durationCategoryDays, 30) * 86400000;
  else if (order.type === 'daypass') ms = num(settings.durationDaypassHours, 24) * 3600000;
  else if (order.type === 'site') {
    if (order.amount === num(settings.priceSiteQuarter, 249000)) ms = num(settings.durationSiteQuarterDays, 90) * 86400000;
    else if (order.amount === num(settings.priceSiteYear, 790000)) ms = num(settings.durationSiteYearDays, 365) * 86400000;
    else ms = num(settings.durationSiteMonthDays, 30) * 86400000;
  }
  const entId = uid('ent');
  const expiresAt = new Date(Date.now() + ms).toISOString();
  await env.DB.prepare(
    'INSERT INTO entitlements (id, user_id, scope, scope_id, price_paid, payment_method, starts_at, expires_at, order_id, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)'
  ).bind(entId, order.user_id, order.type, order.scope_id, order.amount, 'sepay', now, expiresAt, order.id, now).run();
  return { ok: true, entitlement: { id: entId, scope: order.type, scope_id: order.scope_id, price_paid: order.amount, starts_at: now, expires_at: expiresAt } };
}
function timingSafeEqualStr(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}
async function hmacSha256Hex(secret, message) {
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const sig = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(message));
  return bytesToHex(new Uint8Array(sig));
}
// SePay webhook: POST /api/webhooks/sepay (public; SePay calls it, not the
// reader). Auth is the SePay webhook secret / API key, NOT the session.
// Well-formed but unmatched webhooks still return 200 {success:true} so
// SePay does not retry a payment that is not ours; mismatches are logged
// in sepay_webhooks for the admin to review and confirm manually.
async function handleSepayWebhook(env, request, settings) {
  const raw = await request.text();
  let p = null;
  try { p = JSON.parse(raw); } catch { return json({ success: false, error: 'bad json' }, 400); }
  if (!p || typeof p !== 'object') return json({ success: false, error: 'bad json' }, 400);
  // Secrets are read straight from D1 (never the cached settings object).
  const srows = await env.DB.prepare("SELECT key, value FROM settings WHERE key IN ('sepay_enabled', 'sepay_bank_account', 'sepay_webhook_secret', 'sepay_webhook_api_key', 'sepay_payment_prefix')").all();
  const sec = {};
  for (const r of (srows.results || [])) sec[r.key] = r.value;
  const enabled = sec.sepay_enabled === '1';
  const secret = sec.sepay_webhook_secret || '';
  const apiKey = sec.sepay_webhook_api_key || '';
  const bankAccount = (sec.sepay_bank_account || '').trim();
  const prefix = ((sec.sepay_payment_prefix || 'STN').toUpperCase().replace(/[^A-Z0-9]/g, '') || 'STN');
  if (!enabled || (!secret && !apiKey)) return json({ success: false, error: 'sepay not configured' }, 401);
  // --- auth: API Key header OR HMAC-SHA256 signature ---
  let authed = false;
  const authH = request.headers.get('Authorization') || '';
  if (apiKey && authH === 'Apikey ' + apiKey) authed = true;
  if (!authed && secret) {
    const sig = request.headers.get('X-SePay-Signature') || '';
    const ts = request.headers.get('X-SePay-Timestamp') || '';
    const tsNum = parseInt(ts, 10);
    if (sig.startsWith('sha256=') && Number.isFinite(tsNum) && Math.abs(Date.now() / 1000 - tsNum) <= 300) {
      const expect = await hmacSha256Hex(secret, ts + '.' + raw);
      if (timingSafeEqualStr(sig.slice(7), expect)) authed = true;
    }
  }
  if (!authed) return json({ success: false, error: 'unauthorized' }, 401);
  const txId = Number.isInteger(p.id) ? p.id : parseInt(p.id, 10);
  if (!Number.isFinite(txId)) return json({ success: false, error: 'missing transaction id' }, 400);
  // Dedupe: SePay retries a webhook up to 7 times — same id = already seen.
  const seen = await env.DB.prepare('INSERT OR IGNORE INTO sepay_webhooks (id, received_at, payload, matched_order_id, status, note) VALUES (?, ?, ?, ?, ?, ?)').bind(txId, nowISO(), raw.slice(0, 4000), '', 'received', '').run();
  if (!seen || !seen.meta || seen.meta.changes !== 1) return json({ success: true, duplicate: true });
  const mark = async (status, orderId, note) => {
    try { await env.DB.prepare('UPDATE sepay_webhooks SET matched_order_id = ?, status = ?, note = ? WHERE id = ?').bind(orderId || '', status, note || '', txId).run(); } catch { /* logging must never break the webhook */ }
  };
  if (p.transferType && p.transferType !== 'in') { await mark('ignored', '', 'transferType=' + p.transferType); return json({ success: true }); }
  if (bankAccount && p.accountNumber && String(p.accountNumber) !== bankAccount) { await mark('wrong_account', '', 'accountNumber=' + p.accountNumber); return json({ success: true }); }
  // Payment code: SePay parses it into `code`; fall back to extracting it
  // from the raw transfer content with the configured prefix.
  let code = String(p.code || '').trim().toUpperCase();
  if (!code && p.content) {
    const m = String(p.content).toUpperCase().match(new RegExp(prefix + '[A-Z0-9]{10}\\b'));
    if (m) code = m[0];
  }
  if (!code) { await mark('no_code', '', 'no payment code in webhook'); return json({ success: true }); }
  const order = await env.DB.prepare("SELECT * FROM orders WHERE payment_code = ? AND payment_provider = 'sepay'").bind(code).first();
  if (!order) { await mark('no_order', '', 'code=' + code); return json({ success: true }); }
  if (order.status !== 'pending') { await mark('already_' + order.status, order.id, 'code=' + code); return json({ success: true }); }
  const amount = parseInt(p.transferAmount, 10);
  if (!Number.isFinite(amount) || amount !== order.amount) { await mark('amount_mismatch', order.id, 'expected ' + order.amount + ', got ' + p.transferAmount); return json({ success: true }); }
  const res = await fulfillPaidOrder(env, order, settings, String(txId));
  await mark(res.ok ? 'paid' : 'already_paid', order.id, res.ok ? '' : 'fulfill raced');
  return json({ success: true });
}
async function doUnlock(env, user, body, settings, request) {
  // body: { scope, scope_id, payment_method } — payment_method: wallet | sepay | momo | zalopay | vnpay
  const scope = body.scope;
  const scopeId = body.scope_id || '';
  const lang = body.lang === 'en' ? 'en' : 'vi';
  if (!['article', 'category', 'site', 'daypass'].includes(scope)) return bad(lang === 'en' ? 'Invalid unlock type.' : 'Hình thức mở khóa không hợp lệ.');
  const method = body.payment_method || 'wallet';
  if (!['wallet', 'sepay', 'momo', 'zalopay', 'vnpay'].includes(method)) return bad(lang === 'en' ? 'Invalid payment gateway.' : 'Cổng thanh toán không hợp lệ.');

  // Resolve price + duration from settings (never trust the client price).
  let price = 0, ms = 0, label = '';
  let articleRow = null;
  if (scope === 'article') {
    articleRow = await env.DB.prepare('SELECT * FROM articles WHERE id = ?').bind(scopeId).first();
    if (!articleRow) return bad(lang === 'en' ? 'Article not found.' : 'Không tìm thấy bài viết.', 404);
    price = articleRow.price_type === 'indepth' ? settings.priceArticleIndepth : settings.priceArticleRegular;
    ms = settings.durationArticleDays * 86400000; label = lang === 'en' ? 'Unlock 1 article' : 'Mở 1 bài viết';
  } else if (scope === 'category') {
    const c = await env.DB.prepare('SELECT * FROM categories WHERE id = ?').bind(scopeId).first();
    if (!c) return bad(lang === 'en' ? 'Category not found.' : 'Không tìm thấy danh mục.', 404);
    price = settings.priceCategoryMonth; ms = settings.durationCategoryDays * 86400000; label = lang === 'en' ? 'Unlock 1 category' : 'Mở 1 danh mục';
  } else if (scope === 'site') {
    const plan = body.plan || 'month';
    if (plan === 'quarter') { price = settings.priceSiteQuarter; ms = settings.durationSiteQuarterDays * 86400000; label = lang === 'en' ? 'Whole-site plan, 3 months' : 'Gói toàn trang 3 tháng'; }
    else if (plan === 'year') { price = settings.priceSiteYear; ms = settings.durationSiteYearDays * 86400000; label = lang === 'en' ? 'Whole-site plan, 1 year' : 'Gói toàn trang 1 năm'; }
    else { price = settings.priceSiteMonth; ms = settings.durationSiteMonthDays * 86400000; label = lang === 'en' ? 'Whole-site plan, 1 month' : 'Gói toàn trang 1 tháng'; }
  } else if (scope === 'daypass') {
    price = settings.priceDaypass; ms = settings.durationDaypassHours * 3600000; label = lang === 'en' ? 'Day pass, whole site' : 'Vé ngày toàn trang';
  }

  // F3: never charge twice for content the account can already read.
  // article -> article/category/site/daypass; category -> category/site/daypass;
  // site -> site only (a daypass must not block buying a longer plan);
  // daypass -> site or daypass.
  let existing = null;
  if (scope === 'article' && articleRow) existing = await findValidEntitlement(env, user.id, articleRow);
  else if (scope === 'category') existing = await findValidEntitlement(env, user.id, { id: '', category_id: scopeId });
  else if (scope === 'site') existing = await hasValidEntitlement(env, user.id, ['site']);
  else if (scope === 'daypass') existing = await hasValidEntitlement(env, user.id, ['site', 'daypass']);
  if (existing) {
    const freshBalance = await env.DB.prepare('SELECT wallet_balance FROM users WHERE id = ?').bind(user.id).first();
    return json({ ok: true, already_unlocked: true, entitlement: { id: existing.id, scope: existing.scope, scope_id: existing.scope_id, price_paid: existing.price_paid, starts_at: existing.starts_at, expires_at: existing.expires_at }, balance: freshBalance ? freshBalance.wallet_balance : 0 });
  }

  const orderId = uid('ord');
  const now = nowISO();
  if (method !== 'wallet') {
    // SePay is real (VietQR + webhook). MoMo / ZaloPay / VNPay are still
    // stubs — they only record a pending order (see SECURITY.md).
    if (method === 'sepay') {
      if (!settings.sepayConfigured) {
        return bad(lang === 'en' ? 'The SePay gateway is not configured yet. Please contact the administrator.' : 'Cổng SePay chưa được cấu hình. Vui lòng liên hệ quản trị.');
      }
      const paymentCode = await genPaymentCode(env, settings.sepayPaymentPrefix);
      await env.DB.prepare(
        "INSERT INTO orders (id, user_id, type, scope, scope_id, amount, status, payment_provider, payment_code, created_at) VALUES (?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?)"
      ).bind(orderId, user.id, scope, scope, scopeId, price, method, paymentCode, now).run();
      return json({
        ok: true, requires_payment: true, provider: 'sepay', order_id: orderId,
        payment_code: paymentCode, amount: price, label,
        qr_url: sepayQrUrl(settings, price, paymentCode),
        bank: settings.sepayBank, account: settings.sepayBankAccount,
        holder: settings.sepayAccountHolder,
      });
    }
    await env.DB.prepare(
      "INSERT INTO orders (id, user_id, type, scope, scope_id, amount, status, payment_provider, created_at) VALUES (?, ?, ?, ?, ?, ?, 'pending', ?, ?)"
    ).bind(orderId, user.id, scope, scope, scopeId, price, method, now).run();
    return json({
      ok: true, stub: true, requires_payment: true, order_id: orderId,
      provider: method, amount: price, label,
      message: lang === 'en' ? 'The ' + method.toUpperCase() + ' gateway is in demo mode (stub). In production, the system will generate a real QR code / payment link and confirm via webhook. You can top up your wallet to buy now.' : 'Cổng ' + method.toUpperCase() + ' đang ở chế độ thử nghiệm (stub). Trong bản chính thức, hệ thống sẽ tạo mã QR / liên kết thanh toán thật và xác nhận qua webhook. Bạn có thể nạp ví để mua ngay.',
    });
  }

  // Wallet purchase: check balance, deduct, create entitlement. One batch.
  const fresh = await env.DB.prepare('SELECT wallet_balance FROM users WHERE id = ?').bind(user.id).first();
  if (!fresh || fresh.wallet_balance < price) {
    return json({ ok: false, error: lang === 'en' ? 'Insufficient wallet balance. Please top up.' : 'Số dư ví không đủ. Vui lòng nạp thêm.', need_topup: true, amount: price, balance: fresh ? fresh.wallet_balance : 0 }, 402);
  }
  const startsAt = now;
  const expiresAt = new Date(Date.now() + ms).toISOString();
  const entId = uid('ent');
  const newBalance = fresh.wallet_balance - price;
  await env.DB.batch([
    env.DB.prepare('UPDATE users SET wallet_balance = ?, updated_at = ? WHERE id = ?').bind(newBalance, now, user.id),
    env.DB.prepare("INSERT INTO orders (id, user_id, type, scope, scope_id, amount, status, payment_provider, paid_at, created_at) VALUES (?, ?, ?, ?, ?, ?, 'paid', 'wallet', ?, ?)").bind(orderId, user.id, scope, scope, scopeId, price, now, now),
    env.DB.prepare('INSERT INTO entitlements (id, user_id, scope, scope_id, price_paid, payment_method, starts_at, expires_at, order_id, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)').bind(entId, user.id, scope, scopeId, price, 'wallet', startsAt, expiresAt, orderId, now),
    env.DB.prepare('INSERT INTO wallet_ledger (id, user_id, amount, balance_after, kind, ref_id, note, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)').bind(uid('led'), user.id, -price, newBalance, 'purchase', orderId, label, now),
  ]);
  return json({
    ok: true, entitlement: { id: entId, scope, scope_id: scopeId, price_paid: price, starts_at: startsAt, expires_at: expiresAt },
    balance: newBalance,
  });
}

// ------------------------------------------------------------------ API
async function listArticles(env, url, user, settings) {
  const lang = url.searchParams.get('lang') === 'en' ? 'en' : 'vi';
  const category = url.searchParams.get('category') || '';
  const flag = url.searchParams.get('flag') || ''; // featured | hot | recommended
  const limit = Math.min(50, Math.max(1, parseInt(url.searchParams.get('limit') || '12', 10) || 12));
  const offset = Math.max(0, parseInt(url.searchParams.get('offset') || '0', 10) || 0);
  let sql = "SELECT a.*, t.title, t.excerpt, c.slug AS category_slug, c.name_vi AS cat_vi, c.name_en AS cat_en FROM articles a JOIN article_translations t ON t.article_id = a.id AND t.lang = ? JOIN categories c ON c.id = a.category_id WHERE a.status = 'published'";
  const binds = [lang];
  if (category) { sql += ' AND c.slug = ?'; binds.push(category); }
  if (flag === 'featured') sql += ' AND a.is_featured = 1';
  if (flag === 'hot') sql += ' AND a.is_hot = 1';
  if (flag === 'recommended') sql += ' AND a.is_recommended = 1';
  sql += ' ORDER BY a.published_at DESC LIMIT ? OFFSET ?';
  binds.push(limit, offset);
  const rows = await env.DB.prepare(sql).bind(...binds).all();
  const now = nowISO();
  // One entitlements query for the whole page (was one per article — the same
  // query repeated 12 times — which made every list call slow when logged in).
  let ents = [];
  if (user) {
    const er = await env.DB.prepare(
      "SELECT * FROM entitlements WHERE user_id = ? AND expires_at > ? ORDER BY expires_at DESC"
    ).bind(user.id, now).all();
    ents = er.results || [];
  }
  const items = [];
  for (const a of (rows.results || [])) {
    let unlocked = false, expiresAt = null;
    if (user) {
      const e = ents.find(e => e.scope === 'site' || e.scope === 'daypass' || (e.scope === 'category' && e.scope_id === a.category_id) || (e.scope === 'article' && e.scope_id === a.id));
      if (e) { unlocked = true; expiresAt = e.expires_at; }
    }
    items.push({
      id: a.id, slug: a.slug, title: a.title, excerpt: a.excerpt, image_url: a.image_url || '',
      category_slug: a.category_slug, category_name: lang === 'en' ? a.cat_en : a.cat_vi,
      author: a.author, source_name: a.source_name, source_url: a.source_url,
      is_featured: !!a.is_featured, is_hot: !!a.is_hot, is_recommended: !!a.is_recommended,
      is_breaking: !!a.is_breaking, price_type: a.price_type,
      price: a.price_type === 'indepth' ? settings.priceArticleIndepth : settings.priceArticleRegular,
      published_at: a.published_at, view_count: a.view_count,
      unlocked, expires_at: expiresAt,
      days_remaining: expiresAt ? daysRemaining(expiresAt) : null,
    });
  }
  return json({ ok: true, items, lang });
}

async function articleDetail(env, slug, url, user, settings, request) {
  const lang = url.searchParams.get('lang') === 'en' ? 'en' : 'vi';
  const row = await env.DB.prepare(
    "SELECT a.*, t.title, t.excerpt, t.content, c.slug AS category_slug, c.name_vi AS cat_vi, c.name_en AS cat_en FROM articles a JOIN article_translations t ON t.article_id = a.id AND t.lang = ? JOIN categories c ON c.id = a.category_id WHERE a.slug = ? AND a.status = 'published'"
  ).bind(lang, slug).first();
  if (!row) return bad(lang === 'en' ? 'Article not found.' : 'Không tìm thấy bài viết.', 404);
  // F15: count a view once per browser per day (cookie dedupe), not on every load.
  const viewedRaw = parseCookies(request)['stn_viewed'] || '';
  const viewed = viewedRaw.split(',').map(s => s.trim()).filter(Boolean);
  const counted = !viewed.includes(row.slug);
  if (counted) await env.DB.prepare('UPDATE articles SET view_count = view_count + 1 WHERE id = ?').bind(row.id).run();
  const viewHeaders = {};
  if (counted) viewHeaders['Set-Cookie'] = 'stn_viewed=' + [...viewed.slice(-49), row.slug].join(',') + '; Path=/; SameSite=Lax; Max-Age=86400';
  let unlocked = false, entitlement = null;
  if (user) {
    const e = await findValidEntitlement(env, user.id, row);
    if (e) { unlocked = true; entitlement = e; }
  }
  const full = row.content;
  const body = unlocked ? full : excerptOf(full, settings.freePreviewPercent);
  return json({
    ok: true,
    article: {
      id: row.id, slug: row.slug, title: row.title, excerpt: row.excerpt, image_url: row.image_url || '',
      category_id: row.category_id,
      category_slug: row.category_slug, category_name: lang === 'en' ? row.cat_en : row.cat_vi,
      author: row.author, source_name: row.source_name, source_url: row.source_url,
      is_featured: !!row.is_featured, is_hot: !!row.is_hot, is_recommended: !!row.is_recommended,
      price_type: row.price_type,
      price: row.price_type === 'indepth' ? settings.priceArticleIndepth : settings.priceArticleRegular,
      published_at: row.published_at, view_count: row.view_count + (counted ? 1 : 0),
    },
    unlocked,
    entitlement: entitlement ? { scope: entitlement.scope, expires_at: entitlement.expires_at, days_remaining: daysRemaining(entitlement.expires_at) } : null,
    content: body,
    content_locked: !unlocked,
    preview_percent: settings.freePreviewPercent,
    offers: unlockOffer(row, settings, lang),
    popup: {
      enabled: settings.popupEnabled, show_price: settings.popupShowPrice,
      show_days: settings.popupShowDays, show_expiry: settings.popupShowExpiry,
      show_warning: settings.popupShowWarning,
    },
  }, 200, viewHeaders);
}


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
async function handleApi(env, request, url, settings) {
  const path = url.pathname;
  const method = request.method;
  if (path !== '/api/webhooks/sepay' && method !== 'GET' && method !== 'HEAD' && method !== 'OPTIONS' && !csrfOriginOk(request)) {
    return bad('Yêu cầu bị chặn: nguồn gốc không hợp lệ.', 403);
  }

  if (path === '/api/health' && method === 'GET') return json({ ok: true, service: 'shop-trick-new-customer', time: nowISO() });
  if (path === '/api/webhooks/sepay' && method === 'POST') return handleSepayWebhook(env, request, settings);
  if (path === '/api/settings/public' && method === 'GET') return json({ ok: true, settings: publicSettings(settings) });

  if (path === '/api/categories' && method === 'GET') {
    const lang = url.searchParams.get('lang') === 'en' ? 'en' : 'vi';
    const rows = await env.DB.prepare('SELECT * FROM categories WHERE is_visible = 1 ORDER BY sort_order ASC').all();
    return json({ ok: true, items: (rows.results || []).map(c => ({ id: c.id, slug: c.slug, name: lang === 'en' ? c.name_en : c.name_vi, sort_order: c.sort_order })) });
  }

  if (path === '/api/articles' && method === 'GET') {
    const user = await getSessionUser(env, request);
    return listArticles(env, url, user, settings);
  }
  const detailMatch = path.match(/^\/api\/articles\/([a-z0-9-]+)$/);
  if (detailMatch && method === 'GET') {
    const user = await getSessionUser(env, request);
    return articleDetail(env, detailMatch[1], url, user, settings, request);
  }
  const freeMatch = path.match(/^\/api\/articles\/([a-z0-9-]+)\/free-claim$/);
  if (freeMatch && method === 'POST') {
    const { user, error } = await requireUser(env, request);
    if (error) return error;
    const slug = freeMatch[1];
    const lang = url.searchParams.get('lang') === 'en' ? 'en' : 'vi';
    const row = await env.DB.prepare('SELECT * FROM articles WHERE slug = ? AND status = ?').bind(slug, 'published').first();
    if (!row) return bad(lang === 'en' ? 'Article not found.' : 'Không tìm thấy bài viết.', 404);
    const mk = monthKey(new Date());
    const fresh = await env.DB.prepare('SELECT free_articles_used, free_articles_month FROM users WHERE id = ?').bind(user.id).first();
    const used = (fresh.free_articles_month === mk) ? fresh.free_articles_used : 0;
    if (used >= settings.freeArticlesPerMonth) {
      return json({ ok: false, error: lang === 'en' ? 'You have used all ' + settings.freeArticlesPerMonth + ' free reads this month.' : 'Bạn đã dùng hết ' + settings.freeArticlesPerMonth + ' bài đọc miễn phí trong tháng này.' }, 402);
    }
    const already = await findValidEntitlement(env, user.id, row);
    if (already) return json({ ok: true, already_unlocked: true });
    // F13: claim the slot with ONE conditional UPDATE and check affected rows,
    // so two parallel claims can never push the counter past the monthly limit.
    const now = nowISO();
    let claimed;
    if (fresh.free_articles_month === mk) {
      claimed = await env.DB.prepare('UPDATE users SET free_articles_used = free_articles_used + 1, updated_at = ? WHERE id = ? AND free_articles_month = ? AND free_articles_used < ?').bind(now, user.id, mk, settings.freeArticlesPerMonth).run();
    } else {
      claimed = await env.DB.prepare('UPDATE users SET free_articles_used = 1, free_articles_month = ?, updated_at = ? WHERE id = ? AND (free_articles_month IS NULL OR free_articles_month != ?)').bind(mk, now, user.id, mk).run();
      if (!claimed.meta || claimed.meta.changes === 0) {
        claimed = await env.DB.prepare('UPDATE users SET free_articles_used = free_articles_used + 1, updated_at = ? WHERE id = ? AND free_articles_month = ? AND free_articles_used < ?').bind(now, user.id, mk, settings.freeArticlesPerMonth).run();
      }
    }
    if (!claimed.meta || claimed.meta.changes === 0) {
      return json({ ok: false, error: lang === 'en' ? 'You have used all ' + settings.freeArticlesPerMonth + ' free reads this month.' : 'Bạn đã dùng hết ' + settings.freeArticlesPerMonth + ' bài đọc miễn phí trong tháng này.' }, 402);
    }
    const expiresAt = addMs(now, settings.durationArticleDays * 86400000);
    const entId = uid('ent');
    await env.DB.prepare('INSERT INTO entitlements (id, user_id, scope, scope_id, price_paid, payment_method, starts_at, expires_at, order_id, created_at) VALUES (?, ?, ?, ?, 0, ?, ?, ?, NULL, ?)').bind(entId, user.id, 'article', row.id, 'free', now, expiresAt, now).run();
    return json({ ok: true, entitlement: { id: entId, scope: 'article', scope_id: row.id, expires_at: expiresAt }, free_remaining: settings.freeArticlesPerMonth - used - 1 });
  }

  if (path === '/api/unlock/notice' && method === 'POST') {
    const body = await readJson(request);
    const scope = body.scope;
    const lang = body.lang === 'en' ? 'en' : 'vi';
    let article = null;
    if (scope === 'article') {
      article = await env.DB.prepare('SELECT * FROM articles WHERE id = ?').bind(body.scope_id || '').first();
      if (!article) return bad(lang === 'en' ? 'Article not found.' : 'Không tìm thấy bài viết.', 404);
    } else if (scope === 'category') {
      article = { id: '', category_id: body.scope_id || '', price_type: 'regular' };
    } else if (scope === 'site' || scope === 'daypass') {
      article = { id: '', category_id: '', price_type: 'regular' };
    } else return bad(lang === 'en' ? 'Invalid unlock type.' : 'Hình thức mở khóa không hợp lệ.');
    const offers = unlockOffer(article, settings, lang);
    const offer = offers.find(o => o.scope === scope) || offers[0];
    return json({ ok: true, notice: offer, popup: { enabled: settings.popupEnabled, show_price: settings.popupShowPrice, show_days: settings.popupShowDays, show_expiry: settings.popupShowExpiry, show_warning: settings.popupShowWarning } });
  }

  if (path === '/api/unlock' && method === 'POST') {
    const { user, error } = await requireUser(env, request);
    if (error) return error;
    const body = await readJson(request);
    return doUnlock(env, user, body, settings, request);
  }

  if (path === '/api/wallet/topup' && method === 'POST') {
    const { user, error } = await requireUser(env, request);
    if (error) return error;
    const body = await readJson(request);
    const lang = body.lang === 'en' ? 'en' : 'vi';
    const amount = parseInt(body.amount, 10);
    if (!Number.isFinite(amount) || amount < settings.walletMinTopup) {
      return bad(lang === 'en' ? 'Minimum top-up is ' + vnd(settings.walletMinTopup) + '.' : 'Số tiền nạp tối thiểu là ' + vnd(settings.walletMinTopup) + '.');
    }
    if (amount > 5000000) return bad(lang === 'en' ? 'Maximum top-up is 5,000,000đ per transaction.' : 'Số tiền nạp tối đa là 5.000.000đ mỗi lần.');
    if ((body.payment_method || 'wallet') === 'sepay') {
      if (!settings.sepayConfigured) return bad(lang === 'en' ? 'The SePay gateway is not configured yet.' : 'Cổng SePay chưa được cấu hình.');
      const paymentCode = await genPaymentCode(env, settings.sepayPaymentPrefix);
      const topOrderId = uid('ord');
      const topNow = nowISO();
      await env.DB.prepare(
        "INSERT INTO orders (id, user_id, type, scope, scope_id, amount, status, payment_provider, payment_code, created_at) VALUES (?, ?, 'wallet_topup', '', '', ?, 'pending', 'sepay', ?, ?)"
      ).bind(topOrderId, user.id, amount, paymentCode, topNow).run();
      return json({
        ok: true, requires_payment: true, provider: 'sepay', order_id: topOrderId,
        payment_code: paymentCode, amount,
        label: lang === 'en' ? 'Wallet top-up' : 'Nạp ví',
        qr_url: sepayQrUrl(settings, amount, paymentCode),
        bank: settings.sepayBank, account: settings.sepayBankAccount,
        holder: settings.sepayAccountHolder,
      });
    }
    // Demo top-up when SePay is not configured: adds sample balance, no real
    // money moves. With SePay configured, top-up goes through the QR flow
    // above and the webhook credits the wallet.
    const now = nowISO();
    const fresh = await env.DB.prepare('SELECT wallet_balance FROM users WHERE id = ?').bind(user.id).first();
    const newBalance = (fresh ? fresh.wallet_balance : 0) + amount;
    const orderId = uid('ord');
    await env.DB.batch([
      env.DB.prepare('UPDATE users SET wallet_balance = ?, updated_at = ? WHERE id = ?').bind(newBalance, now, user.id),
      env.DB.prepare("INSERT INTO orders (id, user_id, type, scope, scope_id, amount, status, payment_provider, paid_at, created_at) VALUES (?, ?, 'wallet_topup', '', '', ?, 'paid', 'stub', ?, ?)").bind(orderId, user.id, amount, now, now),
      env.DB.prepare('INSERT INTO wallet_ledger (id, user_id, amount, balance_after, kind, ref_id, note, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)').bind(uid('led'), user.id, amount, newBalance, 'topup', orderId, 'Nạp ví (thử nghiệm - stub)', now),
    ]);
    return json({ ok: true, stub: true, balance: newBalance, message: lang === 'en' ? 'Added ' + vnd(amount) + ' to your wallet (demo mode, no real money taken).' : 'Đã cộng ' + vnd(amount) + ' vào ví (chế độ thử nghiệm, chưa trừ tiền thật).' });
  }

  if (path === '/api/auth/register' && method === 'POST') {
    const body = await readJson(request);
    const email = String(body.email || '').trim().toLowerCase();
    const password = String(body.password || '');
    const displayName = String(body.display_name || body.displayName || '').trim().slice(0, 80);
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return bad('Email không hợp lệ.');
    if (password.length < 8) return bad('Mật khẩu phải có ít nhất 8 ký tự.');
    const existing = await env.DB.prepare('SELECT id FROM users WHERE email = ?').bind(email).first();
    if (existing) return bad('Email này đã được đăng ký.', 409);
    const salt = randomSalt();
    const hash = await hashPassword(password, salt);
    const now = nowISO();
    const userId = uid('usr');
    await env.DB.prepare(
      "INSERT INTO users (id, email, password_hash, password_salt, display_name, role, status, wallet_balance, created_at, updated_at) VALUES (?, ?, ?, ?, ?, 'reader', 'active', 0, ?, ?)"
    ).bind(userId, email, hash, salt, displayName || email.split('@')[0], now, now).run();
    const user = await env.DB.prepare('SELECT * FROM users WHERE id = ?').bind(userId).first();
    const s = await createSession(env, user, request);
    return json({ ok: true, user: publicUser(user) }, 201, { 'Set-Cookie': sessionCookie(s.token, s.expiresAt) });
  }

  if (path === '/api/auth/login' && method === 'POST') {
    const body = await readJson(request);
    const email = String(body.email || '').trim().toLowerCase();
    const password = String(body.password || '');
    const lang = body.lang === 'en' ? 'en' : 'vi';
    const ip = rateLimitIp(request);
    const waitMin = await loginLimitWaitMin(env, email, ip).catch(() => 0);
    if (waitMin > 0) return bad(lang === 'en' ? 'Too many failed login attempts. Please try again in ' + waitMin + ' minutes.' : 'Đăng nhập sai quá nhiều lần. Vui lòng thử lại sau ' + waitMin + ' phút.', 429);
    const user = await env.DB.prepare('SELECT * FROM users WHERE email = ?').bind(email).first();
    if (!user) {
      await hashPassword('__dummy__' + email, '00'.repeat(16)).catch(() => {});
      await recordLoginFailure(env, email, ip).catch(() => {});
      return bad('Email hoặc mật khẩu không đúng.', 401);
    }
    if (user.status === 'locked') return bad('Tài khoản đã bị khóa. Vui lòng liên hệ quản trị.', 403);
    const check = await verifyPassword(password, user);
    if (!check.ok) {
      await recordLoginFailure(env, email, ip).catch(() => {});
      return bad('Email hoặc mật khẩu không đúng.', 401);
    }
    if (check.legacy || check.needsUpgrade) await migratePasswordHash(env, user, password).catch(() => {});
    await clearLoginFailures(env, email).catch(() => {});
    const s = await createSession(env, user, request);
    return json({ ok: true, user: publicUser(user) }, 200, { 'Set-Cookie': sessionCookie(s.token, s.expiresAt) });
  }

  if (path === '/api/auth/logout' && method === 'POST') {
    const token = parseCookies(request)[COOKIE];
    if (token) {
      const tokenHash = await sha256Hex(token);
      await env.DB.prepare('DELETE FROM sessions WHERE token_hash = ?').bind(tokenHash).run();
    }
    return json({ ok: true }, 200, { 'Set-Cookie': clearSessionCookie() });
  }

  if (path === '/api/auth/me' && method === 'GET') {
    const user = await getSessionUser(env, request);
    if (!user) return json({ ok: true, user: null });
    const mk = monthKey(new Date());
    const freeRemaining = (user.free_articles_month === mk)
      ? Math.max(0, settings.freeArticlesPerMonth - user.free_articles_used)
      : settings.freeArticlesPerMonth;
    return json({ ok: true, user: { ...publicUser(user), free_remaining: freeRemaining } });
  }

  if (path === '/api/me/unlocks' && method === 'GET') {
    const { user, error } = await requireUser(env, request);
    if (error) return error;
    const lang = url.searchParams.get('lang') === 'en' ? 'en' : 'vi';
    const now = nowISO();
    const rows = await env.DB.prepare(
      'SELECT e.*, a.slug AS article_slug, t.title AS article_title, c.name_vi AS cat_vi, c.name_en AS cat_en FROM entitlements e LEFT JOIN articles a ON a.id = e.scope_id LEFT JOIN article_translations t ON t.article_id = a.id AND t.lang = ? LEFT JOIN categories c ON c.id = e.scope_id WHERE e.user_id = ? ORDER BY e.expires_at DESC'
    ).bind(lang, user.id).all();
    const mine = rows.results || [];
    const labelFor = (e) => {
      if (e.scope === 'article') return e.article_title || e.article_slug || e.scope_id;
      if (e.scope === 'category') return lang === 'en' ? (e.cat_en || e.scope_id) : (e.cat_vi || e.scope_id);
      if (e.scope === 'site') return lang === 'en' ? 'Whole-site plan' : 'Gói toàn trang';
      if (e.scope === 'daypass') return lang === 'en' ? 'Day pass — whole site' : 'Vé ngày toàn trang';
      return e.scope_id;
    };
    return json({
      ok: true,
      items: mine.map(e => ({
        id: e.id, scope: e.scope, scope_id: e.scope_id, article_slug: e.article_slug,
        label: labelFor(e),
        price_paid: e.price_paid, payment_method: e.payment_method,
        starts_at: e.starts_at, expires_at: e.expires_at,
        is_valid: new Date(e.expires_at).getTime() > Date.now(),
        days_remaining: daysRemaining(e.expires_at),
      })),
      now,
    });
  }

  if (path === '/api/me/orders' && method === 'GET') {
    const { user, error } = await requireUser(env, request);
    if (error) return error;
    const lang = url.searchParams.get('lang') === 'en' ? 'en' : 'vi';
    const rows = await env.DB.prepare('SELECT * FROM orders WHERE user_id = ? ORDER BY created_at DESC LIMIT 50').bind(user.id).all();
    const typeLabel = { wallet_topup: ['Nạp ví', 'Wallet top-up'], article: ['Mở 1 bài viết', 'Unlock 1 article'], category: ['Mở 1 danh mục', 'Unlock 1 category'], site: ['Gói toàn trang', 'Whole-site plan'], daypass: ['Vé ngày', 'Day pass'] };
    const providerLabel = { wallet: ['Ví', 'Wallet'], stub: ['Thử nghiệm', 'Demo'], sepay: ['SePay', 'SePay'], momo: ['MoMo', 'MoMo'], zalopay: ['ZaloPay', 'ZaloPay'], vnpay: ['VNPay', 'VNPay'] };
    const pick = (m, k) => (m[k] ? m[k][lang === 'en' ? 1 : 0] : k);
    return json({
      ok: true,
      items: (rows.results || []).map(o => ({
        ...o,
        label: pick(typeLabel, o.type),
        provider_label: pick(providerLabel, o.payment_provider),
        status_label: o.status === 'paid' ? (lang === 'en' ? 'Paid' : 'Đã thanh toán') : o.status === 'pending' ? (lang === 'en' ? 'Pending' : 'Chờ thanh toán') : o.status,
      })),
    });
  }

  if (path.startsWith('/api/orders/') && method === 'GET') {
    const { user, error } = await requireUser(env, request);
    if (error) return error;
    const orderId = decodeURIComponent(path.slice('/api/orders/'.length).split('/')[0]);
    const o = await env.DB.prepare('SELECT * FROM orders WHERE id = ? AND user_id = ?').bind(orderId, user.id).first();
    if (!o) return bad('Không tìm thấy đơn.', 404);
    return json({ ok: true, order: { id: o.id, type: o.type, scope: o.scope, scope_id: o.scope_id, amount: o.amount, status: o.status, payment_provider: o.payment_provider, payment_code: o.payment_code, paid_at: o.paid_at, created_at: o.created_at } });
  }

  return bad('Không tìm thấy API.', 404);
}

// ------------------------------------------------------------------ reader HTML
// UI rules applied (better-ui / better-motion):
// - Outer radius = inner radius + padding (card 16px = inner 8px + 8px pad).
// - Shadows for elevation, borders only for structure/dividers/inputs.
// - Content-image blocks get a 1px oklch(0 0 0 / 0.1) outline, inset 1px.
// - Hover styles only inside @media (hover: hover).
// - Icon stroke 1.5px at 400, 2.5px at 700; single SVG set, currentColor.
// - Press scale 0.96 over 150ms ease-out; small 150ms, menus 250ms,
//   panels 350-450ms; exits shorter than enters; stagger 100ms on the
//   hero entrance only; transition-property names the exact properties.
// - prefers-reduced-motion: movement/blur/scale replaced by opacity fade.
// - No AI-generated or stock images: covers are typography + colour blocks.
const PAGE_CSS = `
:root{
  --bg:#faf9f6; --surface:#ffffff; --surface-muted:#f3f1ec; --text:#1c1a17;
  --muted:#57534a; --border:#e6e2da; --accent:#b3261e; --accent-ink:#ffffff;
  --gold:#8a6d1b; --green:#1d6b3c; --radius-outer:16px; --radius-inner:8px;
  --shadow-1:0 1px 2px oklch(0 0 0 / .06),0 4px 16px oklch(0 0 0 / .06);
  --shadow-2:0 2px 6px oklch(0 0 0 / .08),0 16px 40px oklch(0 0 0 / .12);
  --ease:cubic-bezier(.2,0,0,1);
}
*{box-sizing:border-box}
html{scroll-behavior:smooth}
body{margin:0;background:var(--bg);color:var(--text);
  font-family:"Be Vietnam Pro",system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;
  font-size:16px;line-height:1.6;-webkit-tap-highlight-color:transparent}
h1,h2,h3{font-family:Georgia,"Noto Serif",serif;line-height:1.25;margin:0 0 8px}
a{color:inherit;text-decoration:none}
button{font:inherit;color:inherit;background:none;border:0;cursor:pointer;
  transition-property:transform,opacity,background-color;transition-duration:150ms;transition-timing-function:ease-out}
button:not(:disabled):active{transform:scale(.96)}
input,select{font:inherit;color:inherit}
img,svg{display:block}
.wrap{max-width:1120px;margin:0 auto;padding:0 16px}
.topbar{position:sticky;top:0;z-index:40;background:var(--surface);
  border-bottom:1px solid var(--border)}
.topbar-in{display:flex;align-items:center;gap:16px;height:56px}
.brand{font-family:Georgia,serif;font-weight:700;font-size:22px;letter-spacing:-.02em;white-space:nowrap;flex-shrink:0}
.brand span{color:var(--accent)}
.nav{display:flex;gap:4px;overflow-x:auto;scrollbar-width:none;flex:1;overscroll-behavior:contain}
.nav::-webkit-scrollbar{display:none}
.nav button{padding:8px 12px;border-radius:999px;white-space:nowrap;font-weight:500;
  transition-property:background-color,color;transition-duration:150ms;transition-timing-function:ease-out}
.nav button.active{background:var(--text);color:var(--surface)}
@media (hover:hover){ .nav button:hover:not(.active){background:var(--surface-muted)} }
.top-actions{display:flex;align-items:center;gap:8px;margin-left:auto;flex-shrink:0}
.lang-btn{padding:6px 10px;border:1px solid var(--border);border-radius:999px;font-weight:600;font-size:13px}
.btn{display:inline-flex;align-items:center;gap:8px;padding:10px 18px;border-radius:999px;white-space:nowrap;flex-shrink:0;
  font-weight:600;background:var(--accent);color:var(--accent-ink);border:1px solid transparent;
  transition-property:transform,opacity,background-color;transition-duration:150ms;transition-timing-function:ease-out}
.btn.secondary{background:var(--surface);color:var(--text);border-color:var(--border)}
.btn.ghost{background:transparent;color:var(--text)}
.btn:disabled{opacity:.5;cursor:not-allowed;transform:none}
@media (hover:hover){ .btn:hover:not(:disabled){opacity:.92} }
.hero{display:grid;grid-template-columns:1.7fr 1fr;gap:24px;padding:24px 0 8px}
.hero-main{border-radius:var(--radius-outer);overflow:hidden;background:var(--surface);
  border:1px solid transparent;box-shadow:var(--shadow-1)}
.cover{position:relative;aspect-ratio:16/9;display:flex;align-items:flex-end;padding:20px;color:#fff;overflow:hidden}
.cover img{position:absolute;inset:0;width:100%;height:100%;object-fit:cover;z-index:0}
.cover>*:not(img){position:relative;z-index:1}
.cover.has-img{background:linear-gradient(135deg,#3d1d4d,#7a2e6d 60%,#c05a9e)}
.cover.has-img::after{content:"";position:absolute;inset:0;background:linear-gradient(180deg,oklch(0 0 0/0) 45%,oklch(0 0 0/.55));z-index:0}
  outline:1px solid oklch(0 0 0 / .1);outline-offset:-1px}
.cover h2{color:#fff;font-size:28px}
.cover .kicker{font-size:13px;letter-spacing:.12em;text-transform:uppercase;opacity:.95}
.cover.c1{background:linear-gradient(135deg,#7a1f1a,#b3261e 55%,#d97b2f)}
.cover.c2{background:linear-gradient(135deg,#123f2a,#1d6b3c 60%,#3a9e6b)}
.cover.c3{background:linear-gradient(135deg,#1d2f5e,#2f56a8 60%,#5b8fd6)}
.cover.c4{background:linear-gradient(135deg,#4a2b12,#8a6d1b 60%,#c9a227)}
.cover.c5{background:linear-gradient(135deg,#3d1d4d,#7a2e6d 60%,#c05a9e)}
.hero-body{padding:18px 20px 20px}
.hero-body p{color:var(--muted);font-size:16px;margin:0 0 14px}
.meta{font-size:14px;color:var(--muted);display:flex;gap:12px;flex-wrap:wrap}
.badge{display:inline-flex;align-items:center;gap:6px;padding:3px 10px;border-radius:999px;
  font-size:13px;font-weight:700;background:var(--surface-muted);color:var(--text)}
.badge.hot{background:#fdeceb;color:var(--accent)}
.badge.lock{background:#fff4d6;color:var(--gold)}
.side-col{display:flex;flex-direction:column;gap:16px}
.panel{background:var(--surface);border-radius:var(--radius-outer);border:1px solid transparent;
  box-shadow:var(--shadow-1);padding:16px}
.panel h3{font-size:18px}
.mini-list{list-style:none;margin:0;padding:0;display:flex;flex-direction:column}
.mini-list li{padding:10px 0;border-top:1px solid var(--border)}
.mini-list li:first-child{border-top:0;padding-top:2px}
.mini-list button{text-align:left;width:100%;padding:0}
.mini-list .t{font-weight:600;line-height:1.4}
.mini-list .m{font-size:13px;color:var(--muted)}
.hot-rank{display:flex;gap:12px;align-items:baseline}
.hot-rank .n{font-family:Georgia,serif;font-size:28px;font-weight:700;color:var(--accent);min-width:28px}
.section{padding:24px 0 8px}
.section-head{display:flex;align-items:baseline;justify-content:space-between;gap:12px;margin-bottom:14px}
.grid{display:grid;grid-template-columns:repeat(3,1fr);gap:16px}
.card{background:var(--surface);border-radius:var(--radius-outer);overflow:hidden;
  border:1px solid transparent;box-shadow:var(--shadow-1);
  transition-property:transform,box-shadow;transition-duration:150ms;transition-timing-function:ease-out}
@media (hover:hover){ .card:hover{box-shadow:var(--shadow-2)} }
.card .cover{aspect-ratio:16/9}
.card-body{padding:14px 16px 16px}
.card-body h3{font-size:18px}
.card-body p{color:var(--muted);font-size:15px;margin:0 0 12px}
.price-row{display:flex;align-items:center;justify-content:space-between;gap:8px}
.price{font-weight:700}
.price small{color:var(--muted);font-weight:400}
.pricing{display:grid;grid-template-columns:repeat(4,1fr);gap:16px}
.price-card{background:var(--surface);border-radius:var(--radius-outer);padding:20px;
  border:1px solid var(--border);box-shadow:var(--shadow-1)}
.price-card.best{border-color:var(--accent)}
.price-card .amount{font-size:28px;font-weight:700;font-family:Georgia,serif}
.price-card ul{margin:12px 0;padding-left:18px;color:var(--muted);font-size:14px}
.modal-back{position:fixed;inset:0;background:oklch(0 0 0 / .5);display:none;align-items:flex-start;
  justify-content:center;padding:24px 16px;z-index:100;overflow-y:auto;overscroll-behavior:contain}
.modal-back.open{display:flex}
.modal{background:var(--surface);border-radius:20px;border:1px solid transparent;box-shadow:var(--shadow-2);
  width:100%;max-width:520px;padding:24px;transform:scale(.98);opacity:0;
  transition-property:transform,opacity;transition-duration:350ms;transition-timing-function:var(--ease)}
.modal-back.open .modal{transform:scale(1);opacity:1}
.modal h2{font-size:22px}
.field{margin:12px 0}
.field label{display:block;font-weight:600;font-size:14px;margin-bottom:6px}
.field input,.field select{width:100%;padding:10px 12px;border:1px solid var(--border);
  border-radius:var(--radius-inner);background:var(--surface)}
.notice-box{border:1px solid var(--border);border-radius:12px;padding:14px 16px;margin:14px 0;background:var(--surface-muted)}
.notice-box dl{display:grid;grid-template-columns:auto 1fr;gap:4px 16px;margin:0;font-size:14px}
.notice-box dt{color:var(--muted)}
.notice-box dd{margin:0;font-weight:600;text-align:right}
.warn{color:var(--gold);font-weight:600;font-size:14px}
.article-view{padding:24px 0 40px;max-width:680px}
.article-view h1{font-size:32px}
.article-body p{margin:0 0 16px;font-size:18px;line-height:1.75}
.paywall{border:1px solid var(--border);border-radius:var(--radius-outer);padding:20px;
  background:var(--surface);box-shadow:var(--shadow-1);text-align:center}
.toast{position:fixed;left:50%;bottom:24px;transform:translateX(-50%) translateY(12px);
  background:var(--text);color:var(--surface);padding:10px 18px;border-radius:999px;
  opacity:0;pointer-events:none;z-index:200;
  transition-property:opacity,transform;transition-duration:250ms;transition-timing-function:ease-out}
.toast.show{opacity:1;transform:translateX(-50%) translateY(0)}
.skel{position:relative;overflow:hidden;background:var(--surface-muted);border-radius:var(--radius-inner);min-height:14px}
.skel::after{content:"";position:absolute;inset:0;background:linear-gradient(90deg,transparent,oklch(1 0 0/.65),transparent);animation:shimmer 1.2s ease-out infinite}
@keyframes shimmer{from{transform:translateX(-100%)}to{transform:translateX(100%)}}
.hero-enter{animation:heroIn 300ms ease-out both}
.hero-enter:nth-child(2){animation-delay:100ms}
.hero-enter:nth-child(3){animation-delay:200ms}
@keyframes heroIn{from{opacity:0;filter:blur(4px);transform:translateY(12px)}to{opacity:1;filter:blur(0);transform:translateY(0)}}
@media (max-width:860px){
  .hero{grid-template-columns:1fr}
  .grid{grid-template-columns:1fr 1fr}
  .pricing{grid-template-columns:1fr 1fr}
  .brand{font-size:19px}
  .topbar-in{gap:8px}
}
@media (max-width:560px){
  .grid,.pricing{grid-template-columns:1fr}
  .cover h2{font-size:22px}
  .article-view h1{font-size:26px}
  .topbar-in{flex-wrap:wrap;height:auto;padding-top:8px;padding-bottom:8px;row-gap:8px}
  .brand{font-size:19px}
  .nav{order:3;flex-basis:100%}
  .top-actions{gap:6px}
  .top-actions .btn{padding:8px 12px;font-size:14px}
  .lang-btn{padding:5px 9px}
  #walletBtn{max-width:110px;overflow:hidden;text-overflow:ellipsis}
}
@media (prefers-reduced-motion:reduce){
  *,*::before,*::after{animation-duration:.01ms !important;transition-duration:.01ms !important}
  .hero-enter{animation:none}
}
`;

const PAGE_BODY = `
<header class="topbar"><div class="wrap topbar-in">
  <a class="brand" href="/">Shop Trick <span>New</span></a>
  <nav class="nav" id="catNav" aria-label="Danh mục"></nav>
  <div class="top-actions">
    <button class="lang-btn" id="langBtn" type="button">EN</button>
    <button class="btn ghost" id="walletBtn" type="button" hidden>Ví: 0đ</button>
    <button class="btn secondary" id="authBtn" type="button">Đăng nhập</button>
  </div>
</div></header>
<main class="wrap" id="homeView">
  <section class="hero">
    <article class="hero-main hero-enter" id="featuredBox"><div class="skel" style="aspect-ratio:16/9;border-radius:0"></div><div style="padding:18px 20px 20px"><div class="skel" style="height:20px;width:72%"></div><div class="skel" style="height:14px;width:95%;margin-top:12px"></div><div class="skel" style="height:14px;width:60%;margin-top:10px"></div></div></article>
    <div class="side-col">
      <div class="panel hero-enter"><h3 id="newTitle">Mới cập nhật</h3><ul class="mini-list" id="newList"><li><div class="skel" style="height:16px"></div><div class="skel" style="height:12px;width:55%;margin-top:8px"></div></li><li><div class="skel" style="height:16px"></div><div class="skel" style="height:12px;width:45%;margin-top:8px"></div></li><li><div class="skel" style="height:16px"></div><div class="skel" style="height:12px;width:60%;margin-top:8px"></div></li></ul></div>
      <div class="panel hero-enter"><h3 id="hotTitle">Bài hot</h3><div id="hotList"><div class="skel" style="height:18px;margin:8px 0"></div><div class="skel" style="height:18px;margin:8px 0"></div><div class="skel" style="height:18px;margin:8px 0"></div></div></div>
    </div>
  </section>
  <section class="section"><div class="section-head"><h2 id="recTitle">Bài đề cử</h2><span class="meta" id="recNote"></span></div>
    <div class="grid" id="recGrid"><div class="skel" style="aspect-ratio:16/10;min-height:180px"></div><div class="skel" style="aspect-ratio:16/10;min-height:180px"></div><div class="skel" style="aspect-ratio:16/10;min-height:180px"></div></div></section>
  <section class="section"><div class="section-head"><h2 id="priceTitle">Bảng giá mở khóa</h2></div>
    <div class="pricing" id="priceGrid"><div class="skel" style="min-height:150px"></div><div class="skel" style="min-height:150px"></div><div class="skel" style="min-height:150px"></div><div class="skel" style="min-height:150px"></div></div>
    <p class="meta" id="freeNote"></p></section>
  <section class="section"><div class="section-head"><h2 id="latestTitle">Bài mới nhất</h2></div>
    <div class="grid" id="latestGrid"><div class="skel" style="aspect-ratio:16/10;min-height:180px"></div><div class="skel" style="aspect-ratio:16/10;min-height:180px"></div><div class="skel" style="aspect-ratio:16/10;min-height:180px"></div></div></section>
  <p class="meta" id="siteFoot" style="padding:24px 0">Shop Trick New — Tin tức trả phí. Bài lấy nguồn được viết lại và ghi nguồn rõ ràng. Nội dung đầy đủ chỉ hiển thị sau khi mở khóa và còn thời hạn.</p>
</main>
<main class="wrap" id="articleView" hidden>
  <div class="article-view" id="articleBox"></div>
</main>
<main class="wrap" id="accountView" hidden>
  <section class="section"><h2 id="accountTitle">Tài khoản của tôi</h2>
  <p class="meta" id="accountMeta"></p>
  <div class="panel"><h3 id="unlockTitle">Quyền đọc của bạn</h3><ul class="mini-list" id="unlockList"></ul></div>
  <div class="panel" style="margin-top:16px"><h3 id="orderTitle">Lịch sử đơn hàng</h3><ul class="mini-list" id="orderList"></ul></div>
  <button class="btn secondary" id="logoutBtn2" type="button" style="margin-top:16px">Đăng xuất</button>
  </section>
</main>
<div class="modal-back" id="modalBack"><div class="modal" role="dialog" aria-modal="true" id="modalBox"></div></div>
<div class="toast" id="toast"></div>
`;

const CLIENT_JS = `
var state = { lang: 'vi', user: null, settings: null, categories: [], current: 'all', articles: [] };
function t(vi, en) { return state.lang === 'en' ? en : vi; }
function esc(s) { return String(s == null ? '' : s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;'); }
function vnd(n) { return Number(n || 0).toLocaleString('vi-VN') + 'đ'; }
function fmtDate(iso) { try { return new Date(iso).toLocaleString(state.lang === 'en' ? 'en-GB' : 'vi-VN', { day: '2-digit', month: '2-digit', year: 'numeric', hour: '2-digit', minute: '2-digit' }); } catch (e) { return iso; } }
function fmtDay(iso) { try { return new Date(iso).toLocaleDateString(state.lang === 'en' ? 'en-GB' : 'vi-VN', { day: '2-digit', month: '2-digit', year: 'numeric' }); } catch (e) { return iso; } }
function toast(msg) { var el = document.getElementById('toast'); el.textContent = msg; el.classList.add('show'); setTimeout(function () { el.classList.remove('show'); }, 3200); }
function api(path, opts) {
  opts = opts || {};
  opts.cache = 'no-store';
  opts.headers = opts.headers || {};
  opts.headers['Content-Type'] = 'application/json';
  return fetch(path, opts).then(function (r) { return r.json(); });
}
function coverClass(id) { var n = 0; for (var i = 0; i < id.length; i++) n += id.charCodeAt(i); return 'c' + ((n % 5) + 1); }
function authorLabel(name) { return name === 'Ban biên tập' ? t('Ban biên tập', 'Editorial Board') : name; }
function coverHTML(a, inner) {
  inner = inner || '';
  // List/hero thumbnails need only w=800; the full w=1200 image is kept
  // for the article detail view.
  if (a.image_url) return '<div class="cover has-img"><img src="' + esc(a.image_url.replace('w=1200', 'w=800')) + '" alt="" loading="lazy" onerror="this.remove()">' + inner + '</div>';
  return '<div class="cover ' + coverClass(a.id) + '">' + inner + '</div>';
}
function lockBadge(a) {
  if (a.unlocked) return '<span class="badge">' + t('Đã mở · còn ', 'Unlocked · ') + (a.days_remaining != null ? a.days_remaining : '?') + ' ' + t('ngày', 'days left') + '</span>';
  return '<span class="badge lock">' + t('Khóa · ', 'Locked · ') + vnd(a.price) + '</span>';
}
function cardHTML(a) {
  return '<article class="card">' + coverHTML(a, '<span class="kicker">' + esc(a.category_name) + '</span>')
    + '<div class="card-body"><h3>' + esc(a.title) + '</h3><p>' + esc(a.excerpt) + '</p>'
    + '<div class="price-row"><span class="meta">' + fmtDay(a.published_at) + '</span>' + lockBadge(a) + '</div>'
    + '<div style="margin-top:12px"><button class="btn secondary" onclick="openArticle(\\'' + a.slug + '\\')">' + t('Đọc bài', 'Read') + '</button></div>'
    + '</div></article>';
}
function renderNav() {
  var nav = document.getElementById('catNav');
  var html = '<button type="button" data-cat="all" class="' + (state.current === 'all' ? 'active' : '') + '" onclick="setCategory(\\'all\\')">' + t('Tất cả', 'All') + '</button>';
  state.categories.forEach(function (c) {
    html += '<button type="button" data-cat="' + c.slug + '" class="' + (state.current === c.slug ? 'active' : '') + '" onclick="setCategory(\\'' + c.slug + '\\')">' + esc(c.name) + '</button>';
  });
  nav.innerHTML = html;
}
function setCategory(slug) { state.current = slug; renderNav(); loadHome(); window.scrollTo({ top: 0, behavior: 'smooth' }); }
function renderHome(data) {
  var feat = null, i;
  var recs = [], hots = [], news = [];
  data.items.forEach(function (a) {
    if (a.is_featured && !feat) feat = a;
    if (a.is_recommended) recs.push(a);
    if (a.is_hot) hots.push(a);
    news.push(a);
  });
  if (feat) {
    document.getElementById('featuredBox').innerHTML =
      coverHTML(feat, '<div><div class="kicker">' + esc(feat.category_name) + ' · ' + t('Nổi bật', 'Featured') + '</div><h2>' + esc(feat.title) + '</h2></div>')
      + '<div class="hero-body"><p>' + esc(feat.excerpt) + '</p><div class="meta"><span>' + esc(authorLabel(feat.author)) + '</span><span>' + fmtDay(feat.published_at) + '</span>' + lockBadge(feat) + '</div>'
      + '<div style="margin-top:14px"><button class="btn" onclick="openArticle(\\'' + feat.slug + '\\')">' + t('Đọc bài', 'Read article') + '</button></div></div>';
  }
  if (!feat) { document.getElementById('featuredBox').innerHTML = '<div class="panel"><p class="meta">' + t('Chưa có bài nổi bật trong mục này.', 'No featured article in this category yet.') + '</p></div>'; }
  var nl = '';
  news.slice(0, 5).forEach(function (a) {
    nl += '<li><button type="button" onclick="openArticle(\\'' + a.slug + '\\')"><span class="t">' + esc(a.title) + '</span><br><span class="m">' + esc(a.category_name) + ' · ' + fmtDay(a.published_at) + '</span></button></li>';
  });
  document.getElementById('newList').innerHTML = nl;
  var hl = '';
  hots.slice(0, 5).forEach(function (a, idx) {
    hl += '<div class="hot-rank"><span class="n">' + (idx + 1) + '</span><button type="button" style="text-align:left" onclick="openArticle(\\'' + a.slug + '\\')"><span class="t">' + esc(a.title) + '</span></button></div>';
  });
  document.getElementById('hotList').innerHTML = hl || '<p class="meta">' + t('Chưa có bài hot.', 'No hot articles yet.') + '</p>';
  var rc = state.settings ? state.settings.recommendedCount : 3;
  document.getElementById('recNote').textContent = t('Biên tập chọn · ', 'Editor picks · ') + recs.slice(0, rc).length + ' ' + t('bài', 'articles');
  document.getElementById('recGrid').innerHTML = recs.slice(0, rc).map(cardHTML).join('');
  var s = state.settings;
  if (s) {
    document.getElementById('priceGrid').innerHTML =
      '<div class="price-card"><h3>' + t('Bài lẻ', 'Single article') + '</h3><div class="amount">' + vnd(s.priceArticleRegular) + '</div><ul><li>' + t('Đọc 1 bài trong ', 'Read 1 article for ') + s.durationArticleDays + ' ' + t('ngày', 'days') + '</li><li>' + t('Bài chuyên sâu ', 'In-depth ') + vnd(s.priceArticleIndepth) + '</li></ul></div>'
      + '<div class="price-card"><h3>' + t('1 danh mục', '1 category') + '</h3><div class="amount">' + vnd(s.priceCategoryMonth) + '</div><ul><li>' + t('Tất cả bài của 1 mục, ', 'All articles in 1 category, ') + s.durationCategoryDays + ' ' + t('ngày', 'days') + '</li></ul></div>'
      + '<div class="price-card"><h3>' + t('Vé ngày', 'Day pass') + '</h3><div class="amount">' + vnd(s.priceDaypass) + '</div><ul><li>' + t('Toàn trang trong 24 giờ', 'Whole site for 24 hours') + '</li></ul></div>'
      + '<div class="price-card best"><h3>' + t('Toàn trang', 'Whole site') + '</h3><div class="amount">' + vnd(s.priceSiteMonth) + '</div><ul><li>' + t('Tháng ', 'Monthly ') + vnd(s.priceSiteMonth) + '</li><li>' + t('Quý ', 'Quarterly ') + vnd(s.priceSiteQuarter) + '</li><li>' + t('Năm ', 'Yearly ') + vnd(s.priceSiteYear) + '</li></ul></div>';
    document.getElementById('freeNote').textContent = t('Mỗi tháng bạn được đọc miễn phí ', 'You get ') + s.freeArticlesPerMonth + t(' bài đầy đủ. Bài chưa mở khóa vẫn xem được ', ' free full articles per month. Locked articles still show the first ') + s.freePreviewPercent + t('% nội dung.', '% of the content.');
  }
}
function homeLoadError() {
  var msg = '<p class="meta">' + t('Không tải được bài viết. Hãy thử lại.', 'Could not load articles. Please retry.') + '</p>';
  document.getElementById('featuredBox').innerHTML = '<div class="panel">' + msg + '</div>';
  document.getElementById('newList').innerHTML = msg;
  document.getElementById('hotList').innerHTML = msg;
  document.getElementById('recGrid').innerHTML = msg;
  document.getElementById('latestGrid').innerHTML = msg;
}
function loadHome() {
  // Answer the tap at once with a loading state, then a single API call.
  // (Before: two parallel /api/articles calls per switch and the UI sat on
  // stale content until both returned.)
  var loading = '<p class="meta">' + t('Đang tải bài viết…', 'Loading articles…') + '</p>';
  document.getElementById('featuredBox').innerHTML = '<div class="panel">' + loading + '</div>';
  document.getElementById('newList').innerHTML = loading;
  document.getElementById('hotList').innerHTML = loading;
  document.getElementById('recGrid').innerHTML = loading;
  document.getElementById('latestGrid').innerHTML = loading;
  api('/api/articles?lang=' + state.lang + '&limit=12' + (state.current !== 'all' ? '&category=' + encodeURIComponent(state.current) : '')).then(function (d) {
    if (!d.ok) { homeLoadError(); return; }
    renderHome(d);
    // The 9 newest are the first 9 of this same 12-item response — no second call.
    document.getElementById('latestGrid').innerHTML = d.items.slice(0, 9).map(cardHTML).join('') || '<p class="meta">' + t('Chưa có bài viết.', 'No articles yet.') + '</p>';
  }).catch(function () { homeLoadError(); });
}
function showView(name) {
  document.getElementById('homeView').hidden = name !== 'home';
  document.getElementById('articleView').hidden = name !== 'article';
  document.getElementById('accountView').hidden = name !== 'account';
}
function openModal(html) { document.getElementById('modalBox').innerHTML = html; document.getElementById('modalBack').classList.add('open'); }
function closeModal() { document.getElementById('modalBack').classList.remove('open'); }
document.getElementById('modalBack').addEventListener('click', function (e) { if (e.target === this) closeModal(); });
function coversExpect(a, e) {
  if (!a || !e) return false;
  if (e.scope === 'site' || e.scope === 'daypass') return true;
  if (e.scope === 'category') return e.scope_id === a.category_id;
  if (e.scope === 'article') return e.scope_id === a.id;
  return false;
}
function openArticle(slug, expect, attempt) {
  state.articleSlug = slug;
  attempt = attempt || 0;
  api('/api/articles/' + slug + '?lang=' + state.lang).then(function (d) {
    if (!d.ok) { toast(d.error || 'Không mở được bài.'); return; }
    if (!d.unlocked && expect && coversExpect(d.article, expect) && attempt < 3) {
      if (attempt === 0) toast(t('Đang đồng bộ quyền đọc, vui lòng đợi…', 'Syncing your access, please wait…'));
      setTimeout(function () { openArticle(slug, expect, attempt + 1); }, [700, 1500, 3000][attempt]);
      return;
    }
    showView('article');
    var a = d.article;
    var body = '<p class="meta"><button class="btn ghost" onclick="goHome()">← ' + t('Trang chủ', 'Home') + '</button> ' + esc(a.category_name) + ' · ' + fmtDay(a.published_at) + '</p>'
      + '<h1>' + esc(a.title) + '</h1><p class="meta">' + esc(authorLabel(a.author)) + (a.source_name ? ' · ' + t('Nguồn: ', 'Source: ') + esc(a.source_name) : '') + '</p>'
      + '<div style="margin:16px 0">' + coverHTML(a, '<span class="kicker">' + esc(a.category_name) + '</span>') + '</div>'
      + '<div class="article-body">' + esc(d.content).split('\\n').map(function (p) { return '<p>' + p + '</p>'; }).join('') + '</div>';
    if (!d.unlocked) {
      body += '<div class="paywall"><h3>' + t('Bài viết đã khóa', 'This article is locked') + '</h3>'
        + '<p class="meta">' + t('Bạn đang xem ', 'You are viewing ') + d.preview_percent + t('% nội dung miễn phí. Mở khóa để đọc toàn bộ bài.', '% free preview. Unlock to read the full article.') + '</p>'
        + '<div style="display:flex;gap:8px;justify-content:center;flex-wrap:wrap;margin-top:12px">'
        + d.offers.map(function (o, i) { return '<button class="btn' + (i > 0 ? ' secondary' : '') + '" onclick="showNotice(\\'' + a.slug + '\\', ' + i + ')">' + esc(o.label) + ' · ' + vnd(o.price) + '</button>'; }).join('')
        + '</div><div style="margin-top:12px"><button class="btn ghost" onclick="claimFree(\\'' + a.slug + '\\')">' + t('Dùng 1 lượt đọc miễn phí trong tháng', 'Use 1 free read this month') + '</button></div></div>';
    } else {
      body += '<div class="notice-box"><dl><dt>' + t('Quyền đọc', 'Access') + '</dt><dd>' + t('Đã mở khóa', 'Unlocked') + '</dd><dt>' + t('Hết hạn', 'Expires') + '</dt><dd>' + fmtDate(d.entitlement.expires_at) + ' (' + t('còn', 'left') + ' ' + d.entitlement.days_remaining + ' ' + t('ngày', 'days') + ')</dd></dl><p class="warn">' + t('Hết hạn, bài viết sẽ tự khóa lại với tài khoản của bạn.', 'When it expires, this article will lock again for your account.') + '</p></div>';
    }
    document.getElementById('articleBox').innerHTML = body;
    window.scrollTo({ top: 0 });
  });
}
function goHome() { showView('home'); loadHome(); }
function claimFree(slug) {
  api('/api/articles/' + slug + '/free-claim?lang=' + state.lang, { method: 'POST' }).then(function (d) {
    if (!d.ok) { toast(d.error || 'Không dùng được lượt miễn phí.'); return; }
    toast(t('Đã mở bài bằng lượt đọc miễn phí.', 'Opened with your free read.'));
    openArticle(slug, d.entitlement);
  });
}
function showNotice(slug, idx) {
  if (!state.user) { openAuth('login', function () { showNotice(slug, idx); }); return; }
  api('/api/articles/' + slug + '?lang=' + state.lang).then(function (d) {
    if (!d.ok) return;
    var o = d.offers[idx];
    var s = state.settings;
    var rows = '';
    if (s.popupShowPrice) rows += '<dt>' + t('Giá', 'Price') + '</dt><dd>' + vnd(o.price) + '</dd>';
    if (s.popupShowDays) rows += '<dt>' + t('Thời hạn đọc', 'Reading period') + '</dt><dd>' + (o.hours ? o.hours + ' ' + t('giờ', 'hours') : o.days + ' ' + t('ngày', 'days')) + '</dd>';
    rows += '<dt>' + t('Bắt đầu', 'Starts') + '</dt><dd>' + fmtDate(o.starts_at) + '</dd>';
    if (s.popupShowExpiry) rows += '<dt>' + t('Hết hạn', 'Expires') + '</dt><dd>' + fmtDate(o.expires_at) + '</dd>';
    openModal('<h2>' + t('Xác nhận mở khóa', 'Confirm unlock') + '</h2>'
      + '<p>' + esc(o.label) + ' — ' + esc(d.article.title) + '</p>'
      + '<div class="notice-box"><dl>' + rows + '</dl>'
      + (s.popupShowWarning ? '<p class="warn">' + t('Hết thời hạn, bài viết sẽ tự khóa lại với tài khoản của bạn. Bạn cần mua lại để đọc tiếp.', 'When it expires, the article will lock again for your account. You will need to buy again to keep reading.') + '</p>' : '')
      + '</div>'
      + '<p class="meta">' + t('Số dư ví của bạn: ', 'Your wallet balance: ') + '<b>' + vnd(state.user.wallet_balance) + '</b></p>'
      + '<div style="display:flex;gap:8px;flex-wrap:wrap"><button class="btn" onclick="payUnlock(\\'' + o.scope + '\\', \\'' + o.scope_id + '\\', \\'' + slug + '\\')">' + t('Xác nhận mua bằng ví', 'Confirm — pay with wallet') + '</button>'
      + (s.sepayConfigured ? '<button class="btn secondary" onclick="payGateway(\\'sepay\\', \\'' + o.scope + '\\', \\'' + o.scope_id + '\\', \\'' + slug + '\\')">' + t('Thanh toán qua SePay', 'Pay with SePay') + '</button>' : '')
      + '<button class="btn secondary" onclick="closeModal()"> ' + t('Để sau', 'Not now') + '</button></div>'
      + '<p class="meta" style="margin-top:12px">' + t('Chưa đủ tiền? ', 'Not enough balance? ') + '<a href="#" onclick="openWallet();return false;">' + t('Nạp ví ngay', 'Top up wallet') + '</a></p>');
  });
}
function setModalBusy(busy) { var btns = document.querySelectorAll('#modalBox .btn'); for (var i = 0; i < btns.length; i++) btns[i].disabled = busy; }
function payUnlock(scope, scopeId, slug) {
  if (state.unlocking) return;
  state.unlocking = true;
  setModalBusy(true);
  api('/api/unlock', { method: 'POST', body: JSON.stringify({ scope: scope, scope_id: scopeId, payment_method: 'wallet', lang: state.lang }) }).then(function (d) {
    state.unlocking = false; setModalBusy(false);
    if (!d.ok) { if (d.need_topup) { closeModal(); openWallet(); } toast(d.error || 'Mua không thành công.'); return; }
    closeModal();
    toast(d.already_unlocked ? t('Bạn đã mở khóa nội dung này rồi. Hạn đọc đến ', 'You already unlocked this. Access until ') + fmtDate(d.entitlement.expires_at) : t('Mở khóa thành công. Hạn đọc đến ', 'Unlocked. Access until ') + fmtDate(d.entitlement.expires_at));
    refreshMe();
    openArticle(slug, d.entitlement);
  });
}
function showSepayPayment(pay, onPaid) {
  // pay: { order_id, payment_code, amount, label, qr_url, bank, account, holder }
  var tries = 0;
  openModal('<h2>' + t('Thanh toán qua SePay', 'Pay with SePay') + '</h2>'
    + '<p>' + esc(pay.label || '') + ' — <b>' + vnd(pay.amount) + '</b></p>'
    + '<div style="text-align:center"><img src="' + esc(pay.qr_url) + '" alt="VietQR" style="max-width:280px;width:100%;border:1px solid var(--border);border-radius:12px" onerror="this.remove()"></div>'
    + '<div class="notice-box"><dl>'
    + '<dt>' + t('Ngân hàng', 'Bank') + '</dt><dd>' + esc(pay.bank || '') + '</dd>'
    + '<dt>' + t('Số tài khoản', 'Account') + '</dt><dd class="mono">' + esc(pay.account || '') + '</dd>'
    + (pay.holder ? '<dt>' + t('Chủ tài khoản', 'Account holder') + '</dt><dd>' + esc(pay.holder) + '</dd>' : '')
    + '<dt>' + t('Số tiền', 'Amount') + '</dt><dd><b>' + vnd(pay.amount) + '</b></dd>'
    + '<dt>' + t('Nội dung chuyển khoản', 'Transfer description') + '</dt><dd class="mono" id="sepayCode">' + esc(pay.payment_code) + '</dd>'
    + '<dt>' + t('Mã đơn', 'Order code') + '</dt><dd class="mono">' + esc(pay.order_id) + '</dd>'
    + '<dt>' + t('Trạng thái', 'Status') + '</dt><dd id="sepayStatus">' + t('Chờ thanh toán', 'Pending payment') + '</dd></dl>'
    + '<p class="warn">' + t('Giữ nguyên nội dung chuyển khoản ở trên — hệ thống tự mở khóa ngay khi nhận được tiền (thường trong 1–2 phút). Không sửa nội dung, không chuyển thừa/thiếu tiền.', 'Keep the transfer description exactly as shown — the system unlocks automatically once the money arrives (usually in 1–2 minutes). Do not edit the description or change the amount.') + '</p></div>'
    + '<div style="display:flex;gap:8px;flex-wrap:wrap"><button class="btn" id="sepayCheckBtn">' + t('Tôi đã chuyển khoản — kiểm tra ngay', 'I have transferred — check now') + '</button> '
    + '<button class="btn secondary" onclick="copySepayCode()">' + t('Sao chép nội dung', 'Copy description') + '</button> '
    + '<button class="btn ghost" onclick="closeModal()">' + t('Để sau', 'Not now') + '</button></div>');
  var check = function () {
    if (!document.getElementById('modalBack').classList.contains('open')) return;
    api('/api/orders/' + pay.order_id).then(function (d) {
      if (!d.ok || !d.order) return;
      if (d.order.status === 'paid') {
        closeModal();
        toast(t('Đã nhận được thanh toán. Mở khóa thành công.', 'Payment received. Unlocked.'));
        refreshMe();
        if (onPaid) onPaid();
        return;
      }
      var el = document.getElementById('sepayStatus');
      if (el) el.textContent = t('Chờ thanh toán', 'Pending payment') + ' · ' + new Date().toLocaleTimeString('vi-VN');
    });
  };
  document.getElementById('sepayCheckBtn').onclick = check;
  var timer = setInterval(function () {
    tries++;
    if (!document.getElementById('modalBack').classList.contains('open') || tries > 120) { clearInterval(timer); return; }
    check();
  }, 5000);
}
function copySepayCode() {
  var el = document.getElementById('sepayCode');
  if (!el) return;
  var txt = el.textContent;
  if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(txt).then(function () { toast(t('Đã sao chép nội dung chuyển khoản.', 'Transfer description copied.')); });
  else { var r = document.createRange(); r.selectNodeContents(el); var s = window.getSelection(); s.removeAllRanges(); s.addRange(r); }
}
function payGateway(method, scope, scopeId, slug) {
  if (state.unlocking) return;
  state.unlocking = true;
  setModalBusy(true);
  api('/api/unlock', { method: 'POST', body: JSON.stringify({ scope: scope, scope_id: scopeId, payment_method: method, lang: state.lang }) }).then(function (d) {
    state.unlocking = false; setModalBusy(false);
    if (!d.ok) { toast(d.error || t('Không tạo được đơn thanh toán.', 'Could not create the payment order.')); return; }
    if (d.requires_payment && d.qr_url) {
      showSepayPayment(d, function () { openArticle(slug); });
      refreshMe();
      return;
    }
    if (d.stub && d.requires_payment) {
      openModal('<h2>' + t('Thanh toán qua SePay', 'Pay with SePay') + '</h2>'
        + '<p>' + esc(d.label || '') + ' — ' + vnd(d.amount) + '</p>'
        + '<div class="notice-box"><dl><dt>' + t('Mã đơn', 'Order code') + '</dt><dd>' + esc(d.order_id) + '</dd><dt>' + t('Cổng', 'Gateway') + '</dt><dd>SePay (VietQR)</dd><dt>' + t('Trạng thái', 'Status') + '</dt><dd>' + t('Chờ thanh toán', 'Pending payment') + '</dd></dl>'
        + '<p class="warn">' + esc(d.message || '') + '</p></div>'
        + '<div style="display:flex;gap:8px;flex-wrap:wrap"><button class="btn" onclick="payUnlock(\\'' + scope + '\\', \\'' + scopeId + '\\', \\'' + slug + '\\')">' + t('Mua ngay bằng ví', 'Buy now with wallet') + '</button> '
        + '<button class="btn secondary" onclick="closeModal()"> ' + t('Để sau', 'Not now') + '</button></div>');
      refreshMe();
      return;
    }
    closeModal();
    toast(d.already_unlocked ? t('Bạn đã mở khóa nội dung này rồi. Hạn đọc đến ', 'You already unlocked this. Access until ') + fmtDate(d.entitlement.expires_at) : t('Mở khóa thành công. Hạn đọc đến ', 'Unlocked. Access until ') + fmtDate(d.entitlement.expires_at));
    refreshMe();
    openArticle(slug, d.entitlement);
  });
}
function openAuth(tab, after) {
  window._afterAuth = after || null;
  openModal('<h2>' + t('Đăng nhập / Đăng ký', 'Sign in / Register') + '</h2>'
    + '<div class="field"><label>Email</label><input id="authEmail" type="email" autocomplete="email" placeholder="ban@email.com"></div>'
    + '<div class="field"><label>' + t('Mật khẩu', 'Password') + '</label><input id="authPass" type="password" autocomplete="current-password" placeholder="Ít nhất 8 ký tự"></div>'
    + '<div class="field"><label>' + t('Tên hiển thị (chỉ khi đăng ký)', 'Display name (register only)') + '</label><input id="authName" type="text" placeholder="Tên của bạn"></div>'
    + '<div style="display:flex;gap:8px;flex-wrap:wrap"><button class="btn" onclick="doAuth(\\'login\\')">' + t('Đăng nhập', 'Sign in') + '</button>'
    + '<button class="btn secondary" onclick="doAuth(\\'register\\')">' + t('Đăng ký', 'Register') + '</button>'
    + '<button class="btn ghost" onclick="closeModal()">' + t('Đóng', 'Close') + '</button></div>'
    + '<p class="meta" id="authErr"></p>');
}
function doAuth(kind) {
  var email = document.getElementById('authEmail').value.trim();
  var pass = document.getElementById('authPass').value;
  var name = document.getElementById('authName').value.trim();
  api('/api/auth/' + kind, { method: 'POST', body: JSON.stringify({ email: email, password: pass, display_name: name, lang: state.lang }) }).then(function (d) {
    if (!d.ok) { document.getElementById('authErr').textContent = d.error || 'Lỗi.'; return; }
    closeModal(); document.getElementById('modalBox').innerHTML = '';
    refreshMe(); toast(t('Xin chào, ', 'Welcome, ') + (d.user.display_name || d.user.email));
    if (window._afterAuth) { var f = window._afterAuth; window._afterAuth = null; setTimeout(f, 150); }
  });
}
function openWallet() {
  if (!state.user) { openAuth('login', openWallet); return; }
  var sepay = state.settings.sepayConfigured;
  openModal('<h2>' + t('Nạp ví', 'Top up wallet') + '</h2>'
    + '<p class="meta">' + t('Số dư hiện tại: ', 'Current balance: ') + '<b>' + vnd(state.user.wallet_balance) + '</b></p>'
    + (sepay
      ? '<p class="meta">' + t('Quét mã VietQR để chuyển khoản — số dư được cộng ngay khi hệ thống nhận được tiền.', 'Scan the VietQR code to transfer — your balance is credited as soon as the money arrives.') + '</p>'
      : '<p class="warn">' + t('Chế độ thử nghiệm: nạp ví trong bản này chỉ cộng số dư mẫu, chưa trừ tiền thật. Bản chính thức sẽ xác nhận qua webhook SePay.', 'Demo mode: topping up here only adds sample balance; no real money is taken. Production confirms via the SePay webhook.') + '</p>')
    + '<div class="field"><label>' + t('Số tiền (tối thiểu ', 'Amount (minimum ') + vnd(state.settings.walletMinTopup) + ')</label><input id="topupAmount" type="number" min="20000" step="1000" value="100000"></div>'
    + (sepay
      ? '<button class="btn" onclick="doTopupSepay()">' + t('Nạp qua SePay (VietQR)', 'Top up with SePay (VietQR)') + '</button> '
      : '<button class="btn" onclick="doTopup()">' + t('Nạp ví', 'Top up') + '</button> ')
    + '<button class="btn ghost" onclick="closeModal()">' + t('Đóng', 'Close') + '</button>');
}
function doTopupSepay() { doTopup('sepay'); }
function doTopup(method) {
  var amount = parseInt(document.getElementById('topupAmount').value, 10);
  api('/api/wallet/topup', { method: 'POST', body: JSON.stringify({ amount: amount, payment_method: method || 'wallet', lang: state.lang }) }).then(function (d) {
    if (!d.ok) { toast(d.error || 'Nạp không thành công.'); return; }
    if (d.requires_payment && d.qr_url) { showSepayPayment(d, function () { toast(t('Đã nạp ví thành công.', 'Wallet topped up.')); }); return; }
    closeModal(); refreshMe(); toast(d.message || t('Đã nạp ví.', 'Wallet topped up.'));
  });
}
function openAccount() {
  if (!state.user) { openAuth('login', openAccount); return; }
  showView('account');
  api('/api/me/unlocks?lang=' + state.lang).then(function (d) {
    var html = '';
    (d.items || []).forEach(function (e) {
      html += '<li><span class="t">' + esc(e.label || (e.scope + ' · ' + e.scope_id)) + '</span><br><span class="m">'
        + (e.is_valid ? t('Còn ', 'Left ') + e.days_remaining + t(' ngày · hết hạn ', ' days · expires ') + fmtDate(e.expires_at) : t('Đã hết hạn · ', 'Expired · ') + fmtDate(e.expires_at))
        + ' · ' + vnd(e.price_paid) + '</span></li>';
    });
    document.getElementById('unlockList').innerHTML = html || '<li>' + t('Chưa có quyền đọc nào.', 'No access yet.') + '</li>';
  });
  api('/api/me/orders?lang=' + state.lang).then(function (d) {
    var html = '';
    (d.items || []).forEach(function (o) {
      html += '<li><span class="t">' + esc(o.label || o.type) + ' · ' + vnd(o.amount) + '</span><br><span class="m">' + esc(o.status_label || o.status) + ' · ' + esc(o.provider_label || o.payment_provider) + ' · ' + fmtDay(o.created_at) + ' · ' + esc(o.id) + '</span></li>';
    });
    document.getElementById('orderList').innerHTML = html || '<li>' + t('Chưa có đơn hàng.', 'No orders yet.') + '</li>';
  });
  document.getElementById('accountMeta').textContent = state.user.email + ' · ' + t('Số dư ví: ', 'Wallet: ') + vnd(state.user.wallet_balance) + ' · ' + t('Bài miễn phí còn lại trong tháng: ', 'Free reads left this month: ') + (state.user.free_remaining != null ? state.user.free_remaining : '?');
}
function refreshMe() {
  api('/api/auth/me').then(function (d) {
    state.user = d.user;
    var btn = document.getElementById('authBtn');
    var wb = document.getElementById('walletBtn');
    if (d.user) {
      btn.textContent = d.user.display_name || d.user.email;
      btn.onclick = openAccount;
      wb.hidden = false;
      wb.textContent = t('Ví: ', 'Wallet: ') + vnd(d.user.wallet_balance);
      wb.onclick = openWallet;
    } else {
      btn.textContent = t('Đăng nhập', 'Sign in');
      btn.onclick = function () { openAuth('login'); };
      wb.hidden = true;
    }
  });
}
function setLang(lang) {
  state.lang = lang;
  document.getElementById('langBtn').textContent = lang === 'vi' ? 'EN' : 'VI';
  document.getElementById('newTitle').textContent = t('Mới cập nhật', 'Newly updated');
  document.getElementById('hotTitle').textContent = t('Bài hot', 'Hot articles');
  document.getElementById('recTitle').textContent = t('Bài đề cử', 'Recommended');
  document.getElementById('priceTitle').textContent = t('Bảng giá mở khóa', 'Unlock pricing');
  document.getElementById('latestTitle').textContent = t('Bài mới nhất', 'Latest articles');
  document.getElementById('authBtn').textContent = state.user ? (state.user.display_name || state.user.email) : t('Đăng nhập', 'Sign in');
  var wb = document.getElementById('walletBtn');
  if (state.user) wb.textContent = t('Ví: ', 'Wallet: ') + vnd(state.user.wallet_balance);
  document.getElementById('accountTitle').textContent = t('Tài khoản của tôi', 'My account');
  document.getElementById('unlockTitle').textContent = t('Quyền đọc của bạn', 'Your access');
  document.getElementById('orderTitle').textContent = t('Lịch sử đơn hàng', 'Order history');
  document.getElementById('logoutBtn2').textContent = t('Đăng xuất', 'Sign out');
  document.getElementById('siteFoot').textContent = t('Shop Trick New — Tin tức trả phí. Bài lấy nguồn được viết lại và ghi nguồn rõ ràng. Nội dung đầy đủ chỉ hiển thị sau khi mở khóa và còn thời hạn.', 'Shop Trick New — Paywalled news. Sourced articles are rewritten with clear attribution. Full content is shown only after unlocking and while access is valid.');
  loadCategories();
  if (!document.getElementById('articleView').hidden && state.articleSlug) openArticle(state.articleSlug);
  else if (!document.getElementById('accountView').hidden && state.user) openAccount();
  else loadHome();
}
document.getElementById('langBtn').addEventListener('click', function () { setLang(state.lang === 'vi' ? 'en' : 'vi'); });
document.getElementById('logoutBtn2').addEventListener('click', function () {
  api('/api/auth/logout', { method: 'POST' }).then(function () { state.user = null; refreshMe(); goHome(); toast(t('Đã đăng xuất.', 'Signed out.')); });
});
function loadCategories() { api('/api/categories?lang=' + state.lang).then(function (d) { if (d.ok) { state.categories = d.items; renderNav(); } }); }
api('/api/settings/public').then(function (d) { if (d.ok) state.settings = d.settings; });
loadCategories();
refreshMe();
loadHome();
`;

// ------------------------------------------------------------------ router
function renderPage() {
  return '<!DOCTYPE html><html lang="vi"><head><meta charset="utf-8">'
    + '<meta name="viewport" content="width=device-width, initial-scale=1">'
    + '<title>Shop Trick New — Tin tức trả phí</title>'
    + '<meta name="description" content="Shop Trick New — tin tức trả phí: bài nổi bật, mới cập nhật, bài hot và bài đề cử. Mở khóa từng bài, từng danh mục hoặc toàn trang.">'
    + '<link rel="preconnect" href="https://fonts.googleapis.com">'
    + '<style>' + PAGE_CSS + '</style></head><body>'
    + PAGE_BODY
    + '<script>' + CLIENT_JS + '</' + 'script></body></html>';
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    if (url.pathname.startsWith('/api/')) {
      const settings = await getSettings(env);
      try {
        return await handleApi(env, request, url, settings);
      } catch (e) {
        console.error('[500]', url.pathname, e && e.stack ? e.stack : e);
        return json({ ok: false, error: 'Lỗi máy chủ. Vui lòng thử lại sau.', code: 'internal_error' }, 500);
      }
    }
    if (url.pathname === '/robots.txt') {
      return new Response('User-agent: *\nAllow: /\n', { headers: { ...SECURITY_HEADERS, 'Content-Type': 'text/plain' } });
    }
    if (url.pathname === '/' || url.pathname === '/vi' || url.pathname === '/en' || url.pathname.startsWith('/bai/') || url.pathname.startsWith('/article/')) {
      return new Response(renderPage(), { headers: { ...SECURITY_HEADERS, 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' } });
    }
    return new Response(renderPage(), { status: 200, headers: { ...SECURITY_HEADERS, 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' } });
  },
};
