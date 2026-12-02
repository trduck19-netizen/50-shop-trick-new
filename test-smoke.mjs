// Smoke test for Shop Trick New workers using node:sqlite as a D1 stand-in.
import { DatabaseSync } from 'node:sqlite';
import { readFileSync } from 'node:fs';
import { createHmac } from 'node:crypto';
import customer from './worker-customer.js';
import admin from './worker-admin.js';

const db = new DatabaseSync(':memory:');
db.exec(readFileSync(new URL('./schema.sql', import.meta.url), 'utf8'));
// SePay test config, seeded before the first request so the 30s settings
// cache picks it up (real VietQR flow with test secrets — no real money).
db.prepare("INSERT OR REPLACE INTO settings (key, value, updated_at) VALUES ('sepay_enabled', '1', '2026-12-02T00:00:00Z'), ('sepay_bank_account', '1017588888', '2026-12-02T00:00:00Z'), ('sepay_bank', 'Vietcombank', '2026-12-02T00:00:00Z'), ('sepay_account_holder', 'SHOP TRICK NEW', '2026-12-02T00:00:00Z'), ('sepay_payment_prefix', 'STN', '2026-12-02T00:00:00Z'), ('sepay_webhook_secret', 'test-sepay-secret-20261202', '2026-12-02T00:00:00Z'), ('sepay_webhook_api_key', 'test-sepay-apikey-20261202', '2026-12-02T00:00:00Z')").run();

class Stmt {
  constructor(d1, sql) { this.d1 = d1; this.sql = sql; this.params = []; }
  bind(...p) { this.params = p; return this; }
  first() { try { return this.d1.db.prepare(this.sql).get(...this.params) ?? null; } catch (e) { throw new Error('SQL first: ' + e.message + ' | ' + this.sql); } }
  all() { try { return { results: this.d1.db.prepare(this.sql).all(...this.params) }; } catch (e) { throw new Error('SQL all: ' + e.message + ' | ' + this.sql); } }
  run() { try { const r = this.d1.db.prepare(this.sql).run(...this.params); return { success: true, meta: { changes: r.changes } }; } catch (e) { throw new Error('SQL run: ' + e.message + ' | ' + this.sql); } }
}
class FakeD1 {
  constructor(db) { this.db = db; }
  prepare(sql) { return new Stmt(this, sql); }
  async batch(stmts) { const out = []; for (const s of stmts) out.push(s.run()); return out; }
}
const env = { DB: new FakeD1(db) };
const ctx = { waitUntil: (p) => { Promise.resolve(p).catch(() => {}); } };

let pass = 0, fail = 0;
function check(name, cond, extra) {
  if (cond) { pass++; console.log('PASS  ' + name); }
  else { fail++; console.log('FAIL  ' + name + (extra ? ' :: ' + extra : '')); }
}
async function call(worker, method, path, body, cookie, extraHeaders) {
  const headers = { 'Content-Type': 'application/json', ...(extraHeaders || {}) };
  if (cookie) headers.Cookie = cookie;
  const req = new Request('https://test' + path, { method, headers, body: body ? JSON.stringify(body) : undefined });
  const res = await worker.fetch(req, env, ctx);
  const text = await res.text();
  let data = null;
  try { data = JSON.parse(text); } catch { data = null; }
  return { status: res.status, data, text, setCookie: res.headers.get('set-cookie'), headers: res.headers };
}
function cookieFrom(setCookie, name) {
  if (!setCookie) return null;
  const m = setCookie.match(new RegExp(name + '=([^;]+)'));
  return m ? name + '=' + m[1] : null;
}

const SLUG = 'thi-truong-chung-khoan-sang-dau-thang-12';

// 1. health + public data
let r = await call(customer, 'GET', '/api/health');
check('customer health', r.status === 200 && r.data.ok);
r = await call(customer, 'GET', '/api/categories?lang=vi');
check('5 categories seeded', r.status === 200 && r.data.items.length === 5, JSON.stringify(r.data));
r = await call(customer, 'GET', '/api/articles?lang=vi&limit=12');
check('12 articles seeded', r.status === 200 && r.data.items.length === 12, 'got ' + (r.data.items || []).length);
check('featured article present', (r.data.items || []).some(a => a.is_featured));
check('exactly 3 recommended in seed', (r.data.items || []).filter(a => a.is_recommended).length === 3);
r = await call(customer, 'GET', '/api/settings/public');
check('public settings prices', r.status === 200 && r.data.settings.priceArticleRegular === 5000 && r.data.settings.priceSiteMonth === 99000);
check('public settings say SePay configured', r.data.settings.sepayConfigured === true && r.data.settings.sepayBankAccount === '1017588888', JSON.stringify(r.data.settings));
check('public settings never leak SePay secrets', r.data.settings.sepay_webhook_secret === undefined && r.data.settings.sepay_webhook_api_key === undefined && r.data.settings.sepay_api_token === undefined, JSON.stringify(r.data.settings));

// 2. paywall: anonymous gets excerpt only (~20%), locked flag, offers with expiry
r = await call(customer, 'GET', '/api/articles/' + SLUG + '?lang=vi');
check('anonymous article locked', r.status === 200 && r.data.content_locked === true && r.data.unlocked === false);
check('anonymous gets only excerpt', r.data.content.length < 400, 'len=' + r.data.content.length);
check('unlock offers include expiry', r.data.offers && r.data.offers[0].expires_at && new Date(r.data.offers[0].expires_at) > new Date());
check('no full content leaked anonymously', !r.data.content.includes('kịch bản tích cực') && !r.data.content.includes('Ba kịch bản'));

// 3. register + free claim
r = await call(customer, 'POST', '/api/auth/register', { email: 'docgia@test.vn', password: 'matkhau123', display_name: 'Doc Gia' });
check('register works', r.status === 201 && r.data.ok, JSON.stringify(r.data));
const userCookie = cookieFrom(r.setCookie, 'stn_session');
check('register sets session cookie', !!userCookie);
r = await call(customer, 'POST', '/api/articles/' + SLUG + '/free-claim', null, userCookie);
check('free claim works', r.status === 200 && r.data.ok, JSON.stringify(r.data));
r = await call(customer, 'GET', '/api/articles/' + SLUG + '?lang=vi', null, userCookie);
check('free claim unlocks full content', r.data.unlocked === true && r.data.content.includes('kịch bản'));

// 4. second user: wallet top-up stub + wallet unlock + expiry + my unlocks
r = await call(customer, 'POST', '/api/auth/register', { email: 'docgia2@test.vn', password: 'matkhau123', display_name: 'Doc Gia 2' });
const c2 = cookieFrom(r.setCookie, 'stn_session');
r = await call(customer, 'POST', '/api/wallet/topup', { amount: 100000 }, c2);
check('wallet top-up stub', r.status === 200 && r.data.balance === 100000, JSON.stringify(r.data));
r = await call(customer, 'POST', '/api/unlock', { scope: 'article', scope_id: 'art-02', payment_method: 'wallet' }, c2);
check('wallet unlock article', r.status === 200 && r.data.ok && r.data.entitlement.expires_at, JSON.stringify(r.data));
const expDays = (new Date(r.data.entitlement.expires_at) - Date.now()) / 86400000;
check('article entitlement ~30 days', expDays > 29 && expDays <= 30, 'days=' + expDays.toFixed(2));
r = await call(customer, 'GET', '/api/articles/ai-tren-dien-thoai-gia-re?lang=vi', null, c2);
check('unlocked article returns full body', r.data.unlocked === true && r.data.content.length > 500);
r = await call(customer, 'GET', '/api/me/unlocks', null, c2);
check('my unlocks lists entitlement with days remaining', r.status === 200 && r.data.items.length === 1 && r.data.items[0].days_remaining === 30, JSON.stringify(r.data.items));
r = await call(customer, 'POST', '/api/unlock', { scope: 'article', scope_id: 'art-03', payment_method: 'wallet' }, c2);
check('second unlock deducts wallet (100000-5000-5000)', r.status === 200 && r.data.balance === 90000, 'balance=' + r.data.balance);
r = await call(customer, 'POST', '/api/unlock', { scope: 'site', scope_id: 'site', payment_method: 'wallet' }, c2);
check('insufficient wallet rejected', r.status === 402 && r.data.need_topup === true);

// 5. expired entitlement auto-locks (insert an expired one directly)
const u2 = db.prepare('SELECT id FROM users WHERE email=?').get('docgia2@test.vn');
db.prepare("INSERT INTO entitlements (id, user_id, scope, scope_id, price_paid, payment_method, starts_at, expires_at, created_at) VALUES ('ent-expired',?,'article','art-04',5000,'wallet','2026-11-01T00:00:00Z','2026-11-02T00:00:00Z','2026-11-01T00:00:00Z')").run(u2.id);
r = await call(customer, 'GET', '/api/articles/gia-vang-trong-nuoc-bien-dong?lang=vi', null, c2);
check('expired entitlement auto-locks article', r.data.unlocked === false && r.data.content_locked === true);

// 6. wrong password + locked article stays locked for anonymous
r = await call(customer, 'POST', '/api/auth/login', { email: 'docgia@test.vn', password: 'sai-mat-khau' });
check('wrong password rejected', r.status === 401);

// 7. admin: setup -> login -> stats -> API key lifecycle
r = await call(admin, 'GET', '/api/admin/setup-status');
check('admin setup needed at first', r.data.needs_setup === true);
r = await call(admin, 'POST', '/api/admin/setup', { email: 'admin@shoptricknew.vn', password: 'mat-khau-quan-tri-123' });
check('first admin setup works', r.status === 201 && r.data.ok, JSON.stringify(r.data));
r = await call(admin, 'POST', '/api/admin/setup', { email: 'admin2@shoptricknew.vn', password: 'mat-khau-quan-tri-123' });
check('second setup blocked', r.status === 403);
r = await call(admin, 'POST', '/api/admin/login', { email: 'admin@shoptricknew.vn', password: 'mat-khau-quan-tri-123' });
check('admin login works', r.status === 200 && r.data.ok, JSON.stringify(r.data));
const adminCookie = cookieFrom(r.setCookie, 'stn_admin_session');
check('admin session cookie set', !!adminCookie);
r = await call(admin, 'GET', '/api/admin/stats', null, adminCookie);
check('admin stats', r.status === 200 && r.data.stats.readers === 2, JSON.stringify(r.data.stats));
r = await call(admin, 'POST', '/api/admin/api-keys', { name: 'Tool test', scopes: ['admin:full'] }, adminCookie);
check('API key created, shown once', r.status === 201 && r.data.key && r.data.key.startsWith('stn_'), JSON.stringify(r.data));
const apiKey = r.data.key;
r = await call(admin, 'GET', '/api/admin/api-keys', null, adminCookie);
check('API key list never exposes hash or raw key', r.status === 200 && r.data.items.length === 1 && !r.data.items[0].key_hash && !r.data.items[0].key, JSON.stringify(r.data.items));
const stored = db.prepare('SELECT key_hash, key_prefix FROM api_keys').get();
import { createHash } from 'node:crypto';
check('stored key is SHA-256 hash of raw key', stored.key_hash === createHash('sha256').update(apiKey).digest('hex'));
// Only the 12-char prefix is stored for identification; the full key and
// everything beyond the prefix must never appear in the DB.
const dumped = JSON.stringify(db.prepare('SELECT * FROM api_keys').all());
check('raw key not stored anywhere', !dumped.includes(apiKey) && !dumped.includes(apiKey.slice(12)));
r = await call(admin, 'GET', '/api/admin/articles', null, null, { 'X-API-Key': apiKey });
check('API key grants full admin read', r.status === 200 && r.data.items.length === 12, JSON.stringify(r.data).slice(0, 200));
r = await call(admin, 'POST', '/api/admin/api-keys/' + db.prepare('SELECT id FROM api_keys').get().id + '/revoke', null, adminCookie);
check('API key revoke works', r.status === 200 && r.data.ok);
r = await call(admin, 'GET', '/api/admin/articles', null, null, { 'X-API-Key': apiKey });
check('revoked key rejected', r.status === 401);
r = await call(admin, 'GET', '/api/admin/stats');
check('admin API without auth rejected', r.status === 401);

// 8. HTML pages serve
r = await call(customer, 'GET', '/');
check('customer HTML serves', r.status === 200 && r.text.includes('Shop Trick') && r.text.includes('catNav'));
r = await call(admin, 'GET', '/');
check('admin HTML serves', r.status === 200 && r.text.includes('Shop Trick') && r.text.includes('API Key'));

// 9. login hardening: legacy hash migrates to PBKDF2; 5 failures -> 429
const legacySalt = 'a1b2c3d4e5f60718293a4b5c6d7e8f90';
const legacyHash = createHash('sha256').update(legacySalt + ':' + 'matkhau-cu-123').digest('hex');
db.prepare("INSERT INTO users (id, email, password_hash, password_salt, display_name, role, status, wallet_balance, created_at, updated_at) VALUES ('usr_legacy', 'cu@test.vn', ?, ?, 'Cu', 'reader', 'active', 0, '2026-12-02T00:00:00Z', '2026-12-02T00:00:00Z')").run(legacyHash, legacySalt);
r = await call(customer, 'POST', '/api/auth/login', { email: 'cu@test.vn', password: 'matkhau-cu-123' });
check('legacy SHA-256 hash still logs in', r.status === 200 && r.data.ok, JSON.stringify(r.data));
const migrated = db.prepare('SELECT password_hash FROM users WHERE email=?').get('cu@test.vn');
check('legacy hash migrated to PBKDF2', migrated.password_hash.startsWith('pbkdf2$100000$'), migrated.password_hash.slice(0, 20));
r = await call(customer, 'POST', '/api/auth/login', { email: 'cu@test.vn', password: 'matkhau-cu-123' });
check('migrated PBKDF2 hash logs in again', r.status === 200 && r.data.ok);
r = await call(customer, 'POST', '/api/auth/register', { email: 'khoa@test.vn', password: 'matkhau123', display_name: 'Khoa' });
check('rate-limit test user registered', r.status === 201);
for (let i = 0; i < 5; i++) {
  r = await call(customer, 'POST', '/api/auth/login', { email: 'khoa@test.vn', password: 'sai-' + i });
  check('rate-limit failure ' + (i + 1) + ' returns 401', r.status === 401, 'status=' + r.status);
}
r = await call(customer, 'POST', '/api/auth/login', { email: 'khoa@test.vn', password: 'matkhau123' });
check('6th attempt (correct password) returns 429 while locked', r.status === 429, 'status=' + r.status + ' ' + JSON.stringify(r.data));
r = await call(customer, 'POST', '/api/auth/login', { email: 'khoa@test.vn', password: 'sai-nua' });
check('further wrong attempt while locked returns 429', r.status === 429);
db.prepare("UPDATE login_attempts SET window_start = ? WHERE key = 'email:khoa@test.vn'").run(new Date(Date.now() - 16 * 60 * 1000).toISOString());
r = await call(customer, 'POST', '/api/auth/login', { email: 'khoa@test.vn', password: 'matkhau123' });
check('login works again after window expires', r.status === 200 && r.data.ok, JSON.stringify(r.data));

// 10. F3 duplicate purchase + F5 security headers + F6 generic 500
r = await call(customer, 'POST', '/api/unlock', { scope: 'article', scope_id: 'art-02', payment_method: 'wallet' }, c2);
check('re-buying an unlocked article returns already_unlocked', r.status === 200 && r.data.ok && r.data.already_unlocked === true, JSON.stringify(r.data));
check('re-buy does not charge the wallet', r.data.balance === 90000, 'balance=' + r.data.balance);
const entCount = db.prepare("SELECT COUNT(*) AS n FROM entitlements WHERE user_id=? AND scope='article' AND scope_id='art-02'").get(u2.id);
check('no duplicate entitlement created', entCount.n === 1, 'n=' + entCount.n);
const ordersBefore = db.prepare("SELECT COUNT(*) AS n FROM orders WHERE user_id=? AND scope='article' AND scope_id='art-02'").get(u2.id).n;
r = await call(customer, 'POST', '/api/unlock', { scope: 'article', scope_id: 'art-02', payment_method: 'sepay' }, c2);
check('re-buy via gateway also returns already_unlocked', r.status === 200 && r.data.ok && r.data.already_unlocked === true, JSON.stringify(r.data));
const ordersAfter = db.prepare("SELECT COUNT(*) AS n FROM orders WHERE user_id=? AND scope='article' AND scope_id='art-02'").get(u2.id).n;
check('re-buy via gateway creates no pending order', ordersAfter === ordersBefore, 'before=' + ordersBefore + ' after=' + ordersAfter);
r = await call(customer, 'GET', '/');
check('HTML carries CSP header', (r.headers.get('content-security-policy') || '').includes("frame-ancestors 'none'"), String(r.headers.get('content-security-policy')));
check('HTML carries X-Frame-Options + nosniff', r.headers.get('x-frame-options') === 'DENY' && r.headers.get('x-content-type-options') === 'nosniff');
r = await call(customer, 'GET', '/api/health');
check('API carries CSP + nosniff headers', (r.headers.get('content-security-policy') || '').includes("frame-ancestors 'none'") && r.headers.get('x-content-type-options') === 'nosniff');
r = await call(admin, 'GET', '/');
check('admin HTML carries CSP header', (r.headers.get('content-security-policy') || '').includes("frame-ancestors 'none'"));
r = await call(customer, 'GET', '/api/auth/me', null, null, { Cookie: 'stn_session=%E0%A4%A' });
check('malformed cookie ignored, no crash', r.status === 200 && r.data.ok && r.data.user === null, 'status=' + r.status + ' ' + JSON.stringify(r.data));

// 11. F4 CSRF origin check, F8 allowlist, F9 session-only keys, F11 single
// session, F13 free-claim limit, F14 settings validation, F15 view dedupe
r = await call(customer, 'POST', '/api/auth/register', { email: 'csrf@test.vn', password: 'matkhau123', display_name: 'Csrf' });
const csrfCookie = cookieFrom(r.setCookie, 'stn_session');
check('csrf test user registered', r.status === 201 && !!csrfCookie);
r = await call(customer, 'POST', '/api/articles/ai-tren-dien-thoai-gia-re/free-claim', null, csrfCookie, { Origin: 'https://evil.example.com' });
check('cross-origin POST with session rejected (F4)', r.status === 403, 'status=' + r.status + ' ' + JSON.stringify(r.data));
r = await call(customer, 'POST', '/api/articles/ai-tren-dien-thoai-gia-re/free-claim', null, csrfCookie, { Origin: 'https://test' });
check('same-origin POST allowed (F4)', r.status === 200 && r.data.ok, JSON.stringify(r.data));
r = await call(customer, 'POST', '/api/articles/gia-vang-trong-nuoc-bien-dong/free-claim', null, csrfCookie);
check('POST without Origin allowed for API clients (F4)', r.status === 200 && r.data.ok, JSON.stringify(r.data));
r = await call(admin, 'PUT', '/api/admin/settings', { recommended_count: 3 }, adminCookie, { Origin: 'https://evil.example.com' });
check('cross-origin admin POST rejected (F4)', r.status === 403, 'status=' + r.status);
r = await call(admin, 'POST', '/api/admin/api-keys', { name: 'IP Test', scopes: ['admin:full'], ip_allowlist: '1.2.3.4' }, adminCookie);
check('key with IP allowlist created via session', r.status === 201 && r.data.key, JSON.stringify(r.data));
const ipKey = r.data.key;
const ipKeyId = r.data.id;
r = await call(admin, 'GET', '/api/admin/articles', null, null, { 'X-API-Key': ipKey });
check('allowlisted key without IP header rejected (F8)', r.status === 401, 'status=' + r.status);
r = await call(admin, 'GET', '/api/admin/articles', null, null, { 'X-API-Key': ipKey, 'CF-Connecting-IP': '5.6.7.8' });
check('allowlisted key from wrong IP rejected (F8)', r.status === 401, 'status=' + r.status);
r = await call(admin, 'GET', '/api/admin/articles', null, null, { 'X-API-Key': ipKey, 'CF-Connecting-IP': '1.2.3.4' });
check('allowlisted key from allowed IP works (F8)', r.status === 200 && r.data.items.length === 12, 'status=' + r.status);
r = await call(admin, 'POST', '/api/admin/api-keys', { name: 'Nope', scopes: ['admin:full'] }, null, { 'X-API-Key': ipKey, 'CF-Connecting-IP': '1.2.3.4' });
check('API key cannot create another key (F9)', r.status === 403, 'status=' + r.status + ' ' + JSON.stringify(r.data));
r = await call(admin, 'POST', '/api/admin/api-keys/' + ipKeyId + '/revoke', null, null, { 'X-API-Key': ipKey, 'CF-Connecting-IP': '1.2.3.4' });
check('API key cannot revoke a key (F9)', r.status === 403, 'status=' + r.status);
r = await call(admin, 'DELETE', '/api/admin/api-keys/' + ipKeyId, null, null, { 'X-API-Key': ipKey, 'CF-Connecting-IP': '1.2.3.4' });
check('API key cannot delete a key (F9)', r.status === 403, 'status=' + r.status);
r = await call(admin, 'GET', '/api/admin/api-keys', null, null, { 'X-API-Key': ipKey, 'CF-Connecting-IP': '1.2.3.4' });
check('API key can still list keys (F9 read-only)', r.status === 200 && r.data.items.length >= 2, 'status=' + r.status);
r = await call(customer, 'POST', '/api/auth/register', { email: 'phien@test.vn', password: 'matkhau123', display_name: 'Phien' });
const sesA = cookieFrom(r.setCookie, 'stn_session');
r = await call(customer, 'POST', '/api/auth/login', { email: 'phien@test.vn', password: 'matkhau123' });
const sesB = cookieFrom(r.setCookie, 'stn_session');
r = await call(customer, 'GET', '/api/auth/me', null, sesA);
check('older session dies after re-login (F11)', r.status === 200 && r.data.user === null, JSON.stringify(r.data));
r = await call(customer, 'GET', '/api/auth/me', null, sesB);
check('newest session stays alive (F11)', r.status === 200 && r.data.user && r.data.user.email === 'phien@test.vn', JSON.stringify(r.data));
const phienId = db.prepare('SELECT id FROM users WHERE email=?').get('phien@test.vn').id;
db.prepare("INSERT INTO sessions (id, user_id, token_hash, expires_at, user_agent, created_at) VALUES ('ses-expired', ?, 'deadbeef', '2026-01-01T00:00:00Z', '', '2026-01-01T00:00:00Z')").run(phienId);
r = await call(customer, 'POST', '/api/auth/login', { email: 'phien@test.vn', password: 'matkhau123' });
check('expired sessions cleaned on login (F11)', db.prepare("SELECT COUNT(*) AS n FROM sessions WHERE id='ses-expired'").get().n === 0);
db.prepare("UPDATE users SET free_articles_used = 2 WHERE email = 'docgia@test.vn'").run();
r = await call(customer, 'POST', '/api/articles/ai-tren-dien-thoai-gia-re/free-claim', null, userCookie);
check('free claim at 2/3 succeeds (F13)', r.status === 200 && r.data.ok, JSON.stringify(r.data));
r = await call(customer, 'POST', '/api/articles/gia-vang-trong-nuoc-bien-dong/free-claim', null, userCookie);
check('free claim past the limit rejected (F13)', r.status === 402, 'status=' + r.status + ' ' + JSON.stringify(r.data));
check('free counter stays at 3, never 4 (F13)', db.prepare("SELECT free_articles_used AS n FROM users WHERE email='docgia@test.vn'").get().n === 3);
r = await call(admin, 'PUT', '/api/admin/settings', { recommended_count: 999 }, adminCookie);
check('recommended_count 999 rejected (F14)', r.status === 400, 'status=' + r.status + ' ' + JSON.stringify(r.data));
r = await call(admin, 'PUT', '/api/admin/settings', { cai_dat_la_xyz: '1' }, adminCookie);
check('unknown setting key ignored (F14)', r.status === 200 && r.data.updated === 0, JSON.stringify(r.data));
r = await call(admin, 'PUT', '/api/admin/settings', { recommended_count: 5 }, adminCookie);
check('recommended_count 5 accepted (F14)', r.status === 200 && r.data.updated === 1, JSON.stringify(r.data));
r = await call(admin, 'GET', '/api/admin/settings', null, adminCookie);
check('recommended_count stored as 5 (F14)', r.data.settings.recommended_count === '5', JSON.stringify(r.data.settings));
r = await call(admin, 'PUT', '/api/admin/settings', { recommended_count: 3 }, adminCookie);
const viewsBefore = db.prepare("SELECT view_count AS n FROM articles WHERE slug=?").get(SLUG).n;
r = await call(customer, 'GET', '/api/articles/' + SLUG + '?lang=vi');
const viewedCookie = r.setCookie;
check('first view sets stn_viewed cookie (F15)', !!viewedCookie && viewedCookie.includes('stn_viewed='), String(viewedCookie));
const viewsAfter1 = db.prepare("SELECT view_count AS n FROM articles WHERE slug=?").get(SLUG).n;
check('first view increments once (F15)', viewsAfter1 === viewsBefore + 1, 'before=' + viewsBefore + ' after=' + viewsAfter1);
r = await call(customer, 'GET', '/api/articles/' + SLUG + '?lang=vi', null, viewedCookie);
const viewsAfter2 = db.prepare("SELECT view_count AS n FROM articles WHERE slug=?").get(SLUG).n;
check('second view from same browser not counted (F15)', viewsAfter2 === viewsAfter1, 'after1=' + viewsAfter1 + ' after2=' + viewsAfter2);

// 12. Typography / readability (user report 2026-12-02): code-level checks
// that the fixes landed in both workers' CSS/JS.
const custSrc = readFileSync(new URL('./customer/worker.js', import.meta.url), 'utf8');
const admSrc = readFileSync(new URL('./admin/worker.js', import.meta.url), 'utf8');
check('customer muted text darkened', custSrc.includes('--muted:#57534a'));
check('customer meta text 14px', custSrc.includes('.meta{font-size:14px'));
check('customer card excerpt 15px', custSrc.includes('.card-body p{color:var(--muted);font-size:15px'));
check('customer hero excerpt 16px', custSrc.includes('.hero-body p{color:var(--muted);font-size:16px'));
check('customer article column narrowed to 680px', custSrc.includes('.article-view{padding:24px 0 40px;max-width:680px}'));
check('admin muted text darkened', admSrc.includes('--muted:#57534a'));
check('admin body 16px/1.6', admSrc.includes('font-size:16px;line-height:1.6;'));
check('admin table 15px', admSrc.includes('table{width:100%;border-collapse:collapse;font-size:15px}'));
check('admin badge has flex gap (no overlap)', admSrc.includes('.badge{display:inline-flex;align-items:center;gap:4px'));
check('admin articles table no-wrap rule', admSrc.includes('.articles td:nth-child(4),.articles td:last-child{white-space:nowrap}'));
check('admin articles table carries the class', admSrc.includes("'<table class=\"articles\"><tr><th>Tiêu đề</th>"));
check('login card not re-shown after entering app', admSrc.includes("if (document.getElementById('appView').hidden) document.getElementById('loginView').hidden = false;"));

// 13. Speed: settings cache, one entitlements query per list, one call/switch
r = await call(customer, 'GET', '/api/settings/public');
check('public settings price 5000', r.data.settings.priceArticleRegular === 5000, JSON.stringify(r.data.settings));
db.prepare("UPDATE settings SET value='777' WHERE key='price_article_regular'").run();
r = await call(customer, 'GET', '/api/settings/public');
check('settings cached (DB change not visible until TTL)', r.data.settings.priceArticleRegular === 5000, JSON.stringify(r.data.settings));
db.prepare("UPDATE settings SET value='5000' WHERE key='price_article_regular'").run();
r = await call(customer, 'POST', '/api/auth/register', { email: 'quyen@test.vn', password: 'matkhau123', display_name: 'Quyen' });
const qCookie = cookieFrom(r.setCookie, 'stn_session');
const qId = db.prepare('SELECT id FROM users WHERE email=?').get('quyen@test.vn').id;
db.prepare("INSERT INTO entitlements (id, user_id, scope, scope_id, price_paid, payment_method, starts_at, expires_at, order_id, created_at) VALUES ('ent-cat-test', ?, 'category', 'cat-kinh-te', 0, 'test', '2026-12-01T00:00:00Z', '2027-01-01T00:00:00Z', NULL, '2026-12-01T00:00:00Z')").run(qId);
r = await call(customer, 'GET', '/api/articles?lang=vi&category=kinh-te', null, qCookie);
check('category entitlement unlocks its category in the list', r.data.items.length > 0 && r.data.items.every(a => a.unlocked), JSON.stringify(r.data.items.map(a => [a.slug, a.unlocked])));
r = await call(customer, 'GET', '/api/articles?lang=vi&category=cong-nghe', null, qCookie);
check('other categories stay locked', r.data.items.length > 0 && r.data.items.every(a => !a.unlocked), JSON.stringify(r.data.items.map(a => [a.slug, a.unlocked])));
db.prepare("INSERT INTO entitlements (id, user_id, scope, scope_id, price_paid, payment_method, starts_at, expires_at, order_id, created_at) VALUES ('ent-site-test', ?, 'site', '', 0, 'test', '2026-12-01T00:00:00Z', '2027-01-01T00:00:00Z', NULL, '2026-12-01T00:00:00Z')").run(qId);
r = await call(customer, 'GET', '/api/articles?lang=vi&limit=12', null, qCookie);
check('site entitlement unlocks everything in the list', r.data.items.length === 12 && r.data.items.every(a => a.unlocked), 'unlocked=' + r.data.items.filter(a => a.unlocked).length);
const custSrc13 = readFileSync(new URL('./customer/worker.js', import.meta.url), 'utf8');
check('no second articles call per switch', !custSrc13.includes('loadLatest'));
check('latest grid rendered from the same response', custSrc13.includes('d.items.slice(0, 9).map(cardHTML)'));
check('loading state shown on switch', custSrc13.includes('Đang tải bài viết'));
check('list thumbnails use w=800', custSrc13.includes("a.image_url.replace('w=1200', 'w=800')"));
check('settings cache present', custSrc13.includes('settingsCache') && custSrc13.includes('Date.now() - settingsCache.at < 30000'));

// 14. SePay: real VietQR + webhook (test config seeded at the top)
r = await call(customer, 'POST', '/api/auth/register', { email: 'sepay@test.vn', password: 'matkhau123', display_name: 'SePay' });
const sCookie = cookieFrom(r.setCookie, 'stn_session');
r = await call(customer, 'POST', '/api/unlock', { scope: 'article', scope_id: 'art-03', payment_method: 'sepay', lang: 'vi' }, sCookie);
check('sepay unlock returns QR + payment code', r.data.ok && r.data.requires_payment && r.data.qr_url && r.data.qr_url.includes('qr.sepay.vn/img?') && r.data.qr_url.includes('acc=1017588888') && r.data.qr_url.includes('des=' + r.data.payment_code), JSON.stringify(r.data));
const payCode = r.data.payment_code;
check('payment code format STN + date + digits', /^STN\d{10}$/.test(payCode), payCode);
const sOrderId = r.data.order_id;
const sOrder = db.prepare('SELECT * FROM orders WHERE id=?').get(sOrderId);
check('sepay order pending with payment code', sOrder && sOrder.status === 'pending' && sOrder.payment_code === payCode, JSON.stringify(sOrder));
function sepayPayload(id, code, amount, extra) { return { id, gateway: 'Vietcombank', transactionDate: '2026-12-02 12:00:00', accountNumber: '1017588888', subAccount: '', code, content: code + ' chuyen tien', transferType: 'in', description: 'NGUYEN VAN A chuyen tien', transferAmount: amount, accumulated: 100000000, referenceCode: 'FT261202000001', ...(extra || {}) }; }
function signSepay(payload) { const ts = String(Math.floor(Date.now() / 1000)); const raw = JSON.stringify(payload); const sig = 'sha256=' + createHmac('sha256', 'test-sepay-secret-20261202').update(ts + '.' + raw).digest('hex'); return { headers: { 'X-SePay-Signature': sig, 'X-SePay-Timestamp': ts } }; }
// bad signature -> 401, order stays pending
let p1 = sepayPayload(900001, payCode, 5000);
let s1 = signSepay(p1);
r = await call(customer, 'POST', '/api/webhooks/sepay', p1, null, { 'X-SePay-Signature': 'sha256=deadbeef', 'X-SePay-Timestamp': s1.headers['X-SePay-Timestamp'] });
check('webhook with bad signature is rejected', r.status === 401, r.status + ' ' + r.text);
check('order still pending after bad webhook', db.prepare('SELECT status FROM orders WHERE id=?').get(sOrderId).status === 'pending');
// valid HMAC webhook -> paid + entitlement
r = await call(customer, 'POST', '/api/webhooks/sepay', p1, null, s1.headers);
check('webhook with valid HMAC is accepted', r.status === 200 && r.data.success === true, r.status + ' ' + r.text);
check('order paid after webhook', db.prepare('SELECT status FROM orders WHERE id=?').get(sOrderId).status === 'paid');
check('entitlement created by webhook', !!db.prepare("SELECT id FROM entitlements WHERE order_id=? AND scope='article' AND scope_id='art-03'").get(sOrderId));
r = await call(customer, 'GET', '/api/articles/meo-tiet-kiem-dien-mua-nong?lang=vi', null, sCookie);
check('article unlocked after SePay payment', r.data.unlocked === true && r.data.content.length > 400, 'unlocked=' + r.data.unlocked + ' len=' + (r.data.content || '').length);
// replay the same transaction id -> 200, no duplicate entitlement
r = await call(customer, 'POST', '/api/webhooks/sepay', p1, null, s1.headers);
check('webhook replay is a harmless duplicate', r.status === 200 && r.data.success === true, r.status + ' ' + r.text);
check('no duplicate entitlement on replay', db.prepare('SELECT COUNT(*) c FROM entitlements WHERE order_id=?').get(sOrderId).c === 1);
// amount mismatch -> stays pending (new order)
r = await call(customer, 'POST', '/api/unlock', { scope: 'article', scope_id: 'art-02', payment_method: 'sepay', lang: 'vi' }, sCookie);
const sOrderId2 = r.data.order_id, payCode2 = r.data.payment_code;
const p2 = sepayPayload(900002, payCode2, 4999);
const s2 = signSepay(p2);
r = await call(customer, 'POST', '/api/webhooks/sepay', p2, null, s2.headers);
check('amount mismatch does not fulfill', r.status === 200 && db.prepare('SELECT status FROM orders WHERE id=?').get(sOrderId2).status === 'pending', r.status + ' ' + r.text);
// API-key auth works too
const p3 = sepayPayload(900003, payCode2, 5000);
r = await call(customer, 'POST', '/api/webhooks/sepay', p3, null, { Authorization: 'Apikey test-sepay-apikey-20261202' });
check('webhook with API key auth is accepted', r.status === 200 && r.data.success === true, r.status + ' ' + r.text);
check('second order paid via API-key webhook', db.prepare('SELECT status FROM orders WHERE id=?').get(sOrderId2).status === 'paid');
// wallet top-up via SePay -> QR -> webhook credits wallet
r = await call(customer, 'POST', '/api/wallet/topup', { amount: 100000, payment_method: 'sepay', lang: 'vi' }, sCookie);
check('sepay top-up returns QR', r.data.ok && r.data.requires_payment && r.data.qr_url && r.data.payment_code, JSON.stringify(r.data));
const topCode = r.data.payment_code, topOrderId = r.data.order_id;
const p4 = sepayPayload(900004, topCode, 100000);
const s4 = signSepay(p4);
r = await call(customer, 'POST', '/api/webhooks/sepay', p4, null, s4.headers);
check('top-up webhook accepted', r.status === 200 && r.data.success === true, r.status + ' ' + r.text);
check('wallet credited by SePay top-up', db.prepare('SELECT wallet_balance FROM users WHERE email=?').get('sepay@test.vn').wallet_balance === 100000);
// admin: webhook log + manual confirm (session only)
r = await call(admin, 'GET', '/api/admin/sepay-webhooks', null, adminCookie);
check('admin webhook log lists deliveries', r.status === 200 && r.data.items.length >= 4 && r.data.items.some(w => w.status === 'paid'), JSON.stringify(r.data.items));
r = await call(admin, 'POST', '/api/admin/api-keys', { name: 'SePay test', scopes: ['admin:full'] }, adminCookie);
const sepayTestKey = r.data.key;
r = await call(admin, 'GET', '/api/admin/settings', null, null, { 'X-API-Key': sepayTestKey });
check('settings GET via API key masks SePay secrets', r.data.settings.sepay_webhook_secret === '••••••••' && r.data.settings.sepay_webhook_api_key === '••••••••', JSON.stringify(r.data.settings.sepay_webhook_secret));
r = await call(admin, 'PUT', '/api/admin/settings', { sepay_webhook_secret: 'nope' }, null, { 'X-API-Key': sepayTestKey });
check('settings PUT of SePay secret via API key is forbidden', r.status === 403, r.status + ' ' + r.text);
r = await call(customer, 'POST', '/api/unlock', { scope: 'article', scope_id: 'art-01', payment_method: 'sepay', lang: 'vi' }, sCookie);
const sOrderId3 = r.data.order_id;
r = await call(admin, 'POST', '/api/admin/orders/' + sOrderId3 + '/confirm-paid', null, null, { 'X-API-Key': sepayTestKey });
check('manual confirm via API key is forbidden', r.status === 403, r.status + ' ' + r.text);
r = await call(admin, 'POST', '/api/admin/orders/' + sOrderId3 + '/confirm-paid', null, adminCookie);
check('manual confirm via session fulfills the order', r.status === 200 && r.data.ok, r.status + ' ' + r.text);
check('manually confirmed order is paid', db.prepare('SELECT status FROM orders WHERE id=?').get(sOrderId3).status === 'paid');
check('manual confirm created the entitlement', !!db.prepare("SELECT id FROM entitlements WHERE order_id=? AND scope='article' AND scope_id='art-01'").get(sOrderId3));
// client JS: SePay button hidden when unconfigured, QR modal + polling present
const custSrc14 = readFileSync(new URL('./customer/worker.js', import.meta.url), 'utf8');
check('sepay button gated on configuration', custSrc14.includes('s.sepayConfigured ?'));
check('qr modal polls order status', custSrc14.includes("api('/api/orders/' + pay.order_id)"));
check('webhook route registered', custSrc14.includes("path === '/api/webhooks/sepay'"));

console.log('\n' + pass + ' passed, ' + fail + ' failed');
process.exit(fail ? 1 : 0);
