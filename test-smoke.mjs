// Smoke test for Shop Trick New workers using node:sqlite as a D1 stand-in.
import { DatabaseSync } from 'node:sqlite';
import { readFileSync } from 'node:fs';
import customer from './worker-customer.js';
import admin from './worker-admin.js';

const db = new DatabaseSync(':memory:');
db.exec(readFileSync(new URL('./schema.sql', import.meta.url), 'utf8'));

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
check('re-buy via gateway stub also returns already_unlocked', r.status === 200 && r.data.ok && r.data.already_unlocked === true, JSON.stringify(r.data));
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
check('malformed cookie returns generic 500', r.status === 500 && r.data.error === 'Lỗi máy chủ. Vui lòng thử lại sau.' && r.data.code === 'internal_error', 'status=' + r.status + ' ' + JSON.stringify(r.data));

console.log('\n' + pass + ' passed, ' + fail + ' failed');
process.exit(fail ? 1 : 0);
