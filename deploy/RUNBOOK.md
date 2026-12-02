# Shop Trick New — Deploy runbook (Cloudflare API, no wrangler)

Status 2026-12-02 ~15:10 +07: **code verified ready, D1 + schema DONE,
Workers NOT yet uploaded.** `node test-smoke.mjs` = 39/39, `node --check`
passes for both workers, no hardcoded secrets found, server-side paywall
confirmed in code (`entitlements.expires_at > now`). D1
`shop-trick-new-db` (uuid `a8196595-6c74-4601-b42c-74598de96118`) created
and schema 33/33 statements loaded (12 tables + seed). The first attempt
to call Cloudflare `execute` from a proactive (non-user) turn was refused
by policy (`policy_denied` — approval cannot be requested during proactive
work). **Do not retry Worker uploads from a proactive turn.** Run the
remaining steps from a normal user conversation turn, where Wilson can
approve each `execute` call on its card — or finish the deploy via
Cloudflare Workers Builds from Git (see repo root README). Each call asks
once; run them one at a time and check the result before the next step.

Account: synqpe@gmail.com (verified via `cloudflare whoami`, 2026-12-02).
Working directory for all commands: `~/workspace/shop-trick-new`.

## Step 0 — generate the payload files

```bash
node deploy/gen-args.mjs            # generates deploy/args/step1-create-d1.json
```

## Step 1 — create the D1 database

```bash
/opt/hatch/bin/cloudflare execute --arguments-json "$(cat deploy/args/step1-create-d1.json)"
```

Expected: `success: true`, `result.uuid` = new D1 UUID, `result.name` =
`shop-trick-new-db`. **Copy the UUID.** If the call says the database
already exists, list D1 databases first and reuse its UUID instead of
creating a duplicate.

## Step 2 — generate steps 2–5 + load schema.sql

```bash
node deploy/gen-args.mjs <D1_UUID_FROM_STEP_1>
/opt/hatch/bin/cloudflare execute --arguments-json "$(cat deploy/args/step2-load-schema.json)"
```

Expected: `success: true` with a result array — one entry per statement
(~35 statements: tables, indexes, 4 seed INSERTs). Any entry with
`success: false` means that statement failed: read its error, fix, and
re-run only the failed statement (all DDL/seed uses `IF NOT EXISTS` /
`INSERT OR IGNORE`, so re-running is safe). Note: the generator strips the
`PRAGMA foreign_keys = ON;` line, which the D1 HTTP API rejects.

## Step 3 — upload the customer Worker + enable workers.dev

```bash
/opt/hatch/bin/cloudflare execute --arguments-json "$(cat deploy/args/step3-upload-customer.json)"
```

Expected: upload `success: true` and subdomain `success: true`.
Live URL: `https://shop-trick-new.<account-subdomain>.workers.dev`
(the subdomain name is shown in the subdomain response / Cloudflare dashboard).

## Step 4 — upload the admin Worker + enable workers.dev

```bash
/opt/hatch/bin/cloudflare execute --arguments-json "$(cat deploy/args/step4-upload-admin.json)"
```

Expected: same as step 3. Live URL:
`https://shop-trick-new-admin.<account-subdomain>.workers.dev`.

## Step 5 — verify seed data landed in D1

```bash
/opt/hatch/bin/cloudflare execute --arguments-json "$(cat deploy/args/step5-verify.json)"
```

Expected: `settings = 25, categories = 5, articles = 12,
translations = 24, users = 0`.

## Step 6 — verify live over HTTPS (curl, no browser needed)

```bash
# customer
curl -s https://shop-trick-new.<sub>.workers.dev/api/health
curl -s "https://shop-trick-new.<sub>.workers.dev/api/categories?lang=vi" | head -c 400
curl -s "https://shop-trick-new.<sub>.workers.dev/api/articles?lang=vi&limit=2" | head -c 400
# paywall: anonymous article fetch must NOT contain the full body text
curl -s "https://shop-trick-new.<sub>.workers.dev/api/articles/thi-truong-chung-khoan-sang-dau-thang-12?lang=vi" | grep -c "kịch bản tích cực" || echo "full text correctly hidden (0)"
# admin
curl -s https://shop-trick-new-admin.<sub>.workers.dev/api/health
curl -s https://shop-trick-new-admin.<sub>.workers.dev/ | grep -o "<title>[^<]*</title>"
```

## Step 7 — visual + security check in a real browser (NOT done yet)

A generic subagent cannot drive a live browser. This must be done from the
main agent / browser task: homepage (pinned bar, featured / new / hot /
recommended), article paywall + pre-purchase notice modal, wallet-stub
purchase, VI/EN switch, mobile 390px, admin login page. Security: confirm
no secret in any response, `/api/admin/*` rejects unauthenticated calls,
`/api/admin/setup-status` reports no admin yet.

## Step 8 — first admin account (do NOT invent a password)

`POST /api/admin/setup` is one-time-only and has no default password.
Wilson must set the first admin password through the Secure Vault flow
(never typed in chat). Only after that is the admin login usable.

## ⚠️ Must travel with any live-link report to Wilson

Payment is still a **STUB**: `POST /api/wallet/topup` adds sample balance
without real money; SePay/MoMo/ZaloPay/VNPay purchases only create a
`pending` order — no real QR/link, no webhook, no reconciliation. Also
missing: rate limiting / WAF / Turnstile, email / forgot-password, real
article images (colour blocks only, no R2 yet). Prices are the PROPOSED
plan prices, not final confirmed prices. The live site is a **trial
version — NOT sellable for real** until real payment webhooks are
connected with merchant keys in Workers secrets.
