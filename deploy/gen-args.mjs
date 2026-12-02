// Generates Cloudflare `execute` arguments JSON files for deploying Shop Trick New.
// Local-only: reads files, writes JSON. Makes NO Cloudflare calls.
// Usage: node deploy/gen-args.mjs <D1_DATABASE_UUID>
//   (Run once without a UUID to generate step 1 only; re-run with the UUID
//    returned by step 1 to generate steps 2-5.)
// Each file is the full object for:
//   /opt/hatch/bin/cloudflare execute --arguments-json "$(cat deploy/args/<file>.json)"
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const outDir = join(root, 'deploy', 'args');
mkdirSync(outDir, { recursive: true });
const dbUuid = process.argv[2] || null;

function write(name, code) {
  const p = join(outDir, name);
  writeFileSync(p, JSON.stringify({ code }, null, 2) + '\n');
  console.log('wrote', p, `(${(JSON.stringify({ code }).length / 1024).toFixed(1)} KB)`);
}

// --- Step 1: create the D1 database (no UUID needed) -------------------------
write('step1-create-d1.json',
  `async () => cloudflare.request({ method: "POST", path: \`/accounts/\${accountId}/d1/database\`, body: { name: "shop-trick-new-db" } })`);

if (!dbUuid) {
  console.log('\nNo D1 UUID given: only step 1 generated.');
  console.log('Run step 1, copy result.uuid, then re-run: node deploy/gen-args.mjs <uuid>');
  process.exit(0);
}

// --- Step 2: load schema.sql -------------------------------------------------
// D1 /query accepts multiple statements joined by semicolons in one `sql`.
// Strip the PRAGMA line (not accepted via the HTTP API) — the schema's
// foreign keys are declared in the DDL; D1 does not enforce PRAGMA via API.
const schema = readFileSync(join(root, 'schema.sql'), 'utf8')
  .split('\n')
  .filter((l) => !l.trim().startsWith('PRAGMA'))
  .join('\n');
write('step2-load-schema.json',
  `async () => cloudflare.request({ method: "POST", path: \`/accounts/\${accountId}/d1/database/${dbUuid}/query\`, body: { sql: ${JSON.stringify(schema)} } })`);

// --- Steps 3-4: upload the two Workers + enable workers.dev ------------------
function workerUpload(scriptName, file) {
  const code = readFileSync(join(root, file), 'utf8');
  return `async () => {
  const code = ${JSON.stringify(code)};
  const metadata = { main_module: "worker.js", compatibility_date: "2025-01-01", bindings: [{ type: "d1", name: "DB", database_id: ${JSON.stringify(dbUuid)}, database_name: "shop-trick-new-db" }] };
  const form = new FormData();
  form.append("metadata", new Blob([JSON.stringify(metadata)], { type: "application/json" }));
  form.append("worker.js", new Blob([code], { type: "application/javascript+module" }), "worker.js");
  const upload = await cloudflare.request({ method: "PUT", path: \`/accounts/\${accountId}/workers/scripts/${scriptName}\`, body: form });
  const subdomain = await cloudflare.request({ method: "POST", path: \`/accounts/\${accountId}/workers/scripts/${scriptName}/subdomain\`, body: { enabled: true } });
  return { upload, subdomain };
}`;
}
write('step3-upload-customer.json', workerUpload('shop-trick-new', 'worker-customer.js'));
write('step4-upload-admin.json', workerUpload('shop-trick-new-admin', 'worker-admin.js'));

// --- Step 5: verify seed data in D1 ------------------------------------------
write('step5-verify.json',
  `async () => cloudflare.request({ method: "POST", path: \`/accounts/\${accountId}/d1/database/${dbUuid}/query\`, body: { sql: "SELECT (SELECT COUNT(*) FROM settings) AS settings, (SELECT COUNT(*) FROM categories) AS categories, (SELECT COUNT(*) FROM articles) AS articles, (SELECT COUNT(*) FROM article_translations) AS translations, (SELECT COUNT(*) FROM users) AS users;" } })`);

console.log('\nAll args files generated in deploy/args/. Run them one at a time, in order,');
console.log('checking each result before the next step (see deploy/RUNBOOK.md).');
