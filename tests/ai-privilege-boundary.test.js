import test from 'node:test';
import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Store } from '../lib/store.js';
import { Domain } from '../lib/domain.js';
import { secretFindings, redactSecretValues, importBoundary, verifyBoundaryManifest, AI_BOUNDARY, AI_MODULES } from '../lib/ai-privilege-boundary.js';

const ROOT = fileURLToPath(new URL('../', import.meta.url));
const NOW = Date.parse('2026-12-01T00:00:00Z');
// Synthetic secret-shaped strings assembled at runtime so no literal credential pattern sits in the repository.
const FAKE = { aws: 'AKIA' + 'Z'.repeat(16), gh: 'ghp_' + 'x'.repeat(36), jwt: ['eyJ' + 'a'.repeat(10), 'eyJ' + 'b'.repeat(10), 'c'.repeat(12)].join('.'), pem: '-----BEGIN ' + 'PRIVATE KEY-----' };

test('CG-239 secret-shaped values are found and redacted wherever they sit', () => {
  const v = { note: `use ${FAKE.aws} now`, nested: [{ text: `Authorization: Bearer ${'t'.repeat(20)}` }], jwt: FAKE.jwt, key: FAKE.pem, client_secret: 'plain-value-123', ok: 'nothing here', redacted: { token: '[REDACTED]' }, inline: 'password=hunter22x' };
  const f = secretFindings(v);
  assert.deepEqual(f.map(x => [x.path, x.type]), [['$.note', 'aws-access-key'], ['$.nested[0].text', 'bearer-credential'], ['$.jwt', 'jwt'], ['$.key', 'private-key'], ['$.client_secret', 'secret-field'], ['$.inline', 'inline-secret']]);
  const r = redactSecretValues(v);
  assert.deepEqual(secretFindings(r), []);
  assert.equal(r.ok, 'nothing here'); assert.equal(r.client_secret, '[REDACTED]'); assert.equal(r.redacted.token, '[REDACTED]');
  assert.deepEqual(secretFindings({ gh: FAKE.gh, sha: 'a'.repeat(64), ip: '198.51.100.23' }).map(x => x.type), ['github-token']);
});

test('CG-239 the AI modules cannot reach secrets, connectors, the domain, processes or the network, checked against the real source', () => {
  const b = importBoundary(ROOT);
  assert.equal(b.isolated, true, JSON.stringify(b.violations));
  for (const m of AI_MODULES) assert.ok(b.reachable_modules.includes(m));
  assert.ok(!b.reachable_modules.some(m => /secret-store|connector-grants|connectors\/|domain\.js|evidence-vault/.test(m)));
  assert.deepEqual(verifyBoundaryManifest(ROOT), { verified: true, missing: [] });
  assert.deepEqual(AI_BOUNDARY.authorization.map(a => a.check), ['policy-engine', 'human-approval', 'target', 'time-window']);
  // A copy of the tree where an AI module imports the secret store, spawns a process and calls the network is caught.
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'cg239-')); try {
    fs.cpSync(path.join(ROOT, 'lib'), path.join(tmp, 'lib'), { recursive: true });
    const f = path.join(tmp, 'lib/ai-analyst.js'); fs.writeFileSync(f, `import { SecretStore } from './secret-store.js';\nimport { exec } from 'node:child_process';\nconst r = fetch('https://example.invalid');\n` + fs.readFileSync(f, 'utf8'));
    const bad = importBoundary(tmp);
    assert.equal(bad.isolated, false);
    assert.deepEqual(bad.violations.map(v => v.reason).sort(), ['forbidden-builtin', 'forbidden-module', 'network-call']);
    fs.writeFileSync(path.join(tmp, 'lib/response-actions.js'), fs.readFileSync(path.join(tmp, 'lib/response-actions.js'), 'utf8').replace('export function validateResponseTarget', 'export function renamedTarget'));
    assert.deepEqual(verifyBoundaryManifest(tmp).missing, ['lib/response-actions.js#validateResponseTarget']);
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});

test('CG-239 a model proposal carrying a secret is refused and audited, and the analysis never returns a raw secret', t => {
  const s = new Store(':memory:'); t.after(() => s.close()); let now = NOW; const d = new Domain(s, { clock: () => now });
  s.run('INSERT INTO users VALUES (?,?,?,?,?)', 'analyst', 'analyst', 'fixture-not-a-password-hash', 'analyst', new Date(NOW).toISOString());
  const src = d.createSource('analyst', { name: 'Lab', stale_seconds: 86400 });
  const asset = { external_id: 'synthetic-01', hostname: 'SYN-01', os_family: 'windows', device_type: 'workstation', addresses: ['192.0.2.10'] };
  d.ingest('analyst', src.id, { schema_version: 'cg.telemetry/1', events: Array.from({ length: 5 }, (_, i) => ({ event_id: `cg239-${FAKE.aws}-${i}`, kind: 'auth.failed', observed_at: new Date(NOW - 60000 + i * 1000).toISOString(), asset, details: { account: 'LAB\\admin', source_ip: '198.51.100.23', protocol: 'rdp' } })) });
  const alert = s.get("SELECT id FROM alerts WHERE rule_id='CG-AUTH-FAILURES-5-IN-5M'"); assert.ok(alert);
  const a = d.aiAnalysis(alert.id);
  assert.deepEqual(secretFindings(a), []); assert.equal(JSON.stringify(a).includes(FAKE.aws), false);
  assert.deepEqual([a.secret_screen.raw_secrets_exposed, a.secret_screen.redacted_values > 0, a.secret_screen.types], [false, true, ['aws-access-key']]);
  assert.throws(() => d.aiProposeAction('analyst', alert.id, { proposal: { action_type: 'network.block-ip', target: { ip: '198.51.100.23' }, rationale: `blocked with key ${FAKE.gh}` } }), /ai_proposal_contains_secret/);
  assert.throws(() => d.aiProposeAction('analyst', alert.id, { proposal: { action_type: 'network.block-ip', target: { ip: '198.51.100.23' }, rationale: 'x', api_key: 'abcdef123456' } }), /ai_proposal_contains_secret/);
  const v = d.aiPrivilegeBoundary(ROOT);
  assert.deepEqual([v.isolated, v.rejections.secret_in_proposal, v.ai_can_execute, v.ai_can_approve, v.ai_reads_raw_secrets], [true, 2, false, false, false]);
  assert.match(v.claim_ar, /بلا أي صلاحية/);
});
