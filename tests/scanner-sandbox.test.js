import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { Store } from '../lib/store.js';
import { Domain } from '../lib/domain.js';
import { normalizeScannerRun, assessScannerRun, coreAdmission } from '../lib/scanner-sandbox.js';

const RUNS = () => JSON.parse(fs.readFileSync(new URL('./fixtures/sandbox/runs.json', import.meta.url), 'utf8')).runs;
const assess = r => assessScannerRun(normalizeScannerRun(r));

test('CG-222 a run is compliant only with isolation, restricted network, read-only input, non-root, limits within policy and no credentials, and exposure raises an alert', t => {
  const [ok, , , bad] = RUNS().map(assess);
  assert.deepEqual([ok.state, ok.violations, ok.production_credentials_reachable], ['compliant', [], false]);
  assert.deepEqual(bad.violations, ['unrestricted-network', 'writable-input', 'runs-as-root', 'limit-above-policy:cpu_cores', 'no-limit:timeout_seconds', 'credential-variables-present', 'credential-mounts-present']);
  assert.deepEqual(bad.credential_variables, ['AWS_SECRET_ACCESS_KEY', 'GITHUB_TOKEN']); assert.deepEqual(bad.credential_mounts, ['/home/runner/.kube/config', '/var/run/docker.sock']);
  const none = RUNS()[0]; none.sandbox.runtime = 'none'; assert.ok(assess(none).violations.includes('no-isolation'));
  const extra = RUNS()[0]; extra.environment.variable_values = { HOME: '/root' }; assert.throws(() => normalizeScannerRun(extra), /unknown_scanner_environment_field/, 'variable values are never accepted');
  const s = new Store(':memory:'); t.after(() => s.close()); const d = new Domain(s, {});
  s.run('INSERT INTO users VALUES (?,?,?,?,?)', 'a', 'a', 'fixture-not-a-password-hash', 'admin', new Date().toISOString());
  const src = d.createSource('a', { name: 'Scanners', stale_seconds: 86400 }), asset = { external_id: 'scanner-host:fixture', hostname: null, os_family: 'unknown', device_type: 'unknown', addresses: [] };
  d.ingest('a', src.id, { schema_version: 'cg.telemetry/1', events: RUNS().map((details, i) => ({ event_id: `run-${i}`, kind: 'devsecops.scanner_run', observed_at: new Date().toISOString(), asset, details })) });
  assert.equal(s.all("SELECT 1 FROM alerts WHERE rule_id='CG-SCANNER-SANDBOX-222'").length, 1);
  const v = d.scannerSandbox(); assert.deepEqual([v.counts.runs, v.counts.compliant, v.counts.credentials_reachable], [4, 3, 1]); assert.match(v.claim_ar, /تُسجل الأسماء لا القيم/);
});

test('CG-222 a tool enters Core only after enough compliant runs with one binary digest and consumption under its limits', () => {
  const runs = RUNS().map(assess), adm = Object.fromEntries(coreAdmission(runs).map(x => [x.tool, x]));
  assert.equal(adm.trivy.core_admission, 'admitted-to-core'); assert.deepEqual(adm.checkov.reasons, ['not-enough-compliant-runs', 'non-compliant-runs-present']);
  const two = runs.slice(0, 2); assert.deepEqual(coreAdmission(two)[0].reasons, ['not-enough-compliant-runs']);
  const swapped = RUNS().slice(0, 3); swapped[2].tool.binary_sha256 = '9'.repeat(64); assert.ok(coreAdmission(swapped.map(assess))[0].reasons.includes('binary-digest-changed'));
  const heavy = RUNS().slice(0, 3); heavy[1].observed.peak_memory_mb = 1900; assert.ok(coreAdmission(heavy.map(assess))[0].reasons.includes('consumption-near-or-over-limit'));
  const killed = RUNS().slice(0, 3); killed[0].observed.killed_by_limit = true; assert.equal(coreAdmission(killed.map(assess))[0].core_admission, 'not-admitted');
});
