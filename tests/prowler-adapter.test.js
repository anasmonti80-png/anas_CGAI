import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { Store } from '../lib/store.js';
import { Domain } from '../lib/domain.js';
import { validateDeclaration, prowlerFindings, SUPPORTED } from '../lib/prowler-adapter.js';
import { prowlerDeclaration, prowlerReport } from './helpers/prowler-fixture.js';

const at = new Date().toISOString();

test('CG-211 converts pinned Prowler 5 OCSF findings scanned with temporary read-only credentials for one account', () => {
  const declaration = validateDeclaration(prowlerDeclaration(at));
  const findings = prowlerFindings(prowlerReport(), declaration);
  assert.deepEqual(findings.map(f => [f.status, f.compliance, f.severity]), [['active', 'failed', 'critical'], ['resolved', 'passed', 'medium'], ['resolved', 'not-available', 'info']]);
  assert.equal(findings[0].product, 'prowler');
  assert.ok(findings[0].types.includes('prowler-check:s3_bucket_public_access') && findings[0].types.includes('credential:temporary-read-only'));
  assert.deepEqual(SUPPORTED.providers, ['aws', 'azure', 'gcp']);
});

test('CG-211 one finding from another tenant refuses the whole report', () => {
  const declaration = validateDeclaration(prowlerDeclaration(at));
  const report = [...prowlerReport(), ...prowlerReport('210987654321')];
  assert.throws(() => prowlerFindings(report, declaration), /prowler_tenant_isolation_violation/);
  const other = prowlerReport();
  other[0].metadata.product.version = '5.4.0';
  assert.throws(() => prowlerFindings(other, declaration), /prowler_report_version_mismatch/);
});

test('CG-211 refuses long-lived, write-capable or secret-bearing credentials and unsupported providers or versions', () => {
  const base = () => prowlerDeclaration(at);
  let d = base(); d.credential.kind = 'static';
  assert.throws(() => validateDeclaration(d), /prowler_credential_not_temporary/);
  d = base(); d.credential.read_only_policies = ['AdministratorAccess'];
  assert.throws(() => validateDeclaration(d), /prowler_credential_not_read_only/);
  d = base(); d.credential.issued_at = new Date(Date.parse(d.credential.expires_at) - 13 * 3_600_000).toISOString();
  assert.throws(() => validateDeclaration(d), /prowler_credential_window/);
  d = base(); d.credential.read_only_policies = ['AKIAABCDEFGHIJKLMNOP'];
  assert.throws(() => validateDeclaration(d), /prowler_declaration_contains_secret/);
  d = base(); d.provider = 'kubernetes';
  assert.throws(() => validateDeclaration(d), /prowler_provider_not_supported/);
  d = base(); d.prowler_version = '4.6.0';
  assert.throws(() => validateDeclaration(d), /prowler_version_not_supported/);
  d = base(); d.scan_started_at = new Date(Date.parse(d.credential.issued_at) - 60_000).toISOString();
  assert.throws(() => validateDeclaration(d), /prowler_scan/);
});

test('CG-211 CLI output is ingested as cloud findings and shown in cloud posture under the prowler product', t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg211-')), store = new Store(':memory:');
  t.after(() => { store.close(); fs.rmSync(dir, { recursive: true, force: true }); });
  fs.writeFileSync(path.join(dir, 'report.json'), JSON.stringify(prowlerReport()));
  fs.writeFileSync(path.join(dir, 'decl.json'), JSON.stringify(prowlerDeclaration(at)));
  execFileSync(process.execPath, ['scripts/prowler-to-telemetry.js', '--input', path.join(dir, 'report.json'),
    '--declaration', path.join(dir, 'decl.json'), '--output', path.join(dir, 'out.json')]);
  const domain = new Domain(store);
  store.run('INSERT INTO users VALUES (?,?,?,?,?)', 'a', 'a', 'fake', 'admin', at);
  const source = domain.createSource('a', { name: 'Prowler synthetic', stale_seconds: 86400 });
  const result = domain.ingest('a', source.id, JSON.parse(fs.readFileSync(path.join(dir, 'out.json'), 'utf8')));
  assert.equal(result.accepted, 3);
  const posture = domain.cloudPosture('aws');
  assert.equal(posture.counts.by_product.prowler, 1);
  assert.equal(posture.findings[0].product, 'prowler');
  fs.writeFileSync(path.join(dir, 'other.json'), JSON.stringify(prowlerReport('210987654321')));
  assert.throws(() => execFileSync(process.execPath, ['scripts/prowler-to-telemetry.js', '--input', path.join(dir, 'other.json'),
    '--declaration', path.join(dir, 'decl.json'), '--output', path.join(dir, 'out2.json')], { stdio: 'pipe' }), /prowler_tenant_isolation_violation/);
  assert.equal(fs.existsSync(path.join(dir, 'out2.json')), false);
});
