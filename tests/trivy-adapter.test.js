import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { Store } from '../lib/store.js';
import { Domain } from '../lib/domain.js';
import { validateTrivyDeclaration, trivyToScan, normalizeTrivyScan, assessTrivyScan } from '../lib/trivy-adapter.js';

const FX = n => new URL(`./fixtures/trivy/${n}`, import.meta.url);
const read = n => JSON.parse(fs.readFileSync(FX(n), 'utf8'));
const NOW = Date.parse('2026-12-02T00:00:00Z');
const decl = (over = {}) => validateTrivyDeclaration({ ...read('declaration.json'), ...over }, NOW);

test('CG-218 every Trivy finding keeps its evidence location and secret findings keep only file lines, never the matched text', () => {
  const a = assessTrivyScan(normalizeTrivyScan(trivyToScan(read('image-report.json'), decl())));
  const ssl = a.vulnerabilities.find(v => v.id === 'CVE-2026-1001');
  assert.deepEqual([ssl.class, ssl.layer.slice(0, 14), ssl.fixed], ['os-pkgs', 'sha256:3333333', '3.0.13-1~deb12u1']);
  assert.equal(a.vulnerabilities.find(v => v.id === 'GHSA-aaaa-bbbb-cccc').package_path, 'app/node_modules/fixture-lib/package.json');
  assert.deepEqual(a.credential_findings, [{ rule: 'aws-access-key-id', category: 'AWS', severity: 'CRITICAL', target: 'app/config/settings.env', lines: [3, 3], layer: 'sha256:4444444444444444444444444444444444444444444444444444444444444444' }]);
  assert.ok(!/fixture-(match|code)-should-not-leak/.test(JSON.stringify(a))); assert.equal(a.credential_values_stored, false);
  assert.deepEqual(a.severity, { critical: 1, high: 1, medium: 1, low: 0, unknown: 0 }); assert.equal(a.fixable, 2);
});

test('CG-218 coverage limits and false-positive risks are stated instead of hidden', () => {
  const a = assessTrivyScan(trivyToScan(read('image-report.json'), decl()));
  assert.deepEqual(a.coverage_limits.map(l => l.code), ['scanner-not-run:misconfig', 'scanner-not-run:license', 'stale-vulnerability-db']);
  assert.deepEqual(a.false_positive_risks.map(r => [r.code, r.count]), [['vendor-backports', 2], ['no-fix-status', 1], ['pattern-matched-credential_findings', 1]]);
  const noOs = read('image-report.json'); delete noOs.Metadata.OS;
  assert.ok(assessTrivyScan(trivyToScan(noOs, decl())).coverage_limits.some(l => l.code === 'os-not-detected'));
  const fsScan = { ...read('image-report.json'), ArtifactName: 'fixture-repo' };
  assert.ok(assessTrivyScan(trivyToScan(fsScan, decl({ kind: 'repository', artifact_ref: 'fixture-repo' }))).coverage_limits.some(l => l.code === 'lockfile-only'));
});

test('CG-218 credential_findings outside the declared scope, unpinned or old Trivy versions and mismatched artifacts are refused', () => {
  const noSecret = decl({ scanners: ['vuln'], credential_scan_scope: 'out-of-scope' });
  assert.throws(() => trivyToScan(read('image-report.json'), noSecret), /trivy_secrets_out_of_scope/, 'a report with secret results is refused whole');
  assert.throws(() => decl({ credential_scan_scope: 'out-of-scope' }), /trivy_secret_scanner_out_of_scope/);
  assert.throws(() => decl({ trivy_version: '0.45.0' }), /trivy_version_not_supported/);
  assert.throws(() => decl({ binary_sha256: 'latest' }), /invalid_trivy_binary_sha256/);
  assert.throws(() => trivyToScan({ ...read('image-report.json'), ArtifactName: 'other:tag' }, decl()), /trivy_artifact_mismatch/);
  assert.throws(() => trivyToScan({ ...read('image-report.json'), SchemaVersion: 1 }, decl()), /trivy_schema_not_supported/);
  const scan = trivyToScan(read('image-report.json'), decl());
  assert.throws(() => normalizeTrivyScan({ ...scan, credential_findings: [{ ...scan.credential_findings[0], match: 'x' }] }), /trivy_secret_content_refused/);
});

test('CG-218 offline converter output is ingested and reported by the domain', t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg218-')); t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const declPath = path.join(dir, 'decl.json'), out = path.join(dir, 'out.json');
  fs.writeFileSync(declPath, JSON.stringify({ ...read('declaration.json'), scanned_at: '2026-12-01T10:00:00Z' }));
  execFileSync(process.execPath, [fileURLToPath(new URL('../scripts/trivy-to-telemetry.js', import.meta.url)), '--input', fileURLToPath(FX('image-report.json')), '--declaration', declPath, '--output', out]);
  const raw = fs.readFileSync(out, 'utf8'); assert.ok(!/should-not-leak/.test(raw));
  const s = new Store(':memory:'); t.after(() => s.close()); const d = new Domain(s, {});
  s.run('INSERT INTO users VALUES (?,?,?,?,?)', 'a', 'a', 'fixture-not-a-password-hash', 'admin', new Date().toISOString());
  const src = d.createSource('a', { name: 'CI', stale_seconds: 86400 }), batch = JSON.parse(raw);
  d.ingest('a', src.id, { ...batch, events: batch.events.map(e => ({ ...e, observed_at: new Date().toISOString() })) });
  const v = d.trivyScans(); assert.deepEqual([v.counts.artifacts, v.counts.critical, v.counts.credential_findings], [1, 1, 1]); assert.equal(v.credential_values_stored, false);
  assert.match(v.claim_ar, /لا يُخزن نص السر أبدًا/);
});
