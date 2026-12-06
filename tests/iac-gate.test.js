import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { Store } from '../lib/store.js';
import { Domain } from '../lib/domain.js';
import { validateIacDeclaration, checkovToIacScan, normalizeIacScan, assessIacScan } from '../lib/iac-gate.js';

const FX = n => new URL(`./fixtures/iac/${n}`, import.meta.url);
const read = n => JSON.parse(fs.readFileSync(FX(n), 'utf8'));
const scan = () => checkovToIacScan(read('checkov-report.json'), validateIacDeclaration(read('declaration.json')));

test('CG-217 Checkov violations return to the developer with file, lines, resource and guideline, without code blocks', () => {
  const s = scan(), a = assessIacScan(normalizeIacScan(s));
  assert.deepEqual(a.frameworks.map(f => [f.framework, f.failed, f.passed]), [['terraform', 2, 1], ['kubernetes', 1, 0]]);
  const acl = a.developer_feedback.find(v => v.check_id === 'CKV_AWS_20');
  assert.deepEqual([acl.file, acl.lines, acl.resource, acl.severity, acl.blocks], ['modules/storage/main.tf', [10, 18], 'aws_s3_bucket.reports', 'HIGH', true]);
  assert.ok(acl.guideline.startsWith('https://'));
  assert.equal(a.developer_feedback.find(v => v.check_id === 'CKV_AWS_144').severity, 'UNRATED', 'open-source Checkov may not rate a check');
  assert.ok(!JSON.stringify(a).includes('fixture-secret-should-not-leak'), 'code blocks are dropped');
  assert.equal(a.gate, 'block-merge-recommended'); assert.equal(a.blocking, 1); assert.equal(a.unexplained_suppressions, 1);
  assert.deepEqual([a.deploy_allowed, a.auto_fix, a.replaces_runtime_assessment, a.execution_allowed], [false, false, false, false]);
});

test('CG-217 gate states: parsing errors make the scan incomplete, unexplained suppressions need review, unsupported frameworks and versions are refused', () => {
  const s = scan();
  assert.equal(assessIacScan({ ...s, frameworks: s.frameworks.map((f, i) => i ? f : { ...f, parsing_errors: 1 }) }).gate, 'scan-incomplete');
  assert.equal(assessIacScan({ ...s, violations: s.violations.filter(v => v.severity !== 'HIGH') }).gate, 'review-suppressions');
  assert.equal(assessIacScan({ ...s, violations: [], skipped: s.skipped.filter(x => x.reason) }).gate, 'pass');
  assert.equal(assessIacScan({ ...s, fail_on: ['UNRATED'] }).blocking, 1, 'a team may choose to block unrated checks');
  const report = read('checkov-report.json'), decl = validateIacDeclaration(read('declaration.json'));
  assert.throws(() => checkovToIacScan([{ ...report[0], check_type: 'dockerfile' }], decl), /iac_framework_not_supported/);
  assert.throws(() => checkovToIacScan([{ ...report[0], summary: { ...report[0].summary, checkov_version: '3.2.1' } }], decl), /iac_report_version_mismatch/);
  assert.throws(() => validateIacDeclaration({ ...read('declaration.json'), checkov_version: '2.5.0' }), /iac_checkov_version_not_supported/);
  assert.throws(() => validateIacDeclaration({ ...read('declaration.json'), commit_sha: 'main' }), /invalid_iac_commit/);
  const bad = structuredClone(report); bad[0].results.failed_checks[0].file_path = '../../etc/passwd'; bad[0].results.failed_checks[0].repo_file_path = undefined;
  assert.throws(() => checkovToIacScan(bad, decl), /invalid_iac_file_path/);
  assert.throws(() => normalizeIacScan({ ...s, violations: [{ ...s.violations[0], code_block: [] }] }), /invalid_iac_violations/);
});

test('CG-217 offline converter writes one event that the domain ingests and reports through the gate view', t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg217-')); t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const out = path.join(dir, 'out.json');
  execFileSync(process.execPath, [fileURLToPath(new URL('../scripts/iac-to-telemetry.js', import.meta.url)), '--input', fileURLToPath(FX('checkov-report.json')), '--declaration', fileURLToPath(FX('declaration.json')), '--output', out]);
  const batch = JSON.parse(fs.readFileSync(out, 'utf8')); assert.equal(batch.events.length, 1); assert.ok(!fs.readFileSync(out, 'utf8').includes('code_block'));
  const s = new Store(':memory:'); t.after(() => s.close()); const d = new Domain(s, {});
  s.run('INSERT INTO users VALUES (?,?,?,?,?)', 'a', 'a', 'fixture-not-a-password-hash', 'admin', new Date().toISOString());
  const src = d.createSource('a', { name: 'CI', stale_seconds: 86400 });
  d.ingest('a', src.id, { ...batch, events: batch.events.map(e => ({ ...e, observed_at: new Date().toISOString() })) });
  const v = d.iacGate(); assert.equal(v.counts.block, 1); assert.equal(v.scans[0].repository_ref, 'fixture/infrastructure'); assert.equal(v.deploy_allowed, false);
  assert.match(v.claim_ar, /لا تنشر ولا تطبق إصلاحات/);
});
