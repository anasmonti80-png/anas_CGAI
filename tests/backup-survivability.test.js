import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { Store } from '../lib/store.js';
import { Domain } from '../lib/domain.js';
import { normalizeSurvivability, assessSurvivability } from '../lib/backup-survivability.js';

const F = () => JSON.parse(fs.readFileSync(new URL('./fixtures/backup/survivability.json', import.meta.url), 'utf8'));
const NOW = Date.parse('2026-12-01T00:00:00Z');
const run = d => normalizeSurvivability(d, NOW).systems.map(x => assessSurvivability(x, NOW));

test('CG-224 a backup job is not a restorable copy and a restorable copy is not necessarily survivable', () => {
  const [erp, files, crm] = run(F());
  assert.deepEqual([erp.verdict, erp.copies.map(c => c.survivable_copy)], ['survivable', [true, false]]);
  assert.deepEqual(erp.copies[1].gaps, ['online-copy', 'no-deletion-protection', 'key-in-production-domain', 'retention-too-short']);
  assert.deepEqual([files.verdict, files.findings, files.severity], ['job-only-not-proven-restorable', ['restore-point-not-verified', 'never-restore-tested'], 'critical']);
  assert.equal(crm.verdict, 'restorable-not-survivable');
  assert.deepEqual(crm.copies[0].gaps, ['online-copy', 'governance-lock-can-be-bypassed', 'encryption-unknown', 'key-in-production-domain']);
  assert.ok(['repository-in-production-identity-domain', 'repository-mfa-not-enforced', 'repository-credential-stale', 'repository-access-not-reviewed'].every(f => crm.findings.includes(f)));
  const old = F(); old.systems[0].restore_test.tested_at = '2026-07-01T00:00:00Z';
  assert.deepEqual([run(old)[0].verdict, run(old)[0].findings], ['job-only-not-proven-restorable', ['restore-test-older-than-90-days']]);
  const failed = F(); failed.systems[0].job.last_result = 'failed'; failed.systems[0].restore_test.result = 'failed';
  assert.equal(run(failed)[0].verdict, 'no-restorable-backup');
});

test('CG-224 the domain reports survivability per system without executing anything', t => {
  const s = new Store(':memory:'); t.after(() => s.close()); const d = new Domain(s, { clock: () => NOW });
  s.run('INSERT INTO users VALUES (?,?,?,?,?)', 'a', 'a', 'fixture-not-a-password-hash', 'admin', new Date(NOW).toISOString());
  const src = d.createSource('a', { name: 'Backup', stale_seconds: 86400 });
  d.ingest('a', src.id, { schema_version: 'cg.telemetry/1', events: [{ event_id: 'bs-1', kind: 'resilience.backup_survivability', observed_at: new Date(NOW).toISOString(), asset: { external_id: 'backup:fixture', hostname: null, os_family: 'unknown', device_type: 'unknown', addresses: [] }, details: F() }] });
  const v = d.backupSurvivability(); assert.deepEqual([v.counts.survivable, v.counts.restorable_not_survivable, v.counts.job_only], [1, 1, 1]);
  assert.equal(v.items[0].system_ref, 'fixture-files'); assert.equal(v.execution_allowed, false); assert.match(v.claim_ar, /ليست بالضرورة صامدة/);
  const bad = F(); bad.systems[0].copies[0].connectivity = 'sometimes'; assert.throws(() => normalizeSurvivability(bad, NOW), /invalid_survivability_connectivity/);
});
