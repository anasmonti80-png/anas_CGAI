import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { Store } from '../lib/store.js';
import { Domain } from '../lib/domain.js';
import { normalizeDrills, assessDrill } from '../lib/recovery-drill.js';

const F = () => JSON.parse(fs.readFileSync(new URL('./fixtures/recovery/drills.json', import.meta.url), 'utf8'));
const NOW = Date.parse('2026-12-01T00:00:00Z');
const run = d => normalizeDrills(d, NOW).drills.map(x => assessDrill(x, NOW));

test('CG-225 a drill is proven only when the service came back within RPO and RTO and every required check passed', () => {
  const [erp, dc, files] = run(F());
  assert.deepEqual([erp.verdict, erp.achieved, erp.required_checks], ['proven', { rpo_minutes: 180, rto_minutes: 180 }, ['vm_boot', 'app_validation', 'key_recovery']]);
  assert.deepEqual([dc.verdict, dc.failed_checks], ['checks-failed', ['ad_restore']]);
  assert.deepEqual([files.verdict, files.rpo_met, files.rto_met, files.achieved.rto_minutes], ['objectives-missed', true, false, 360]);
  const noKey = F(); noKey.drills[0].checks.key_recovery = 'not-tested'; assert.deepEqual([run(noKey)[0].verdict, run(noKey)[0].untested_checks], ['checks-incomplete', ['key_recovery']]);
  const dcNa = F(); dcNa.drills[1].checks.ad_restore = 'not-applicable'; assert.equal(run(dcNa)[1].verdict, 'checks-incomplete');
  const down = F(); down.drills[0].service_usable_at = null; assert.deepEqual([run(down)[0].verdict, run(down)[0].achieved.rto_minutes], ['service-not-restored', null]);
  const old = assessDrill(normalizeDrills(F(), NOW).drills[0], Date.parse('2027-07-01T00:00:00Z')); assert.equal(old.verdict, 'stale');
  assert.ok(run(F()).every(x => x.execution_allowed === false));
});

test('CG-225 production drills, copied sensitive data and impossible timelines are refused', () => {
  const prod = F(); prod.drills[0].environment = 'production'; assert.throws(() => normalizeDrills(prod, NOW), /recovery_drill_on_production_refused/);
  const copied = F(); copied.drills[0].data_handling.sensitive_data_copied_to_platform = true; assert.throws(() => normalizeDrills(copied, NOW), /recovery_drill_sensitive_data_refused/);
  const extra = F(); extra.drills[0].restored_rows = []; assert.throws(() => normalizeDrills(extra, NOW));
  const time = F(); time.drills[0].restore_point.created_at = '2026-11-21T00:00:00Z'; assert.throws(() => normalizeDrills(time, NOW), /invalid_recovery_drill_timeline/);
  const dup = F(); dup.drills[1].drill_ref = dup.drills[0].drill_ref; assert.throws(() => normalizeDrills(dup, NOW), /duplicate_recovery_drill_ref/);
});

test('CG-225 the domain lists the latest drill per system, worst first, without running a restore', t => {
  const s = new Store(':memory:'); t.after(() => s.close()); const d = new Domain(s, { clock: () => NOW });
  s.run('INSERT INTO users VALUES (?,?,?,?,?)', 'a', 'a', 'fixture-not-a-password-hash', 'admin', new Date(NOW).toISOString());
  const src = d.createSource('a', { name: 'Recovery', stale_seconds: 86400 });
  d.ingest('a', src.id, { schema_version: 'cg.telemetry/1', events: [{ event_id: 'rd-1', kind: 'resilience.recovery_drill', observed_at: new Date(NOW).toISOString(), asset: { external_id: 'recovery:fixture', hostname: null, os_family: 'unknown', device_type: 'unknown', addresses: [] }, details: F() }] });
  const v = d.recoveryDrills(); assert.deepEqual([v.counts.systems, v.counts.proven, v.counts.checks_failed, v.counts.objectives_missed], [3, 1, 1, 1]);
  assert.equal(v.items[0].system_ref, 'fixture-dc-01'); assert.equal(v.execution_allowed, false); assert.match(v.claim_ar, /لا يجري CyberGuard أي استعادة/);
});
