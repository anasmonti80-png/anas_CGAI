import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { Store } from '../lib/store.js';
import { Domain } from '../lib/domain.js';
import { normalizeSignalWindows, correlateSignals } from '../lib/ransomware-signals.js';

const F = () => JSON.parse(fs.readFileSync(new URL('./fixtures/ransomware-signals/windows.json', import.meta.url), 'utf8'));
const NOW = Date.parse('2026-12-01T00:00:00Z');
const run = d => normalizeSignalWindows(d, NOW).windows.map(correlateSignals);

test('CG-226 behaviours are correlated per host and a combination, not a single signal, is classified as suspicious or probable ransomware', () => {
  const [ws, dc, fs2, single] = run(F());
  assert.deepEqual([ws.classification, ws.behaviours_present, ws.recovery_points_may_be_lost], ['probable-ransomware', ['encryption', 'recovery_inhibition', 'defense_evasion'], true]);
  assert.deepEqual([dc.classification, dc.behaviours_present], ['probable-ransomware', ['encryption', 'recovery_inhibition', 'lateral_movement']]);
  assert.deepEqual([fs2.classification, fs2.severity], ['suspicious-combination', 'high']);
  assert.deepEqual([single.classification, single.proposal, single.requires_approval], ['single-signal', 'monitor', false]);
  const small = F(); small.windows[3].signals[0].files_changed = 50; assert.equal(run(small)[3].classification, 'below-threshold');
  const fp = F(); fp.windows[0].verification = { state: 'false-positive', by_ref: 'fixture-analyst', at: '2026-11-30T10:58:00Z' }; assert.deepEqual([run(fp)[0].classification, run(fp)[0].proposal], ['false-positive', 'monitor']);
});

test('CG-226 containment is proposed only after verification, targeted on critical hosts and never fleet-wide', () => {
  const [ws, dc, fs2] = run(F());
  assert.deepEqual([ws.proposal, ws.requires_approval], ['propose-host-isolation', true]);
  assert.deepEqual([dc.proposal, dc.critical_role, dc.proposal_reason], ['propose-targeted-containment', true, 'critical-role-isolation-would-break-operations']);
  assert.equal(fs2.proposal, 'verify-before-containment');
  assert.ok(run(F()).every(x => x.fleet_isolation_allowed === false && x.execution_allowed === false));
  const late = F(); late.windows[0].signals[0].at = '2026-11-30T12:00:00Z'; assert.throws(() => normalizeSignalWindows(late, NOW), /ransomware_signal_outside_window/);
  const wide = F(); wide.windows[0].window.end = '2026-11-30T16:00:00Z'; assert.throws(() => normalizeSignalWindows(wide, NOW), /invalid_ransomware_window/);
  const fake = F(); fake.windows[2].verification.by_ref = 'someone'; assert.throws(() => normalizeSignalWindows(fake, NOW), /invalid_ransomware_verification/);
  const extra = F(); extra.windows[0].signals[1].files_changed = 1; assert.throws(() => normalizeSignalWindows(extra, NOW));
});

test('CG-226 the domain raises mapped alerts for combinations and lists windows worst first', t => {
  const s = new Store(':memory:'); t.after(() => s.close()); const d = new Domain(s, { clock: () => NOW });
  s.run('INSERT INTO users VALUES (?,?,?,?,?)', 'a', 'a', 'fixture-not-a-password-hash', 'admin', new Date(NOW).toISOString());
  const src = d.createSource('a', { name: 'EDR', stale_seconds: 86400 });
  d.ingest('a', src.id, { schema_version: 'cg.telemetry/1', events: [{ event_id: 'rs-1', kind: 'endpoint.ransomware_signals', observed_at: new Date(NOW).toISOString(), asset: { external_id: 'signals:fixture', hostname: null, os_family: 'unknown', device_type: 'unknown', addresses: [] }, details: F() }] });
  const v = d.ransomwareSignals(); assert.deepEqual([v.counts.windows, v.counts.probable, v.counts.suspicious, v.counts.awaiting_verification], [4, 2, 1, 1]);
  assert.equal(v.items[0].classification, 'probable-ransomware'); assert.equal(v.fleet_isolation_allowed, false); assert.match(v.claim_ar, /لا يُقترح عزل شامل/);
  const alerts = s.all("SELECT rule_id,severity FROM alerts WHERE rule_id='CG-RANSOMWARE-SIGNALS-226'"); assert.equal(alerts.length, 3); assert.equal(alerts.filter(a => a.severity === 'critical').length, 2);
});
