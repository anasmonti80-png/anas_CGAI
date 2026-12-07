import test from 'node:test';
import assert from 'node:assert/strict';
import { assessDependency, assessRegister, validateDependencyRegister, licenseCategory, loadRegister } from '../lib/dependency-gate.js';
import { Store } from '../lib/store.js';
import { Domain } from '../lib/domain.js';

const NOW = Date.parse('2026-12-01T00:00:00Z');
const good = (over = {}) => ({ id: 'D-001', name: 'fixture-lib', repository: 'https://github.com/fixture/lib', source: 'fixture/lib', package: 'fixture-lib', pinned_version: '1.2.3', license: 'MIT', usage: 'bundled', redistributed: true, feature_copy_allowed: false,
  security_policy: { present: true, url: 'https://github.com/fixture/lib/security/policy' }, maintenance: { archived: false, last_release_at: '2026-10-01', releases_last_12_months: 6 },
  cves: { open_known: 0, checked_at: '2026-11-20', source: 'OSV' }, scorecard: { score: 7.2, checked_at: '2026-11-20' }, requirements: [], note: '', ...over });

test('CG-221 each dependency is gated on license, SECURITY policy, maintenance, CVEs and Scorecard, and unchecked evidence is never a pass', () => {
  assert.equal(assessDependency(good(), NOW).gate, 'pass');
  assert.deepEqual(assessDependency(good({ license: 'AGPL-3.0-only' }), NOW).blocks, ['license-forbids-redistribution']);
  assert.equal(assessDependency(good({ license: 'AGPL-3.0-only', redistributed: false, usage: 'invoked-externally' }), NOW).gate, 'pass', 'invoking a copyleft tool is not redistribution');
  assert.deepEqual(assessDependency(good({ license: 'MPL-2.0' }), NOW).reviews, ['weak-copyleft-obligations']);
  assert.deepEqual(assessDependency(good({ maintenance: { archived: true, last_release_at: '2024-01-01', releases_last_12_months: 0 } }), NOW).blocks, ['archived']);
  assert.deepEqual(assessDependency(good({ security_policy: { present: false } }), NOW).reviews, ['no-security-policy']);
  assert.deepEqual(assessDependency(good({ cves: { open_known: 2, checked_at: '2026-11-20', source: 'OSV' } }), NOW).blocks, ['open-known-cves']);
  assert.deepEqual(assessDependency(good({ cves: { open_known: 0, checked_at: '2026-06-01', source: 'OSV' } }), NOW).gaps, ['cve-check-stale']);
  assert.deepEqual(assessDependency(good({ scorecard: { score: 3.1 } }), NOW).reviews, ['low-scorecard']);
  const empty = assessDependency(good({ security_policy: null, maintenance: null, cves: null, scorecard: null }), NOW);
  assert.deepEqual([empty.gate, empty.gaps], ['evidence-missing', ['security-policy-unchecked', 'maintenance-unchecked', 'cve-unchecked']]);
  assert.equal(licenseCategory('LicenseRef-NPSL'), 'restricted'); assert.equal(licenseCategory('WTFPL'), 'unknown');
});

test('CG-221 studied tools are never redistributed or copied, compromised pins are blocked and every package dependency must be registered', () => {
  assert.deepEqual(assessDependency(good({ usage: 'studied-only', redistributed: false, feature_copy_allowed: true }), NOW).blocks, ['studied-only-must-not-be-redistributed-or-copied']);
  assert.ok(assessDependency(good({ source: 'aquasecurity/trivy', pinned_version: '0.69.4', usage: 'invoked-externally', redistributed: false }), NOW).blocks.includes('compromised-version:GHSA-69fq-xp46-6x23'));
  const r = assessRegister({ schema_version: 'cg.dependency-register/1', entries: [good()] }, { dependencies: { 'fixture-lib': '1.2.3', 'left-pad': '1.0.0' } }, NOW);
  assert.deepEqual([r.unregistered_dependencies, r.release_gate], [['left-pad'], 'blocked']);
});

test('CG-221 the repository register is valid, CyberGuard has no runtime package dependencies and the domain reports the gate', t => {
  const reg = loadRegister(); assert.deepEqual(validateDependencyRegister(reg), []);
  assert.ok(reg.entries.filter(e => e.usage === 'studied-only').every(e => !e.redistributed && !e.feature_copy_allowed));
  assert.ok(reg.entries.every(e => e.cves === null || e.cves.checked_at), 'unchecked CVE data stays null rather than invented');
  const s = new Store(':memory:'); t.after(() => s.close()); const v = new Domain(s, {}).dependencyGate();
  assert.equal(v.runtime_dependency_count, 0); assert.equal(v.release_gate, 'not-blocked'); assert.equal(v.counts.blocked, 0);
  assert.equal(v.entries.find(e => e.name === 'Nmap').license_category, 'restricted');
  assert.match(v.claim_ar, /لا تجيز أبدًا إعادة توزيعها/);
});
