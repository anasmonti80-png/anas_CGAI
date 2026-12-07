import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Store } from '../lib/store.js';
import { Domain } from '../lib/domain.js';
import { normalizeDescriptor, normalizeTrust, evaluateOffer, rollbackTargets, signDescriptor } from '../lib/update-channel.js';
import { updateFixture } from './helpers/update-fixture.js';

const NOW = Date.parse('2026-12-01T00:00:00Z');
const inst = (version, channel, sha, result, at) => ({ component: 'cyberguard', version, channel, artifact_sha256: sha, result, at });

test('CG-220 an update is allowed only with a pinned publisher signature, matching digest, provenance and a pinned HTTPS host', () => {
  const f = updateFixture(), trust = normalizeTrust(f.trust), d = normalizeDescriptor(f.offer('1.5.0', 'canary', 'v150'));
  const ok = evaluateOffer(d, f.sha('v150'), trust, [inst('1.4.0', 'stable', f.sha('v140'), 'success', '2026-10-01T00:00:00Z')], NOW);
  assert.deepEqual([ok.decision, ok.kind, ok.installs_automatically], ['install-allowed', 'upgrade', false]);
  assert.deepEqual(evaluateOffer(d, f.sha('tampered'), trust, [], NOW).refused, ['artifact-digest']);
  assert.deepEqual(evaluateOffer({ ...d, version: '1.5.1' }, f.sha('v150'), trust, [], NOW).refused, ['descriptor-signature'], 'any change to the body breaks the signature');
  const link = normalizeDescriptor(f.offer('1.5.0', 'canary', 'v150', { url: 'http://mirror.example.test/cg.tgz' }));
  assert.deepEqual(evaluateOffer(link, f.sha('v150'), trust, [], NOW).refused, ['trusted-url'], 'no update from an unverified link');
  const prov = normalizeDescriptor(f.offer('1.5.0', 'canary', 'v150', { attestation: { predicate_type: 'https://slsa.dev/provenance/v1', builder_id: 'https://evil.example.test/builder', source_repo: f.trust.publishers[0].source_repo, source_commit: '0123456789abcdef0123456789abcdef01234567', subject_sha256: f.sha('v150') } }));
  assert.deepEqual(evaluateOffer(prov, f.sha('v150'), trust, [], NOW).refused, ['provenance']);
  const pem = f.other.publicKey.export({ type: 'spki', format: 'pem' }), foreign = normalizeDescriptor(signDescriptor({ ...d, signer_fingerprint: undefined, signature: undefined }, f.other.privateKey, pem));
  assert.deepEqual(evaluateOffer(foreign, f.sha('v150'), trust, [], NOW).refused, ['pinned-publisher', 'descriptor-signature', 'provenance']);
  assert.ok(evaluateOffer(d, f.sha('v150'), null, [], NOW).refused.includes('pinned-publisher'), 'without pinned trust nothing is accepted');
});

test('CG-220 stable requires the same digest to soak in canary, and a downgrade is only a rollback to a version installed here', () => {
  const f = updateFixture(), trust = normalizeTrust(f.trust), d = normalizeDescriptor(f.offer('1.5.0', 'stable', 'v150')), v = f.sha('v150');
  const base = [inst('1.4.0', 'stable', f.sha('v140'), 'success', '2026-10-01T00:00:00Z')];
  assert.equal(evaluateOffer(d, v, trust, base, NOW).canary.promotion, 'not-in-canary');
  const soaking = [...base, inst('1.5.0', 'canary', v, 'success', '2026-11-30T12:00:00Z'), inst('1.5.0', 'canary', v, 'success', '2026-11-30T13:00:00Z')];
  assert.deepEqual(evaluateOffer(d, v, trust, soaking, NOW).refused, ['canary-soak']);
  const failing = [...base, inst('1.5.0', 'canary', v, 'success', '2026-11-20T00:00:00Z'), inst('1.5.0', 'canary', v, 'failure', '2026-11-21T00:00:00Z')];
  assert.equal(evaluateOffer(d, v, trust, failing, NOW).canary.promotion, 'canary-failures');
  const soaked = [...base, inst('1.5.0', 'canary', v, 'success', '2026-11-20T00:00:00Z'), inst('1.5.0', 'canary', v, 'success', '2026-11-21T00:00:00Z')];
  assert.equal(evaluateOffer(d, v, trust, soaked, NOW).decision, 'install-allowed');
  const back = normalizeDescriptor(f.offer('1.4.0', 'stable', 'v140')), now150 = [...soaked, inst('1.5.0', 'stable', v, 'success', '2026-11-25T00:00:00Z')];
  assert.deepEqual([evaluateOffer(back, f.sha('v140'), trust, now150, NOW).decision, evaluateOffer(back, f.sha('v140'), trust, now150, NOW).kind], ['rollback-allowed', 'rollback']);
  const unknown = normalizeDescriptor(f.offer('1.3.9', 'stable', 'v139'));
  assert.deepEqual(evaluateOffer(unknown, f.sha('v139'), trust, now150, NOW).refused, ['version-order'], 'a downgrade to a version never installed here is refused');
  const swapped = normalizeDescriptor(f.offer('1.4.0', 'stable', 'v140-rebuilt'));
  assert.ok(evaluateOffer(swapped, f.sha('v140-rebuilt'), trust, now150, NOW).refused.includes('version-order'), 'a rollback must reuse the digest installed before');
  assert.deepEqual(rollbackTargets('cyberguard', now150).map(r => r.version), ['1.4.0']);
});

test('CG-220 the domain re-verifies offers against the installation-pinned trust file and lists rollback targets', t => {
  const f = updateFixture(), dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg220-')); t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const trustFile = path.join(dir, 'update-trust.json'), s = new Store(':memory:'); t.after(() => s.close());
  const d = new Domain(s, { updateTrustFile: trustFile }), asset = { external_id: 'cyberguard:self', hostname: null, os_family: 'unknown', device_type: 'unknown', addresses: [] };
  s.run('INSERT INTO users VALUES (?,?,?,?,?)', 'a', 'a', 'fixture-not-a-password-hash', 'admin', new Date().toISOString());
  const src = d.createSource('a', { name: 'Updater', stale_seconds: 86400 }), at = new Date().toISOString();
  d.ingest('a', src.id, { schema_version: 'cg.telemetry/1', events: [
    { event_id: 'i1', kind: 'platform.update_install', observed_at: at, asset, details: inst('1.4.0', 'stable', f.sha('v140'), 'success', '2026-10-01T00:00:00Z') },
    { event_id: 'o1', kind: 'platform.update_offer', observed_at: at, asset, details: { descriptor: f.offer('1.5.0', 'canary', 'v150'), artifact_observed_sha256: f.sha('v150') } }] });
  assert.equal(d.updateChannel().offers[0].decision, 'refused', 'no pinned trust file yet');
  fs.writeFileSync(trustFile, JSON.stringify(f.trust));
  const v = d.updateChannel(); assert.deepEqual([v.trust_pinned, v.offers[0].decision, v.counts.allowed], [true, 'install-allowed', 1]);
  assert.equal(v.components[0].installed.version, '1.4.0'); assert.equal(v.installs_automatically, false); assert.match(v.claim_ar, /لا ينزّل ولا يثبّت بنفسه/);
  assert.throws(() => d.ingest('a', src.id, { schema_version: 'cg.telemetry/1', events: [{ event_id: 'o2', kind: 'platform.update_offer', observed_at: at, asset, details: { descriptor: { ...f.offer('1.5.0', 'canary', 'v150'), version: 'latest' }, artifact_observed_sha256: null } }] }), /invalid_update_version/);
});
