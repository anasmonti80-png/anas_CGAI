import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { Domain } from '../lib/domain.js';
import { Store } from '../lib/store.js';
import { prepareDnsIntegrity, scoreDnsIntegrity } from '../lib/dns-integrity.js';
import { dnsIntegrityFixture } from './helpers/dns-integrity-fixture.js';

const at = new Date().toISOString();
const prepare = metadata => prepareDnsIntegrity({ scopeRef: 'CG198-SCOPE', authorizationRef: 'CG198-APPROVAL', metadata, observedAt: at });

test('CG-198 distinguishes configuration drift, configuration copy, permitted activity and unknown encrypted DNS usage', () => {
  const result = scoreDnsIntegrity(prepare(dnsIntegrityFixture(at)));
  assert.equal(result.servers[0].configuration_state, 'configuration-drift');
  assert.equal(result.servers[0].backup_state, 'matches-configuration');
  assert.equal(result.servers[1].configuration_state, 'unknown');
  assert.equal(result.servers[1].dnssec.validation, 'disabled');
  assert.deepEqual(result.activity.map(item => item.review_state), ['policy-conflict', 'reported-permitted', 'needs-review']);
  assert.equal(result.coverage.activity, 'partial');
  assert.equal(result.restore_verified, false);
});

test('CG-198 rejects unmatched servers, raw activity data, out-of-window evidence, and duplicate events', () => {
  for (const [patch, reason] of [
    [{ server_sha256: '0'.repeat(64) }, /unknown_server/],
    [{ client_ip: '192.0.2.9' }, /unknown_dns_integrity_activity_field/],
    [{ at: '2001-01-01T00:00:00.000Z' }, /outside_window/],
    [{ event_sha256: '2'.repeat(64) }, /duplicate_dns_integrity_row/]
  ]) {
    const input = dnsIntegrityFixture(at);
    Object.assign(input.activity[0], patch);
    assert.throws(() => prepare(input), reason);
  }
});

test('CG-198 CLI and ingestion preserve minimized evidence and revocation removes current rows', t => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'cg198-'));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true, maxRetries: 6 }));
  const input = path.join(directory, 'metadata.json');
  const output = path.join(directory, 'telemetry.json');
  fs.writeFileSync(input, JSON.stringify(dnsIntegrityFixture(at)));
  const result = spawnSync(process.execPath, ['scripts/dns-integrity.js', '--scope-ref', 'CG198-SCOPE',
    '--authorization-ref', 'CG198-APPROVAL', '--input', input, '--output', output], { encoding: 'utf8' });
  assert.equal(result.status, 0, result.stderr);
  const raw = fs.readFileSync(output, 'utf8');
  assert.doesNotMatch(raw, /CG198-SCOPE|CG198-APPROVAL/);
  const store = new Store(':memory:');
  t.after(() => store.close());
  store.run('INSERT INTO users VALUES (?,?,?,?,?)', 'a', 'a', 'x', 'admin', at);
  const domain = new Domain(store, { clock: Date.now });
  const source = domain.createSource('a', { name: 'DNS integrity test', stale_seconds: 3600 });
  assert.equal(domain.ingest('a', source.id, JSON.parse(raw)).accepted, 1);
  assert.equal(domain.dnsIntegrity().items[0].activity.length, 3);
  assert.equal(domain.dnsIntegrity({ q: 'non-matching' }).total, 0);
  store.run('UPDATE sources SET revoked=1 WHERE id=?', source.id);
  const revoked = domain.dnsIntegrity().items[0];
  assert.equal(revoked.visibility, 'stale-or-revoked');
  assert.deepEqual(revoked.servers, []);
  assert.deepEqual(revoked.activity, []);
});
