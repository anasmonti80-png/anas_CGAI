import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { Domain } from '../lib/domain.js';
import { Store } from '../lib/store.js';
import { prepareDnsIntegrity, scoreDnsIntegrity } from '../lib/dns-integrity.js';
import { dnsIntegrityFixture, encryptedDnsFixture } from './helpers/dns-integrity-fixture.js';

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

test('CG-199 only classifies policy for source-reported paths with an exact active binding', () => {
  const metadata = { ...dnsIntegrityFixture(at), encrypted_dns: encryptedDnsFixture(at) };
  const data = scoreDnsIntegrity(prepare(metadata)).encrypted_dns;
  assert.deepEqual(data.observations.map(row => row.policy_state), ['reported-permitted', 'unconfirmed-transport', 'unknown']);
  assert.equal(data.observation_coverage, 'partial');
  assert.equal(data.conventional_filter_has_query_visibility, false);
  assert.equal(data.observations[0].matching_policy_evidence.length, 1);
  metadata.encrypted_dns.observations[0].resolver_sha256 = 'f'.repeat(64);
  assert.equal(scoreDnsIntegrity(prepare(metadata)).encrypted_dns.observations[0].policy_state, 'unknown');
});

test('CG-199 expired, contradictory, absent and revoked evidence retain distinct coverage states', () => {
  const metadata = { ...dnsIntegrityFixture(at), encrypted_dns: encryptedDnsFixture(at) };
  const permitted = metadata.encrypted_dns.policies[0];
  metadata.encrypted_dns.policies = [{ ...permitted, until: at }];
  assert.equal(scoreDnsIntegrity(prepare(metadata)).encrypted_dns.observations[0].policy_state, 'unknown');
  metadata.encrypted_dns.policies = [permitted, { ...permitted, decision: 'denied' }];
  const normalized = prepare(metadata);
  assert.equal(scoreDnsIntegrity(normalized).encrypted_dns.observations[0].policy_state, 'conflicting-policy');
  assert.equal(scoreDnsIntegrity(normalized, { stale: true }).encrypted_dns.observations.length, 0);
  assert.equal(scoreDnsIntegrity(prepare(dnsIntegrityFixture(at))).encrypted_dns.visibility, 'not-collected');
});

test('CG-199 rejects raw queries and unsupported metadata fields at ingestion boundary', () => {
  const metadata = { ...dnsIntegrityFixture(at), encrypted_dns: encryptedDnsFixture(at) };
  metadata.encrypted_dns.observations[0].query_name = 'private.test';
  assert.throws(() => prepare(metadata), /unknown_dns_integrity_encrypted_observation_field/);
});
