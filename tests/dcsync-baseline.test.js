import test from 'node:test';
import assert from 'node:assert/strict';
import { Store } from '../lib/store.js';
import { Domain } from '../lib/domain.js';
import { normalizeReplication, dcCoverage, replicationRequests, classifyRequest, DRS_INTERFACE } from '../lib/dcsync-baseline.js';

const ago = m => new Date(Date.now() - m * 60000).toISOString().replace(/\.\d{3}Z$/, '.000Z');
const DCS = [
  { dc_ref: 'dc1', hostname: 'DC1.lab.example', account: 'DC1$', addresses: ['10.0.0.10'], os_version: '2022', october_2025_cu_or_later: true, rpc_audit: 'configured', directory_service_access_audit: 'configured' },
  { dc_ref: 'dc2', hostname: 'DC2.lab.example', account: 'DC2$', addresses: ['10.0.0.11'], os_version: '2016', october_2025_cu_or_later: null, rpc_audit: 'not-configured', directory_service_access_audit: 'configured' },
];
const ALL = '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2', GET = '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2';
const EVENTS = () => [
  { event_id: 5712, at: ago(50), dc_ref: 'dc1', account: 'DC2$', logon_id: '0x1', remote_ip: '10.0.0.11', interface_uuid: DRS_INTERFACE, opnum: 3 },
  { event_id: 5712, at: ago(40), dc_ref: 'dc1', account: 'MSOL_ab12', logon_id: '0x2', remote_ip: '10.0.5.20', interface_uuid: `{${DRS_INTERFACE.toUpperCase()}}`, opnum: 3 },
  { event_id: 5712, at: ago(30), dc_ref: 'dc1', account: 'helpdesk1', logon_id: '0x3a', interface_uuid: DRS_INTERFACE, opnum: 3 },
  { event_id: 4624, at: ago(30), dc_ref: 'dc1', account: 'helpdesk1', logon_id: '0x3A', remote_ip: '10.0.9.99', remote_host: 'WKS-77', logon_type: 3 },
  { event_id: 5712, at: ago(29), dc_ref: 'dc1', account: 'helpdesk1', logon_id: '0x3b', interface_uuid: '12345778-1234-abcd-ef00-0123456789ab', opnum: 0 },
  { event_id: 4662, at: ago(20), dc_ref: 'dc2', account: 'svc-backup', logon_id: '0x4', properties: [GET], access_mask: 256 },
  { event_id: 4662, at: ago(10), dc_ref: 'dc2', account: 'DC1$', logon_id: '0x5', remote_ip: '10.0.7.7', properties: [ALL, GET], access_mask: 256 },
  { event_id: 4662, at: ago(5), dc_ref: 'dc2', account: 'it-admin', logon_id: '0x6', properties: ['19195a5b-6da0-11d0-afd3-00c04fd930c9'], access_mask: 0x40000 },
];

test('replication requests are compared with domain controllers and second-admin approved replicators, attributed through 4624, and limited by domain controller version (CG-255)', t => {
  const x = normalizeReplication({ collection_id: 'c1', domain: 'LAB.example', domain_controllers: DCS, events: EVENTS() });
  assert.deepEqual(x.domain_controllers.map(d => d.account), ['dc1$', 'dc2$']);
  const cov = dcCoverage(x.domain_controllers);
  assert.equal(cov.rpc_technique_available, false, 'one DC is older than Windows Server 2019');
  assert.deepEqual(cov.domain_controllers.map(d => [d.method, d.limits]), [['rpc-5712', []], ['directory-service-access-4662', ['os-older-than-windows-server-2019']]]);
  assert.match(cov.statement, /Windows Server 2019 or newer with the October 2025 cumulative update/);
  assert.deepEqual(dcCoverage([{ ...x.domain_controllers[0], october_2025_cu_or_later: false, directory_service_access_audit: 'not-configured' }]).domain_controllers[0].limits, ['october-2025-cumulative-update-missing', 'no-replication-audit']);
  const rr = replicationRequests(x.events);
  assert.deepEqual([rr.requests.length, rr.non_replication_rpc, rr.get_changes_only, rr.rights_changes.length], [4, 1, 1, 1]);
  const help = rr.requests.find(r => r.account === 'helpdesk1');
  assert.deepEqual([help.remote_ip, help.remote_host, help.attribution], ['10.0.9.99', 'wks-77', 'address-from-4624'], 'SMB replication: 5712 without an address is joined to 4624 by logon ID');
  const none = { dcs: x.domain_controllers, replicators: [] };
  assert.deepEqual(rr.requests.map(r => classifyRequest(r, none).verdict), ['expected-domain-controller', 'unexpected', 'unexpected', 'unexpected']);
  assert.deepEqual(classifyRequest(rr.requests[3], none).reasons, ['domain-controller-account-from-non-dc-address']);
  assert.deepEqual(classifyRequest(rr.requests[1], none).reasons, ['account-not-authorised-for-replication', 'address-not-authorised-for-replication'], 'an MSOL_ name is not trusted by pattern');
  const rep = { id: 1, account: 'msol_ab12', allowed_addresses: ['10.0.5.20'] };
  assert.equal(classifyRequest(rr.requests[1], { ...none, replicators: [rep] }).verdict, 'expected-approved-replicator');
  assert.deepEqual(classifyRequest({ ...rr.requests[1], remote_ip: '10.0.5.21' }, { ...none, replicators: [rep] }).reasons, ['address-not-authorised-for-replication']);
  assert.throws(() => normalizeReplication({ collection_id: 'c', domain: 'd', domain_controllers: [{ ...DCS[0], account: 'DC1' }], events: [] }), /replication_dc_account_must_be_a_computer_account/);
  assert.throws(() => normalizeReplication({ collection_id: 'c', domain: 'd', domain_controllers: DCS, events: [{ ...EVENTS()[0], dc_ref: 'dc9' }] }), /replication_event_unknown_dc/);
  assert.throws(() => normalizeReplication({ collection_id: 'c', domain: 'd', domain_controllers: DCS, events: [{ ...EVENTS()[0], interface_uuid: 'drsuapi' }] }), /invalid_replication_interface_uuid/);
});

test('CG-255 ingest alerts unauthorised replication, rights changes and blind DCs, and the replicator baseline needs a second administrator', t => {
  const s = new Store(':memory:'); t.after(() => s.close()); const d = new Domain(s, {});
  for (const [u, role] of [['admin1', 'admin'], ['admin2', 'admin'], ['analyst', 'analyst']]) s.run('INSERT INTO users VALUES (?,?,?,?,?)', u, u, 'fixture-not-a-password-hash', role, new Date().toISOString());
  assert.throws(() => d.proposeReplicator('analyst', { domain: 'lab.example', account: 'MSOL_ab12', kind: 'entra-connect', allowed_addresses: ['10.0.5.20'], rationale: 'r', approval_ref: 'CHG-1' }), /replicator_requires_admin/);
  const p = d.proposeReplicator('admin1', { domain: 'lab.example', account: 'MSOL_ab12', kind: 'entra-connect', allowed_addresses: ['10.0.5.20'], rationale: 'Entra Connect password hash sync server', approval_ref: 'CHG-255' });
  assert.equal(p.status, 'proposed');
  assert.throws(() => d.decideReplicator('admin1', p.id, { decision: 'approved', note: 'self' }), /replicator_needs_second_admin/);
  assert.throws(() => d.proposeReplicator('admin2', { domain: 'lab.example', account: 'msol_AB12', kind: 'entra-connect', rationale: 'dup', approval_ref: 'x' }), /replicator_already_in_baseline/);
  assert.equal(d.decideReplicator('admin2', p.id, { decision: 'approved', note: 'Verified with identity team' }).status, 'approved');
  const src = d.createSource('admin1', { name: 'DC log export', stale_seconds: 86400 });
  d.ingest('admin1', src.id, { schema_version: 'cg.telemetry/1', events: [{ event_id: 'r1', kind: 'identity.directory_replication', observed_at: ago(1), asset: { external_id: 'dc-collector', hostname: 'DC-COLLECTOR', os_family: 'windows', device_type: 'server', addresses: [] }, details: { collection_id: 'c1', domain: 'lab.example', domain_controllers: DCS, events: EVENTS() } }] });
  const al = s.all('SELECT rule_id,severity,title FROM alerts ORDER BY rule_id,title');
  assert.deepEqual(al.map(a => a.rule_id), ['CG-DCSYNC-RIGHTS-255', 'CG-DCSYNC-UNEXPECTED-255', 'CG-DCSYNC-UNEXPECTED-255']);
  assert.ok(al.some(a => /dc1\$ from 10\.0\.7\.7 on dc2\.lab\.example .*domain-controller-account-from-non-dc-address/.test(a.title)));
  assert.ok(al.some(a => /helpdesk1 from 10\.0\.9\.99 on dc1\.lab\.example .*account-not-authorised-for-replication/.test(a.title) && a.severity === 'high'));
  assert.ok(!al.some(a => /msol_ab12/.test(a.title)), 'the approved Entra Connect account from its address is expected');
  const v = d.dcsyncBaseline();
  assert.deepEqual([v.counts.requests, v.counts.expected_domain_controller, v.counts.expected_approved_replicator, v.counts.unexpected, v.counts.blind_domain_controllers, v.counts.get_changes_only], [4, 1, 1, 2, 0, 1]);
  assert.equal(v.domains[0].rpc_technique_available, false); assert.ok(v.requests.every(r => r.account && r.dc && r.at));
  assert.match(v.claim, /never changes audit settings or RPC filters/); assert.ok(v.limits.some(l => /SMB/.test(l.en)));
  assert.equal(d.decideReplicator('admin1', p.id, { decision: 'retired', note: 'Server decommissioned' }).status, 'retired');
  d.ingest('admin1', src.id, { schema_version: 'cg.telemetry/1', events: [{ event_id: 'r2', kind: 'identity.directory_replication', observed_at: ago(0), asset: { external_id: 'dc-collector', hostname: 'DC-COLLECTOR', os_family: 'windows', device_type: 'server', addresses: [] }, details: { collection_id: 'c2', domain: 'lab.example', domain_controllers: [{ ...DCS[1], directory_service_access_audit: 'not-configured' }], events: [{ event_id: 4662, at: ago(0), dc_ref: 'dc2', account: 'MSOL_ab12', remote_ip: '10.0.5.20', properties: [ALL] }] } }] });
  assert.ok(s.get("SELECT id FROM alerts WHERE rule_id='CG-DCSYNC-UNEXPECTED-255' AND title LIKE '%msol_ab12%'"), 'a retired replicator is no longer authorised');
  assert.ok(s.get("SELECT id FROM alerts WHERE rule_id='CG-DCSYNC-BLIND-255'"));
  assert.equal(s.get("SELECT COUNT(*) n FROM actions").n, 0, 'nothing is changed on the domain');
  assert.ok(s.get("SELECT 1 FROM audit WHERE action='replicator.approved'"));
});
