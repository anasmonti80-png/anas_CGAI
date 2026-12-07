import test from 'node:test';
import assert from 'node:assert/strict';
import { Store } from '../lib/store.js';
import { Domain } from '../lib/domain.js';
import { normalizeKeyCredentialChanges, attribute, classifyChange, cnOf } from '../lib/shadow-credentials.js';

const ago = m => new Date(Date.now() - m * 60000).toISOString().replace(/\.\d{3}Z$/, '.000Z');
const K = 'msDS-KeyCredentialLink';
const CHANGES = () => [
  { at: ago(50), dc: 'DC1.lab.example', attribute: K, operation: 'value-added', object_dn: 'CN=WS01,OU=Workstations,DC=lab,DC=example', object_guid: 'g-ws01', object_class: 'computer', writer_account: 'WS01$', writer_logon_id: '0x1' },
  { at: ago(40), dc: 'DC1.lab.example', attribute: K, operation: 'value-added', object_dn: 'CN=Sara Admin,OU=Admins,DC=lab,DC=example', object_guid: 'g-sara', object_class: 'user', writer_account: 'MSOL_ab12', writer_logon_id: '0x2', source_ip: '10.0.5.20' },
  { at: ago(30), dc: 'DC1.lab.example', attribute: K, operation: 'value-added', object_dn: 'CN=DC2,OU=Domain Controllers,DC=lab,DC=example', object_guid: 'g-dc2', object_class: 'computer', writer_account: 'helpdesk1', writer_logon_id: '0x3' },
  { at: ago(25), dc: 'DC1.lab.example', attribute: K, operation: 'value-added', object_dn: 'CN=SRV9,OU=Servers,DC=lab,DC=example', object_guid: 'g-srv9', object_class: 'computer', writer_account: 'WS01$', writer_logon_id: '0x1' },
  { at: ago(20), dc: 'DC1.lab.example', attribute: K, operation: 'value-added', object_dn: 'CN=1234,CN=RegisteredDevices,DC=lab,DC=example', object_class: 'msDS-Device', writer_account: 'adfs-svc' },
  { at: ago(10), dc: 'DC1.lab.example', attribute: K, operation: 'value-deleted', object_dn: 'CN=DC2,OU=Domain Controllers,DC=lab,DC=example', object_class: 'computer', writer_account: 'it-admin' },
];
const LOGONS = [{ at: ago(31), dc: 'dc1.lab.example', account: 'helpdesk1', logon_id: '0x3', remote_ip: '10.0.9.99', remote_host: 'WKS-77' }];

test('key credential writes are reviewed with their writer, session and address, computer self-enrolment and approved writers are expected, and any other writer is alerted (CG-256)', () => {
  const x = normalizeKeyCredentialChanges({ collection_id: 'k1', domain: 'LAB.example', changes: CHANGES(), logons: LOGONS });
  assert.equal(cnOf('CN=Doe\\, Jane,OU=U,DC=x'), 'doe, jane');
  const a = attribute(x);
  assert.deepEqual([a[2].source_ip, a[2].source_host, a[2].session], ['10.0.9.99', 'wks-77', 'matched-4624'], 'the writer session is joined to 4624 by logon ID');
  assert.equal(a[0].session, 'logon-not-found');
  const none = a.map(c => classifyChange(c, []));
  assert.deepEqual(none.map(v => v.verdict), ['computer-self-enrollment', 'unauthorised', 'unauthorised', 'unauthorised', 'device-registration-object', 'removal-recorded']);
  assert.deepEqual(none[1].reasons, ['writer-not-authorised-for-key-credentials'], 'an MSOL_ name is not trusted by pattern');
  assert.deepEqual(none[3].reasons, ['computer-wrote-another-object']);
  const w = [{ id: 7, account: 'msol_ab12', allowed_object_classes: ['user'], allowed_addresses: ['10.0.5.20'] }];
  assert.equal(classifyChange(a[1], w).verdict, 'approved-writer');
  assert.deepEqual(classifyChange({ ...a[1], object_class: 'computer' }, w).reasons, ['object-class-not-authorised-for-writer']);
  assert.deepEqual(classifyChange({ ...a[1], source_ip: '10.0.5.21' }, w).reasons, ['address-not-authorised-for-writer']);
  assert.throws(() => normalizeKeyCredentialChanges({ collection_id: 'k', domain: 'd', changes: [{ ...CHANGES()[0], attribute: 'userCertificate' }] }), /key_credential_change_must_be_msds_keycredentiallink/);
  assert.throws(() => normalizeKeyCredentialChanges({ collection_id: 'k', domain: 'd', changes: [{ ...CHANGES()[0], operation: 'replace' }] }), /invalid_key_credential_operation/);
});

test('CG-256 ingest alerts unauthorised key credential writers, and writers need a second administrator', t => {
  const s = new Store(':memory:'); t.after(() => s.close()); const d = new Domain(s, {});
  for (const [u, role] of [['admin1', 'admin'], ['admin2', 'admin'], ['analyst', 'analyst']]) s.run('INSERT INTO users VALUES (?,?,?,?,?)', u, u, 'fixture-not-a-password-hash', role, new Date().toISOString());
  assert.throws(() => d.proposeKeyCredentialWriter('analyst', { domain: 'lab.example', account: 'MSOL_ab12', kind: 'entra-connect', allowed_object_classes: ['user'], rationale: 'r', approval_ref: 'x' }), /key_credential_writer_requires_admin/);
  assert.throws(() => d.proposeKeyCredentialWriter('admin1', { domain: 'lab.example', account: 'MSOL_ab12', kind: 'entra-connect', allowed_object_classes: ['msDS-Device'], rationale: 'r', approval_ref: 'x' }), /invalid_key_credential_writer_object_class/);
  const p = d.proposeKeyCredentialWriter('admin1', { domain: 'lab.example', account: 'MSOL_ab12', kind: 'entra-connect', allowed_object_classes: ['user'], allowed_addresses: ['10.0.5.20'], rationale: 'Entra Connect key trust sync', approval_ref: 'CHG-256' });
  assert.throws(() => d.decideKeyCredentialWriter('admin1', p.id, { decision: 'approved', note: 'self' }), /key_credential_writer_needs_second_admin/);
  assert.equal(d.decideKeyCredentialWriter('admin2', p.id, { decision: 'approved', note: 'Verified with identity team' }).status, 'approved');
  const src = d.createSource('admin1', { name: 'DC 5136 export', stale_seconds: 86400 });
  d.ingest('admin1', src.id, { schema_version: 'cg.telemetry/1', events: [{ event_id: 'k1', kind: 'identity.key_credential_change', observed_at: ago(1), asset: { external_id: 'dc-collector', hostname: 'DC-COLLECTOR', os_family: 'windows', device_type: 'server', addresses: [] }, details: { collection_id: 'k1', domain: 'lab.example', changes: CHANGES(), logons: LOGONS } }] });
  const al = s.all("SELECT title,severity FROM alerts WHERE rule_id='CG-SHADOWCRED-256' ORDER BY title");
  assert.equal(al.length, 2); assert.ok(al.every(a => a.severity === 'high'));
  assert.ok(al.some(a => /CN=DC2.*helpdesk1 from 10\.0\.9\.99 on dc1\.lab\.example .*writer-not-authorised-for-key-credentials/.test(a.title)));
  assert.ok(al.some(a => /CN=SRV9.*ws01\$.*computer-wrote-another-object/.test(a.title)));
  const v = d.shadowCredentials();
  assert.deepEqual([v.counts.changes, v.counts.unauthorised, v.counts.approved_writer, v.counts.computer_self_enrollment, v.counts.device_registration_object, v.counts.removals], [6, 2, 1, 1, 1, 1]);
  assert.match(v.claim, /never removes a key credential/); assert.ok(v.limits.some(l => /Audit Directory Service Changes/.test(l.en)));
  assert.equal(s.get('SELECT COUNT(*) n FROM actions').n, 0, 'nothing is changed in the directory');
  assert.ok(s.get("SELECT 1 FROM audit WHERE action='key_credential_writer.approved'"));
});
