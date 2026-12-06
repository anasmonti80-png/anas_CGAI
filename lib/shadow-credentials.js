// CG-256 Shadow Credentials changes. Writes to msDS-KeyCredentialLink (the key-trust public key credentials of a user or
// computer object) are audited from domain controller Event 5136 (Audit Directory Service Changes) and each writer is
// reviewed: who wrote the value, from which logon session and address (joined to 4624 by logon ID), on which object.
// A key credential added by a writer that is not authorised for that object class raises an alert. Authorised writers
// are the identity-provisioning accounts (such as Entra Connect / Azure AD Connect or ADFS) that one administrator
// proposes and a second administrator approves, and a computer writing its own key credential during Windows Hello for
// Business or Autopilot enrolment. Device-registration objects (msDS-Device) are recorded, not alerted. No account is
// trusted by name pattern. CyberGuard never removes a key credential; it shows the evidence for a person to act on.
// References: Elastic prebuilt rule "Potential Shadow Credentials added to AD Object" (5136, msDS-KeyCredentialLink,
// T1556 and T1098); ASD/CISA and partners, "Detecting and mitigating Active Directory compromises" (September 2026
// update adds a Shadow Credentials section).
import { fail, object, text, choice, timestamp } from './common.js';

export const ATTRIBUTE = 'msDS-KeyCredentialLink';
export const OBJECT_CLASSES = ['user', 'computer', 'msDS-Device', 'other'];
export const WRITER_KINDS = ['entra-connect', 'adfs', 'identity-provisioning', 'other'];
export const REFERENCES = [
  { id: 'Elastic: Potential Shadow Credentials added to AD Object', url: 'https://www.elastic.co/guide/en/security/current/potential-shadow-credentials-added-to-ad-object.html' },
  { id: 'ASD/CISA Detecting and mitigating Active Directory compromises (September 2026)', url: 'https://www.cyber.gov.au/business-government/detecting-responding-to-threats/detecting-and-mitigating-active-directory-compromises' },
];

const addr = (v, n) => { const a = text(v, n, 64).toLowerCase(); fail(/^[0-9a-f.:]+$/.test(a) && /[.:]/.test(a), 400, `invalid_${n}`); return a.replace(/^::ffff:/, ''); };
const acct = (v, n) => text(v, n, 256).toLowerCase();
// The first relative name of a distinguished name: CN=WS01,OU=... -> ws01
export const cnOf = dn => (String(dn).match(/^\s*cn=((?:\\,|[^,])+)/i)?.[1] || '').replace(/\\,/g, ',').trim().toLowerCase();

// Telemetry details of kind identity.key_credential_change.
export function normalizeKeyCredentialChanges(d, now = Date.now()) {
  object(d, ['collection_id', 'domain', 'changes', 'logons'], 'details');
  fail(Array.isArray(d.changes) && d.changes.length >= 1 && d.changes.length <= 5000, 400, 'invalid_key_credential_changes');
  fail(d.logons == null || (Array.isArray(d.logons) && d.logons.length <= 10000), 400, 'invalid_key_credential_logons');
  const changes = d.changes.map((x, i) => {
    object(x, ['at', 'dc', 'attribute', 'operation', 'object_dn', 'object_guid', 'object_class', 'writer_account', 'writer_sid', 'writer_logon_id', 'source_ip', 'op_correlation_id', 'value_is_key_credential'], `key_credential_change_${i}`);
    fail(x.attribute === ATTRIBUTE, 400, 'key_credential_change_must_be_msds_keycredentiallink');
    return { at: timestamp(x.at, 'key_credential_at', now), dc: text(x.dc, 'key_credential_dc', 255).toLowerCase(), operation: choice(x.operation, ['value-added', 'value-deleted'], 'key_credential_operation'),
      object_dn: text(x.object_dn, 'key_credential_object_dn', 1000), object_guid: x.object_guid ? text(x.object_guid, 'key_credential_object_guid', 40).toLowerCase() : null, object_class: choice(x.object_class, OBJECT_CLASSES, 'key_credential_object_class'),
      writer_account: acct(x.writer_account, 'key_credential_writer'), writer_sid: x.writer_sid ? text(x.writer_sid, 'key_credential_writer_sid', 200) : null, writer_logon_id: x.writer_logon_id ? text(String(x.writer_logon_id), 'key_credential_logon_id', 40).toLowerCase() : null,
      source_ip: x.source_ip ? addr(x.source_ip, 'key_credential_source_ip') : null, op_correlation_id: x.op_correlation_id ? text(x.op_correlation_id, 'key_credential_correlation', 60).toLowerCase() : null, value_is_key_credential: x.value_is_key_credential !== false };
  });
  const logons = (d.logons || []).map((x, i) => { object(x, ['at', 'dc', 'account', 'logon_id', 'remote_ip', 'remote_host'], `key_credential_logon_${i}`);
    return { at: timestamp(x.at, 'key_credential_logon_at', now), dc: text(x.dc, 'key_credential_logon_dc', 255).toLowerCase(), account: acct(x.account, 'key_credential_logon_account'), logon_id: text(String(x.logon_id), 'key_credential_logon_logon_id', 40).toLowerCase(), remote_ip: x.remote_ip ? addr(x.remote_ip, 'key_credential_logon_ip') : null, remote_host: x.remote_host ? text(x.remote_host, 'key_credential_logon_host', 255).toLowerCase() : null }; });
  return { collection_id: text(d.collection_id, 'key_credential_collection_id', 200), domain: text(d.domain, 'key_credential_domain', 255).toLowerCase(), changes, logons };
}

// The writer of each change, with its session joined to 4624 by logon ID on the same domain controller.
export function attribute(details) {
  const logons = new Map(details.logons.map(l => [`${l.dc}|${l.logon_id}`, l]));
  return details.changes.map(c => { const l = c.writer_logon_id ? logons.get(`${c.dc}|${c.writer_logon_id}`) : null;
    return { ...c, source_ip: c.source_ip || l?.remote_ip || null, source_host: l?.remote_host || null, session: l ? 'matched-4624' : c.writer_logon_id ? 'logon-not-found' : 'no-logon-id' }; });
}

export function classifyChange(c, writers) {
  if (c.operation === 'value-deleted') return { verdict: 'removal-recorded', reasons: [] };
  if (!c.value_is_key_credential) return { verdict: 'not-a-key-credential-value', reasons: [] };
  if (c.object_class === 'msDS-Device') return { verdict: 'device-registration-object', reasons: [] };
  const target = cnOf(c.object_dn);
  if (c.object_class === 'computer' && c.writer_account.endsWith('$') && c.writer_account.slice(0, -1) === target) return { verdict: 'computer-self-enrollment', reasons: [] };
  const w = writers.find(x => x.account === c.writer_account);
  if (w) {
    if (!w.allowed_object_classes.includes(c.object_class)) return { verdict: 'unauthorised', writer_id: w.id, reasons: ['object-class-not-authorised-for-writer'] };
    if (w.allowed_addresses.length && c.source_ip && !w.allowed_addresses.includes(c.source_ip)) return { verdict: 'unauthorised', writer_id: w.id, reasons: ['address-not-authorised-for-writer'] };
    return { verdict: 'approved-writer', writer_id: w.id, reasons: c.source_ip ? [] : ['address-not-verified'] };
  }
  return { verdict: 'unauthorised', reasons: [c.object_class === 'computer' && c.writer_account.endsWith('$') ? 'computer-wrote-another-object' : 'writer-not-authorised-for-key-credentials'] };
}

export function normalizeWriter(input) {
  object(input, ['domain', 'account', 'account_sid', 'kind', 'allowed_object_classes', 'allowed_addresses', 'rationale', 'approval_ref'], 'key_credential_writer');
  fail(Array.isArray(input.allowed_object_classes) && input.allowed_object_classes.length >= 1 && input.allowed_object_classes.length <= 2, 400, 'invalid_key_credential_writer_object_classes');
  fail(input.allowed_addresses == null || (Array.isArray(input.allowed_addresses) && input.allowed_addresses.length <= 20), 400, 'invalid_key_credential_writer_addresses');
  return { domain: text(input.domain, 'key_credential_writer_domain', 255).toLowerCase(), account: acct(input.account, 'key_credential_writer_account'), account_sid: input.account_sid ? text(input.account_sid, 'key_credential_writer_sid', 200) : null, kind: choice(input.kind, WRITER_KINDS, 'key_credential_writer_kind'),
    allowed_object_classes: [...new Set(input.allowed_object_classes.map(c => choice(c, ['user', 'computer'], 'key_credential_writer_object_class')))], allowed_addresses: (input.allowed_addresses || []).map((a, i) => addr(a, `key_credential_writer_address_${i}`)),
    rationale: text(input.rationale, 'key_credential_writer_rationale', 2000), approval_ref: text(input.approval_ref, 'key_credential_writer_approval_ref', 300) };
}

export const LIMITS = [
  ['Event 5136 is generated only when "Audit Directory Service Changes" is enabled on the domain controllers and the object auditing (SACL) covers the attribute; without it, a key credential write is not visible.', 'لا يُولَّد الحدث 5136 إلا عند تفعيل "Audit Directory Service Changes" على وحدات التحكم بالمجال وشمول تدقيق الكائن (SACL) لهذه الخاصية؛ ودونه لا تُرى كتابة بيانات اعتماد المفتاح.'],
  ['Windows Hello for Business, Autopilot, Entra Connect and ADFS legitimately write key credentials. A computer writing its own value is recorded as self-enrolment; every other writer must be approved by two administrators for the object class.', 'Windows Hello for Business وAutopilot وEntra Connect وADFS تكتب بيانات اعتماد المفاتيح بشكل مشروع. وكتابة الجهاز لقيمته تُسجَّل كتسجيل ذاتي؛ وأي كاتب آخر يحتاج اعتماد مسؤولَين لفئة الكائن.'],
  ['The writer address comes from the event or from 4624 by logon ID; without a matching 4624 the writer is attributed to the account only.', 'عنوان الكاتب يأتي من الحدث أو من 4624 عبر معرف الجلسة؛ ودون 4624 مطابق يُنسب للحساب فقط.'],
  ['CyberGuard never removes key credentials. Remove only the unauthorised value after preserving the 5136 event, the writer session and the value, and verify the rollback.', 'لا يحذف CyberGuard بيانات اعتماد المفاتيح أبدًا. تُحذف القيمة غير المصرح بها فقط بعد حفظ الحدث 5136 وجلسة الكاتب والقيمة، ثم يُتحقق من التراجع.'],
];
