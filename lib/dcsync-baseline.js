// CG-255 DCSync replication baseline. Directory replication requests are compared against the sources that may
// replicate: the domain controllers reported in the collection and the non-DC replicators (Entra Connect, privileged
// access management tools and similar) that an administrator proposed and a second administrator approved. Every
// request keeps the account, the source address or host and the time; one from an account or address that is not
// authorised for replication is alerted. The two detection techniques of the ASD/CISA guidance are read as exported
// events, never configured by CyberGuard:
//  - RPC auditing (preferred): Event 5712 for the MS-DRSR interface e3514235-4b06-11d1-ab04-00c04fc2dcd2, opnum 3. It
//    needs every domain controller on Windows Server 2019 or newer with the October 2025 cumulative update or later,
//    an RPC filter with audit enabled and "Audit RPC Events". With SMB replication the remote address may be missing,
//    so 5712 is joined to 4624 by logon ID.
//  - Directory Service Access auditing (less preferred, noisier): Event 4662 with the replication rights GUIDs; the
//    Domain-DNS class GUID with WRITE_DAC may show a permission change that enables replication.
// Reference: ASD, CISA and partners, "Detecting and mitigating Active Directory compromises" (first published September
// 2024, last updated September 2026), DCSync section and Table 8; MITRE ATT&CK DET0594 for T1003.006.
import { fail, object, text, choice, integer, timestamp } from './common.js';

export const DRS_INTERFACE = 'e3514235-4b06-11d1-ab04-00c04fc2dcd2', DRS_GETNCCHANGES_OPNUM = 3;
export const RIGHTS = {
  '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2': 'DS-Replication-Get-Changes',
  '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2': 'DS-Replication-Get-Changes-All',
  '89e95b76-444d-4c62-991a-0facbeda640c': 'DS-Replication-Get-Changes-In-Filtered-Set',
};
// The two GUIDs the guidance lists as replication-related entries in 4662; Get-Changes alone does not return secrets.
const SECRET_RIGHTS = ['1131f6ad-9c07-11d1-f79f-00c04fc2dcd2', '89e95b76-444d-4c62-991a-0facbeda640c'];
export const DOMAIN_DNS_CLASS = '19195a5b-6da0-11d0-afd3-00c04fd930c9', WRITE_DAC = 0x40000;
export const OS_VERSIONS = ['2012', '2012-r2', '2016', '2019', '2022', '2025', 'other'];
const RPC_CAPABLE_OS = ['2019', '2022', '2025'], AUDIT = ['configured', 'not-configured', 'unknown'];
export const REPLICATOR_KINDS = ['entra-connect', 'privileged-access-management', 'identity-product', 'other'];
export const REFERENCES = [
  { id: 'ASD/CISA Detecting and mitigating Active Directory compromises (September 2026)', url: 'https://www.cyber.gov.au/business-government/detecting-responding-to-threats/detecting-and-mitigating-active-directory-compromises' },
  { id: 'MITRE ATT&CK DET0594 (T1003.006)', url: 'https://attack.mitre.org/detectionstrategies/DET0594' },
  { id: 'Microsoft DS-Replication-Get-Changes-All', url: 'https://learn.microsoft.com/en-us/windows/win32/adschema/r-ds-replication-get-changes-all' },
];

const guid = (v, n) => { const g = text(v, n, 40).toLowerCase().replace(/[{}]/g, ''); fail(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(g), 400, `invalid_${n}`); return g; };
const addr = (v, n) => { const a = text(v, n, 64).toLowerCase(); fail(/^[0-9a-f.:]+$/.test(a) && /[.:]/.test(a), 400, `invalid_${n}`); return a.replace(/^::ffff:/, ''); };
const acct = (v, n) => text(v, n, 256).toLowerCase();
const tri = v => v === true ? true : v === false ? false : null;

// Telemetry details of kind identity.directory_replication.
export function normalizeReplication(d, now = Date.now()) {
  object(d, ['collection_id', 'domain', 'domain_controllers', 'events'], 'details');
  fail(Array.isArray(d.domain_controllers) && d.domain_controllers.length >= 1 && d.domain_controllers.length <= 500, 400, 'invalid_replication_domain_controllers');
  fail(Array.isArray(d.events) && d.events.length <= 10000, 400, 'invalid_replication_events');
  const domain_controllers = d.domain_controllers.map((x, i) => {
    object(x, ['dc_ref', 'hostname', 'account', 'addresses', 'os_version', 'october_2025_cu_or_later', 'rpc_audit', 'directory_service_access_audit'], `replication_dc_${i}`);
    fail(Array.isArray(x.addresses) && x.addresses.length <= 20, 400, 'invalid_replication_dc_addresses');
    const account = acct(x.account, 'replication_dc_account'); fail(account.endsWith('$'), 400, 'replication_dc_account_must_be_a_computer_account');
    return { dc_ref: text(x.dc_ref, 'replication_dc_ref', 200), hostname: text(x.hostname, 'replication_dc_hostname', 255).toLowerCase(), account, addresses: x.addresses.map((a, j) => addr(a, `replication_dc_address_${j}`)),
      os_version: choice(x.os_version, OS_VERSIONS, 'replication_dc_os_version'), october_2025_cu_or_later: tri(x.october_2025_cu_or_later),
      rpc_audit: choice(x.rpc_audit ?? 'unknown', AUDIT, 'replication_rpc_audit'), directory_service_access_audit: choice(x.directory_service_access_audit ?? 'unknown', AUDIT, 'replication_ds_access_audit') };
  });
  const refs = new Set(domain_controllers.map(x => x.dc_ref)); fail(refs.size === domain_controllers.length, 400, 'duplicate_replication_dc_ref');
  const events = d.events.map((x, i) => {
    object(x, ['event_id', 'at', 'dc_ref', 'account', 'account_sid', 'logon_id', 'remote_ip', 'remote_host', 'interface_uuid', 'opnum', 'properties', 'access_mask', 'logon_type'], `replication_event_${i}`);
    const event_id = choice(x.event_id, [5712, 4662, 4624], 'replication_event_id'), dc_ref = text(x.dc_ref, 'replication_event_dc', 200); fail(refs.has(dc_ref), 400, 'replication_event_unknown_dc');
    const e = { event_id, at: timestamp(x.at, 'replication_event_at', now), dc_ref, account: acct(x.account, 'replication_event_account'), account_sid: x.account_sid ? text(x.account_sid, 'replication_event_sid', 200) : null,
      logon_id: x.logon_id ? text(String(x.logon_id), 'replication_event_logon_id', 40).toLowerCase() : null, remote_ip: x.remote_ip ? addr(x.remote_ip, 'replication_event_remote_ip') : null, remote_host: x.remote_host ? text(x.remote_host, 'replication_event_remote_host', 255).toLowerCase() : null };
    if (event_id === 5712) { e.interface_uuid = guid(x.interface_uuid, 'replication_interface_uuid'); e.opnum = integer(x.opnum, 0, 65535, 'replication_opnum'); }
    if (event_id === 4662) { fail(Array.isArray(x.properties) && x.properties.length >= 1 && x.properties.length <= 50, 400, 'invalid_replication_properties'); e.properties = x.properties.map((p, j) => guid(p, `replication_property_${j}`)); e.access_mask = x.access_mask == null ? null : integer(x.access_mask, 0, 0xffffffff, 'replication_access_mask'); }
    if (event_id === 4624) e.logon_type = x.logon_type == null ? null : integer(x.logon_type, 0, 13, 'replication_logon_type');
    return e;
  });
  return { collection_id: text(d.collection_id, 'replication_collection_id', 200), domain: text(d.domain, 'replication_domain', 255).toLowerCase(), domain_controllers, events };
}

// What each domain controller can show, and whether the preferred RPC technique is available for the whole domain.
export function dcCoverage(dcs) {
  const rows = dcs.map(dc => {
    const rpc_capable = RPC_CAPABLE_OS.includes(dc.os_version) && dc.october_2025_cu_or_later === true, rpc = rpc_capable && dc.rpc_audit === 'configured', ds = dc.directory_service_access_audit === 'configured';
    const limits = [...(!RPC_CAPABLE_OS.includes(dc.os_version) ? ['os-older-than-windows-server-2019'] : dc.october_2025_cu_or_later === false ? ['october-2025-cumulative-update-missing'] : dc.october_2025_cu_or_later === null ? ['cumulative-update-level-unknown'] : []),
      ...(rpc_capable && dc.rpc_audit !== 'configured' ? [`rpc-audit-${dc.rpc_audit}`] : []), ...(!rpc && !ds ? ['no-replication-audit'] : [])];
    return { dc_ref: dc.dc_ref, hostname: dc.hostname, account: dc.account, os_version: dc.os_version, rpc_capable, method: rpc ? 'rpc-5712' : ds ? 'directory-service-access-4662' : 'none', limits };
  });
  const all = rows.every(r => r.rpc_capable);
  return { domain_controllers: rows, rpc_technique_available: all, preferred_technique_active: all && rows.every(r => r.method === 'rpc-5712'), blind: rows.filter(r => r.method === 'none').map(r => r.dc_ref),
    statement: all ? 'Every domain controller supports the RPC (5712) technique.' : `The RPC (5712) technique needs every domain controller on Windows Server 2019 or newer with the October 2025 cumulative update or later; ${rows.filter(r => !r.rpc_capable).map(r => r.hostname).join(', ')} do not meet it, so Directory Service Access (4662) auditing is the fallback there.`,
    statement_ar: all ? 'كل وحدات التحكم بالمجال تدعم تقنية RPC ‏(5712).' : `تقنية RPC ‏(5712) تحتاج أن تعمل كل وحدات التحكم بالمجال على Windows Server 2019 أو أحدث مع تحديث أكتوبر 2025 التراكمي أو أحدث؛ ${rows.filter(r => !r.rpc_capable).map(r => r.hostname).join('، ')} لا تحقق ذلك، فيُعتمد هناك على تدقيق الوصول لخدمة الدليل (4662).` };
}

// Replication requests from the events, attributed through 4624 by logon ID when the address is missing.
export function replicationRequests(events) {
  const logons = new Map(events.filter(e => e.event_id === 4624 && e.logon_id).map(e => [`${e.dc_ref}|${e.logon_id}`, e]));
  const out = [], rightsChanges = []; let nonReplicationRpc = 0, getChangesOnly = 0;
  for (const e of events) {
    let technique = null, rights = [];
    if (e.event_id === 5712) { if (e.interface_uuid !== DRS_INTERFACE || e.opnum !== DRS_GETNCCHANGES_OPNUM) { nonReplicationRpc++; continue; } technique = 'rpc-5712'; }
    else if (e.event_id === 4662) {
      if (e.properties.includes(DOMAIN_DNS_CLASS) && (e.access_mask == null || (e.access_mask & WRITE_DAC))) rightsChanges.push({ at: e.at, dc_ref: e.dc_ref, account: e.account, account_sid: e.account_sid, logon_id: e.logon_id });
      rights = e.properties.filter(p => RIGHTS[p]); if (!rights.length) continue;
      if (!rights.some(r => SECRET_RIGHTS.includes(r))) { getChangesOnly++; continue; } technique = 'directory-service-access-4662';
    } else continue;
    const logon = e.logon_id ? logons.get(`${e.dc_ref}|${e.logon_id}`) : null, remote_ip = e.remote_ip || logon?.remote_ip || null, remote_host = e.remote_host || logon?.remote_host || null;
    out.push({ at: e.at, dc_ref: e.dc_ref, technique, account: e.account, account_sid: e.account_sid, logon_id: e.logon_id, rights: rights.map(r => RIGHTS[r]), remote_ip, remote_host,
      attribution: remote_ip ? (e.remote_ip ? 'event-address' : 'address-from-4624') : 'account-only' });
  }
  return { requests: out, rights_changes: rightsChanges, non_replication_rpc: nonReplicationRpc, get_changes_only: getChangesOnly };
}

// Is the request from an authorised replication source? Account names are compared exactly; no name pattern is trusted.
export function classifyRequest(r, { dcs, replicators }) {
  const dc = dcs.find(d => d.account === r.account), dcAddr = new Set(dcs.flatMap(d => d.addresses));
  if (dc) {
    if (!r.remote_ip || dcAddr.has(r.remote_ip)) return { verdict: 'expected-domain-controller', source: dc.hostname, reasons: r.remote_ip ? [] : ['address-not-verified'] };
    return { verdict: 'unexpected', source: null, reasons: ['domain-controller-account-from-non-dc-address'] };
  }
  const rep = replicators.find(x => x.account === r.account);
  if (rep) {
    if (!r.remote_ip) return { verdict: 'expected-approved-replicator', source: rep.account, replicator_id: rep.id, reasons: ['address-not-verified'] };
    if (!rep.allowed_addresses.length || rep.allowed_addresses.includes(r.remote_ip)) return { verdict: 'expected-approved-replicator', source: rep.account, replicator_id: rep.id, reasons: [] };
    return { verdict: 'unexpected', source: null, replicator_id: rep.id, reasons: ['address-not-authorised-for-replication'] };
  }
  return { verdict: 'unexpected', source: null, reasons: ['account-not-authorised-for-replication', ...(r.remote_ip && !dcAddr.has(r.remote_ip) ? ['address-not-authorised-for-replication'] : [])] };
}

export function normalizeReplicator(input) {
  object(input, ['domain', 'account', 'account_sid', 'kind', 'allowed_addresses', 'rationale', 'approval_ref'], 'replicator');
  fail(input.allowed_addresses == null || (Array.isArray(input.allowed_addresses) && input.allowed_addresses.length <= 20), 400, 'invalid_replicator_allowed_addresses');
  const account = acct(input.account, 'replicator_account');
  return { domain: text(input.domain, 'replicator_domain', 255).toLowerCase(), account, account_sid: input.account_sid ? text(input.account_sid, 'replicator_sid', 200) : null, kind: choice(input.kind, REPLICATOR_KINDS, 'replicator_kind'),
    allowed_addresses: (input.allowed_addresses || []).map((a, i) => addr(a, `replicator_address_${i}`)), rationale: text(input.rationale, 'replicator_rationale', 2000), approval_ref: text(input.approval_ref, 'replicator_approval_ref', 300) };
}

export const LIMITS = [
  ['RPC auditing (Event 5712) is the preferred technique: less telemetry and a clearer signal. It needs every domain controller on Windows Server 2019 or newer with the October 2025 cumulative update or later, an RPC filter for the MS-DRSR interface with audit enabled and action permit, and "Audit RPC Events" (Success).', 'تدقيق RPC ‏(الحدث 5712) هو التقنية المفضلة: بيانات أقل وإشارة أوضح. ويحتاج أن تعمل كل وحدات التحكم بالمجال على Windows Server 2019 أو أحدث مع تحديث أكتوبر 2025 التراكمي أو أحدث، ومرشح RPC لواجهة MS-DRSR مع تفعيل التدقيق والإجراء permit، وتفعيل "Audit RPC Events" للنجاح.'],
  ['A filter with action deny blocks replication on the domain controller. CyberGuard never creates or changes RPC filters or audit policy; it reads exported events.', 'المرشح بإجراء deny يمنع النسخ على وحدة التحكم. ولا ينشئ CyberGuard مرشحات RPC أو سياسة التدقيق ولا يغيّرها؛ بل يقرأ الأحداث المصدّرة.'],
  ['When replication uses SMB, Event 5712 may not carry the remote address; CyberGuard joins it to Event 4624 by logon ID. Without a matching 4624 the request is attributed to the account only.', 'عند النسخ عبر SMB قد لا يحمل الحدث 5712 عنوان المصدر؛ فيربطه CyberGuard بالحدث 4624 عبر معرف الجلسة. ودون 4624 مطابق يُنسب الطلب للحساب فقط.'],
  ['Directory Service Access auditing (Event 4662) is the fallback: it is generated for many more directory operations. Only Get-Changes-All and Get-Changes-In-Filtered-Set count as replication requests; Get-Changes alone is counted but not alerted.', 'تدقيق الوصول لخدمة الدليل ‏(الحدث 4662) هو البديل: يُولَّد لعمليات دليل أكثر بكثير. ولا يُعد طلب نسخ إلا Get-Changes-All وGet-Changes-In-Filtered-Set؛ أما Get-Changes وحده فيُحصى ولا يُنبَّه عليه.'],
  ['Network sensors that decode DRSUAPI traffic are not used here. A domain controller with no replication auditing is a blind spot, not a clean result.', 'لا تُستخدم هنا مستشعرات الشبكة التي تفك حركة DRSUAPI. ووحدة التحكم دون تدقيق للنسخ نقطة عمياء، لا نتيجة سليمة.'],
];
