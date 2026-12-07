// CG-211 Prowler cloud posture adapter. Converts a saved Prowler OSS JSON-OCSF report (an array of OCSF Detection
// Findings, class_uid 2004) into cloud.finding events. Support is pinned: only the providers and the Prowler major
// version listed in SUPPORTED were exercised, and anything else is refused rather than assumed to work.
// The scan must have run with temporary, read-only credentials bound to one declared tenant/account. The declaration
// carries only the role or policy name and the session window, never a key, token or secret, and every finding must
// belong to the declared account: one finding from another tenant refuses the whole file (tenant isolation).
import { fail, object, choice, timestamp } from './common.js';
import { gcpProjectPattern } from './connectors/gcp.js';

export const SUPPORTED = Object.freeze({ major: 5, providers: ['aws', 'azure', 'gcp'] });
const ACCOUNT = { aws: /^\d{12}$/, azure: /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/, gcp: gcpProjectPattern };
const READ_ONLY = {
  aws: ['SecurityAudit', 'ViewOnlyAccess', 'ReadOnlyAccess'],
  azure: ['Reader', 'Security Reader'],
  gcp: ['roles/viewer', 'roles/iam.securityReviewer', 'roles/cloudasset.viewer']
};
const MAX_SESSION_MS = 12 * 3_600_000;
const SECRET = /(AKIA|ASIA)[A-Z0-9]{16}|-----BEGIN|secret|password|token=|sig=/i;
const SEVERITY = { critical: 'critical', high: 'high', medium: 'medium', low: 'low', informational: 'info' };

// Declaration: { provider, account_id, prowler_version, credential: { kind, read_only_policies, issued_at, expires_at }, scan_started_at, scan_finished_at }
export function validateDeclaration(d, now = Date.now()) {
  object(d, ['provider', 'account_id', 'prowler_version', 'credential', 'scan_started_at', 'scan_finished_at'], 'prowler_declaration');
  fail(!SECRET.test(JSON.stringify(d)), 400, 'prowler_declaration_contains_secret');
  const provider = choice(d.provider, SUPPORTED.providers, 'prowler_provider_not_supported');
  fail(typeof d.account_id === 'string' && ACCOUNT[provider].test(d.account_id), 400, 'invalid_prowler_account');
  fail(typeof d.prowler_version === 'string' && /^\d+\.\d+\.\d+$/.test(d.prowler_version), 400, 'invalid_prowler_version');
  fail(Number(d.prowler_version.split('.')[0]) === SUPPORTED.major, 400, 'prowler_version_not_supported');
  const c = object(d.credential, ['kind', 'read_only_policies', 'issued_at', 'expires_at'], 'prowler_credential');
  fail(c.kind === 'temporary', 400, 'prowler_credential_not_temporary');
  fail(Array.isArray(c.read_only_policies) && c.read_only_policies.length >= 1 && c.read_only_policies.length <= 5 &&
    c.read_only_policies.every(p => READ_ONLY[provider].includes(p)), 400, 'prowler_credential_not_read_only');
  const issued_at = timestamp(c.issued_at, 'prowler_credential_issued', now);
  const expires_at = timestamp(c.expires_at, 'prowler_credential_expires', now + MAX_SESSION_MS);
  fail(issued_at < expires_at && Date.parse(expires_at) - Date.parse(issued_at) <= MAX_SESSION_MS, 400, 'prowler_credential_window');
  const scan_started_at = timestamp(d.scan_started_at, 'prowler_scan_started', now);
  const scan_finished_at = timestamp(d.scan_finished_at, 'prowler_scan_finished', now);
  fail(issued_at <= scan_started_at && scan_started_at <= scan_finished_at && scan_finished_at <= expires_at, 400, 'prowler_scan_outside_credential_window');
  return { provider, account_id: d.account_id, prowler_version: d.prowler_version,
    credential: { kind: 'temporary', read_only_policies: [...c.read_only_policies], issued_at, expires_at }, scan_started_at, scan_finished_at };
}

const str = (v, max) => typeof v === 'string' && v.length ? v.slice(0, max) : null;

export function prowlerFindings(report, declaration) {
  fail(Array.isArray(report) && report.length <= 20_000, 400, 'invalid_prowler_report');
  const out = [];
  for (const f of report) {
    fail(f && typeof f === 'object' && f.class_uid === 2004, 400, 'prowler_not_ocsf_detection_finding');
    fail(f.metadata?.product?.name === 'Prowler', 400, 'prowler_product_mismatch');
    fail(f.metadata.product.version === declaration.prowler_version, 400, 'prowler_report_version_mismatch');
    fail(f.cloud?.provider === declaration.provider, 400, 'prowler_report_provider_mismatch');
    fail(String(f.cloud?.account?.uid) === declaration.account_id, 400, 'prowler_tenant_isolation_violation');
    const status = choice(f.status_code, ['PASS', 'FAIL', 'MANUAL'], 'prowler_status_code');
    const severity = SEVERITY[String(f.severity || '').toLowerCase()];
    fail(severity, 400, 'invalid_prowler_severity');
    const check = str(f.metadata.event_code, 150), uid = str(f.finding_info?.uid, 300), title = str(f.finding_info?.title, 300);
    fail(check && uid && title, 400, 'invalid_prowler_finding');
    const resource = Array.isArray(f.resources) ? f.resources[0] : null;
    out.push({ finding_id: uid, provider: declaration.provider, account_id: declaration.account_id,
      region: str(f.cloud.region, 40) || str(resource?.region, 40), product: 'prowler', title, severity,
      resource_type: str(resource?.type, 200), resource_id: str(resource?.uid, 500),
      status: status === 'FAIL' ? 'active' : 'resolved',
      compliance: status === 'FAIL' ? 'failed' : status === 'PASS' ? 'passed' : 'not-available',
      types: [`prowler-check:${check}`, `prowler-version:${declaration.prowler_version}`, 'credential:temporary-read-only'],
      first_seen: null, updated_at: declaration.scan_finished_at });
  }
  return out;
}
