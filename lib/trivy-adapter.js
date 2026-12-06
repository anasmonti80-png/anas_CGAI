// CG-218 Trivy SBOM, image, code, secret and vulnerability evidence. Converts a saved Trivy JSON report (SchemaVersion 2,
// `trivy image|fs|repo|sbom --format json`) into one devsecops.trivy_scan record, offline. Every finding keeps where the
// evidence came from: target file or package path, result class, image layer digest, and line numbers for credential_findings.
// Secret findings never keep the matched text or code lines. Secret scanning must be declared in scope for the artifact;
// a report that carries secret results when secret scanning was declared out of scope is refused whole, so private
// credential_findings outside the approved scope are never collected. Coverage limits (scanners not run, missing OS detection,
// stale vulnerability database, lock-file-only language packages) and false-positive risks (vendor backports,
// will-not-fix and end-of-life statuses, pattern-matched credential_findings) are stated with the results instead of hidden.
import { fail, object, choice, text, timestamp } from './common.js';

export const SCANNERS = ['vuln', 'secret', 'misconfig', 'license'];
export const KINDS = ['image', 'filesystem', 'repository', 'sbom'];
const CLASS_SCANNER = { 'os-pkgs': 'vuln', 'lang-pkgs': 'vuln', secret: 'secret', config: 'misconfig', 'license': 'license', 'license-file': 'license' };
const SEV = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'];
const STALE_DB_MS = 7 * 86_400_000;
const sev = v => SEV.includes(String(v || '').toUpperCase()) ? String(v).toUpperCase() : 'UNKNOWN';
const str = (v, max) => typeof v === 'string' && v.length ? v.slice(0, max) : null;
const digest = v => typeof v === 'string' && /^sha256:[0-9a-f]{64}$/.test(v) ? v : null;

// Declaration: { scan_ref, trivy_version, binary_sha256, artifact_ref, kind, authorization_ref, scanners, credential_scan_scope, db_updated_at, scanned_at }
export function validateTrivyDeclaration(d, now = Date.now()) {
  object(d, ['scan_ref', 'trivy_version', 'binary_sha256', 'artifact_ref', 'kind', 'authorization_ref', 'scanners', 'credential_scan_scope', 'db_updated_at', 'scanned_at'], 'trivy_declaration');
  fail(typeof d.trivy_version === 'string' && /^0\.(\d+)\.\d+$/.test(d.trivy_version) && Number(d.trivy_version.split('.')[1]) >= 50, 400, 'trivy_version_not_supported');
  fail(typeof d.binary_sha256 === 'string' && /^[0-9a-f]{64}$/.test(d.binary_sha256), 400, 'invalid_trivy_binary_sha256');
  fail(Array.isArray(d.scanners) && d.scanners.length >= 1 && d.scanners.every(s => SCANNERS.includes(s)), 400, 'invalid_trivy_scanners');
  const credential_scan_scope = choice(d.credential_scan_scope, ['in-scope', 'out-of-scope'], 'trivy_credential_scan_scope');
  fail(credential_scan_scope === 'in-scope' || !d.scanners.includes('secret'), 400, 'trivy_secret_scanner_out_of_scope');
  const scanned_at = timestamp(d.scanned_at, 'trivy_scanned_at', now), db_updated_at = timestamp(d.db_updated_at, 'trivy_db_updated_at', now);
  fail(db_updated_at <= scanned_at, 400, 'trivy_db_after_scan');
  return { scan_ref: text(d.scan_ref, 'trivy_scan_ref', 200), trivy_version: d.trivy_version, binary_sha256: d.binary_sha256, artifact_ref: text(d.artifact_ref, 'trivy_artifact', 300),
    kind: choice(d.kind, KINDS, 'trivy_kind'), authorization_ref: text(d.authorization_ref, 'trivy_authorization', 200), scanners: [...new Set(d.scanners)], credential_scan_scope, db_updated_at, scanned_at };
}

export function trivyToScan(report, decl) {
  fail(report && typeof report === 'object' && report.SchemaVersion === 2, 400, 'trivy_schema_not_supported');
  fail(Array.isArray(report.Results ?? []) && (report.Results ?? []).length <= 5000, 400, 'invalid_trivy_report');
  fail(String(report.ArtifactName || '') === decl.artifact_ref, 400, 'trivy_artifact_mismatch');
  const vulnerabilities = [], credential_findings = [], misconfigurations = [], classes = new Set();
  for (const r of report.Results || []) {
    const cls = String(r.Class || ''), target = str(r.Target, 300) || '(unnamed)'; classes.add(cls);
    if (Array.isArray(r.Secrets) && r.Secrets.length) fail(decl.credential_scan_scope === 'in-scope', 400, 'trivy_secrets_out_of_scope');
    for (const v of r.Vulnerabilities || []) {
      fail(typeof v.VulnerabilityID === 'string' && v.VulnerabilityID.length <= 80, 400, 'invalid_trivy_vulnerability');
      vulnerabilities.push({ id: v.VulnerabilityID, package: str(v.PkgName, 200), package_path: str(v.PkgPath, 300), installed: str(v.InstalledVersion, 100), fixed: str(v.FixedVersion, 200),
        status: str(v.Status, 30) || 'unknown', severity: sev(v.Severity), severity_source: str(v.SeveritySource, 40), class: cls, target, layer: digest(v.Layer?.Digest), url: str(v.PrimaryURL, 300) });
    }
    // Only where a secret was found, never what it is.
    for (const s of r.Secrets || []) credential_findings.push({ rule: str(s.RuleID, 100), category: str(s.Category, 100), severity: sev(s.Severity), target, lines: Number.isInteger(s.StartLine) ? [s.StartLine, Number.isInteger(s.EndLine) ? s.EndLine : s.StartLine] : null, layer: digest(s.Layer?.Digest) });
    for (const m of r.Misconfigurations || []) if (m.Status === 'FAIL') misconfigurations.push({ id: str(m.ID || m.AVDID, 40), title: str(m.Title, 300), severity: sev(m.Severity), target, lines: Number.isInteger(m.CauseMetadata?.StartLine) ? [m.CauseMetadata.StartLine, m.CauseMetadata.EndLine ?? m.CauseMetadata.StartLine] : null });
  }
  const os = report.Metadata?.OS ? { family: str(report.Metadata.OS.Family, 50), name: str(report.Metadata.OS.Name, 50), eosl: report.Metadata.OS.EOSL === true } : null;
  return { ...decl, image: decl.kind === 'image' ? { id: digest(report.Metadata?.ImageID), repo_digests: (report.Metadata?.RepoDigests || []).slice(0, 5).map(x => String(x).slice(0, 300)) } : null,
    os, classes: [...classes].filter(Boolean).sort(), vulnerabilities: vulnerabilities.slice(0, 20000), credential_findings, misconfigurations: misconfigurations.slice(0, 5000) };
}

export function normalizeTrivyScan(d) {
  object(d, ['scan_ref', 'trivy_version', 'binary_sha256', 'artifact_ref', 'kind', 'authorization_ref', 'scanners', 'credential_scan_scope', 'db_updated_at', 'scanned_at', 'image', 'os', 'classes', 'vulnerabilities', 'credential_findings', 'misconfigurations'], 'details');
  const decl = validateTrivyDeclaration(Object.fromEntries(['scan_ref', 'trivy_version', 'binary_sha256', 'artifact_ref', 'kind', 'authorization_ref', 'scanners', 'credential_scan_scope', 'db_updated_at', 'scanned_at'].map(k => [k, d[k]])));
  fail(['vulnerabilities', 'credential_findings', 'misconfigurations', 'classes'].every(k => Array.isArray(d[k]) && d[k].length <= 20000), 400, 'invalid_trivy_scan');
  fail(d.credential_findings.every(s => s && Object.keys(s).every(k => ['rule', 'category', 'severity', 'target', 'lines', 'layer'].includes(k))), 400, 'trivy_secret_content_refused');
  fail(decl.credential_scan_scope === 'in-scope' || d.credential_findings.length === 0, 400, 'trivy_secrets_out_of_scope');
  return { ...decl, image: d.image || null, os: d.os || null, classes: d.classes.map(String), vulnerabilities: d.vulnerabilities, credential_findings: d.credential_findings, misconfigurations: d.misconfigurations };
}

export function assessTrivyScan(s) {
  const limits = [], risks = [];
  const ran = new Set(s.classes.map(c => CLASS_SCANNER[c]).filter(Boolean));
  for (const sc of SCANNERS) if (!s.scanners.includes(sc)) limits.push({ code: `scanner-not-run:${sc}`, en: `The ${sc} scanner was not run; its findings are absent, not clean.`, ar: `لم يُشغّل الفاحص ${sc}؛ غياب نتائجه لا يعني سلامة.` });
  if (s.kind === 'image' && !s.os) limits.push({ code: 'os-not-detected', en: 'No operating system was detected in the image: OS package vulnerabilities are not covered.', ar: 'لم يُكتشف نظام تشغيل في الصورة، فثغرات حزم النظام غير مغطاة.' });
  if (s.os?.eosl) limits.push({ code: 'os-end-of-support', en: 'The image OS is end of service life: new vulnerabilities may have no advisory or fix.', ar: 'نظام تشغيل الصورة خارج الدعم، وقد لا تصدر للثغرات الجديدة نشرات أو إصلاحات.' });
  if (Date.parse(s.scanned_at) - Date.parse(s.db_updated_at) > STALE_DB_MS) limits.push({ code: 'stale-vulnerability-db', en: 'The vulnerability database was older than 7 days at scan time.', ar: 'كانت قاعدة بيانات الثغرات أقدم من 7 أيام وقت الفحص.' });
  if (s.scanners.includes('vuln') && !ran.has('vuln')) limits.push({ code: 'no-packages-found', en: 'The vulnerability scanner found no packages to assess.', ar: 'لم يجد فاحص الثغرات حزمًا لتقييمها.' });
  if (s.kind !== 'image') limits.push({ code: 'lockfile-only', en: 'Language packages come from lock and manifest files only; vendored or downloaded code at runtime is not seen.', ar: 'حزم اللغات تأتي من ملفات القفل والبيان فقط، ولا تُرى الشيفرة المضمّنة أو المنزّلة وقت التشغيل.' });
  const vendor = s.vulnerabilities.filter(v => v.class === 'os-pkgs' && v.severity_source && v.severity_source !== 'nvd').length;
  if (vendor) risks.push({ code: 'vendor-backports', count: vendor, en: 'Distribution packages may carry backported fixes; the distribution advisory decides, not the upstream version number.', ar: 'قد تحمل حزم التوزيعة إصلاحات منقولة؛ والحكم لنشرة التوزيعة لا لرقم الإصدار الأصلي.' });
  const nofix = s.vulnerabilities.filter(v => ['will_not_fix', 'end_of_life', 'fix_deferred'].includes(v.status)).length;
  if (nofix) risks.push({ code: 'no-fix-status', count: nofix, en: 'Findings marked will-not-fix, deferred or end-of-life need a risk decision, not a patch ticket.', ar: 'النتائج الموسومة «لن تُصلح» أو «مؤجلة» أو «انتهى دعمها» تحتاج قرار مخاطر لا تذكرة ترقيع.' });
  if (s.credential_findings.length) risks.push({ code: 'pattern-matched-credential_findings', count: s.credential_findings.length, en: 'Secret findings are pattern matches: confirm each with the owner before treating it as a live credential.', ar: 'نتائج الأسرار مطابقات أنماط: أكّد كل واحدة مع المالك قبل معاملتها كبيانات اعتماد فعلية.' });
  const count = (list, x) => list.filter(v => v.severity === x).length;
  const severity = Object.fromEntries(SEV.map(x => [x.toLowerCase(), count(s.vulnerabilities, x)]));
  return { ...s, severity, fixable: s.vulnerabilities.filter(v => v.fixed).length, coverage_limits: limits, false_positive_risks: risks, credential_values_stored: false, execution_allowed: false };
}
