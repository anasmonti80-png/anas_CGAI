// CG-217 Checkov infrastructure-as-code gate. Converts a saved Checkov JSON report (`checkov -o json`, one object or an
// array with one object per framework) into one devsecops.iac_scan record for a repository commit, offline. Supported
// frameworks are pinned: Terraform (OpenTofu files are scanned by the terraform framework), Terraform plan,
// CloudFormation, Kubernetes and Bicep with Checkov major version 3; anything else is refused rather than assumed.
// Violations go back to the developer with check, file (repository-relative), lines, resource and guideline; the code
// block Checkov prints is dropped because it may contain secrets. The gate only recommends blocking the merge: it
// never deploys, never applies a fix and does not replace assessing the running environment (posture/CSPM evidence).
import { fail, object, choice, text, timestamp } from './common.js';

export const SUPPORTED = Object.freeze({ major: 3, frameworks: ['terraform', 'terraform_plan', 'cloudformation', 'kubernetes', 'bicep'] });
export const SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO', 'UNRATED'];
const MAX_VIOLATIONS = 5000;
const relPath = p => { const s = String(p || '').replace(/\\/g, '/').replace(/^[A-Za-z]:/, ''); fail(s && !s.split('/').includes('..') && s.length <= 400, 400, 'invalid_iac_file_path'); return s.replace(/^\/+/, ''); };
const range = r => Array.isArray(r) && r.length === 2 && r.every(n => Number.isInteger(n) && n >= 0 && n <= 1e7) && r[0] <= r[1] ? r : null;

// Declaration: { repository_ref, commit_sha, checkov_version, scanned_at, fail_on: [severities] }
export function validateIacDeclaration(d, now = Date.now()) {
  object(d, ['repository_ref', 'commit_sha', 'checkov_version', 'scanned_at', 'fail_on'], 'iac_declaration');
  fail(typeof d.commit_sha === 'string' && /^[0-9a-f]{40}$/.test(d.commit_sha), 400, 'invalid_iac_commit');
  fail(typeof d.checkov_version === 'string' && /^\d+\.\d+\.\d+$/.test(d.checkov_version), 400, 'invalid_iac_checkov_version');
  fail(Number(d.checkov_version.split('.')[0]) === SUPPORTED.major, 400, 'iac_checkov_version_not_supported');
  fail(Array.isArray(d.fail_on) && d.fail_on.length >= 1 && d.fail_on.every(s => SEVERITIES.includes(s)), 400, 'invalid_iac_fail_on');
  return { repository_ref: text(d.repository_ref, 'iac_repository', 200), commit_sha: d.commit_sha, checkov_version: d.checkov_version, scanned_at: timestamp(d.scanned_at, 'iac_scanned_at', now), fail_on: [...new Set(d.fail_on)] };
}

export function checkovToIacScan(report, declaration) {
  const parts = Array.isArray(report) ? report : [report];
  fail(parts.length >= 1 && parts.length <= 20 && parts.every(x => x && typeof x === 'object'), 400, 'invalid_iac_report');
  const frameworks = [], violations = [], skipped = [];
  for (const part of parts) {
    const framework = choice(part.check_type, SUPPORTED.frameworks, 'iac_framework_not_supported');
    fail(part.results && typeof part.results === 'object' && part.summary && typeof part.summary === 'object', 400, 'invalid_iac_report');
    fail(part.summary.checkov_version === declaration.checkov_version, 400, 'iac_report_version_mismatch');
    const r = part.results, list = k => { fail(r[k] === undefined || Array.isArray(r[k]), 400, 'invalid_iac_report'); return r[k] || []; };
    const failed = list('failed_checks'), skip = list('skipped_checks'), errors = list('parsing_errors');
    for (const c of failed) {
      fail(typeof c.check_id === 'string' && /^[A-Z0-9_]{3,40}$/.test(c.check_id), 400, 'invalid_iac_check');
      violations.push({ check_id: c.check_id, check_name: text(c.check_name, 'iac_check_name', 400), framework, file: relPath(c.repo_file_path || c.file_path),
        lines: range(c.file_line_range), resource: text(c.resource, 'iac_resource', 300), severity: SEVERITIES.includes(String(c.severity || '').toUpperCase()) ? String(c.severity).toUpperCase() : 'UNRATED',
        guideline: typeof c.guideline === 'string' && /^https:\/\//.test(c.guideline) ? c.guideline.slice(0, 300) : null });
    }
    for (const c of skip) skipped.push({ check_id: String(c.check_id || '').slice(0, 40), framework, file: relPath(c.repo_file_path || c.file_path), resource: String(c.resource || '').slice(0, 300),
      reason: typeof c.check_result?.suppress_comment === 'string' && c.check_result.suppress_comment.trim() ? c.check_result.suppress_comment.trim().slice(0, 300) : null });
    frameworks.push({ framework, passed: list('passed_checks').length, failed: failed.length, skipped: skip.length, parsing_errors: errors.length, resource_count: Number.isInteger(part.summary.resource_count) ? part.summary.resource_count : null });
  }
  fail(violations.length <= MAX_VIOLATIONS, 400, 'iac_report_too_large');
  return { ...declaration, frameworks, violations, skipped };
}

export function normalizeIacScan(d) {
  object(d, ['repository_ref', 'commit_sha', 'checkov_version', 'scanned_at', 'fail_on', 'frameworks', 'violations', 'skipped'], 'details');
  const decl = validateIacDeclaration({ repository_ref: d.repository_ref, commit_sha: d.commit_sha, checkov_version: d.checkov_version, scanned_at: d.scanned_at, fail_on: d.fail_on });
  fail(Array.isArray(d.frameworks) && d.frameworks.length >= 1 && d.frameworks.length <= 20 && d.frameworks.every(f => SUPPORTED.frameworks.includes(f.framework)), 400, 'invalid_iac_frameworks');
  fail(Array.isArray(d.violations) && d.violations.length <= MAX_VIOLATIONS && d.violations.every(v => v && /^[A-Z0-9_]{3,40}$/.test(v.check_id) && SEVERITIES.includes(v.severity) && SUPPORTED.frameworks.includes(v.framework) && typeof v.file === 'string' && !('code_block' in v)), 400, 'invalid_iac_violations');
  fail(Array.isArray(d.skipped) && d.skipped.length <= MAX_VIOLATIONS, 400, 'invalid_iac_skipped');
  return { ...decl, frameworks: d.frameworks.map(f => ({ framework: f.framework, passed: f.passed | 0, failed: f.failed | 0, skipped: f.skipped | 0, parsing_errors: f.parsing_errors | 0, resource_count: Number.isInteger(f.resource_count) ? f.resource_count : null })),
    violations: d.violations.map(v => ({ check_id: v.check_id, check_name: String(v.check_name).slice(0, 400), framework: v.framework, file: relPath(v.file), lines: range(v.lines), resource: String(v.resource).slice(0, 300), severity: v.severity, guideline: v.guideline || null })),
    skipped: d.skipped.map(s => ({ check_id: String(s.check_id).slice(0, 40), framework: s.framework, file: relPath(s.file), resource: String(s.resource || '').slice(0, 300), reason: s.reason ? String(s.reason).slice(0, 300) : null })) };
}

export function assessIacScan(s) {
  const blocking = s.violations.filter(v => s.fail_on.includes(v.severity)), parsing = s.frameworks.reduce((n, f) => n + f.parsing_errors, 0);
  const unexplained = s.skipped.filter(x => !x.reason);
  const gate = parsing > 0 ? 'scan-incomplete' : blocking.length ? 'block-merge-recommended' : unexplained.length ? 'review-suppressions' : 'pass';
  const by = k => Object.fromEntries([...new Set(s.violations.map(v => v[k]))].map(x => [x, s.violations.filter(v => v[k] === x).length]));
  return { ...s, gate, blocking: blocking.length, parsing_errors: parsing, unexplained_suppressions: unexplained.length, by_severity: by('severity'), by_framework: by('framework'),
    developer_feedback: s.violations.slice(0, 500).map(v => ({ ...v, blocks: s.fail_on.includes(v.severity) })),
    replaces_runtime_assessment: false, deploy_allowed: false, auto_fix: false, execution_allowed: false };
}
