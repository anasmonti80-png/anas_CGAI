// CG-202: normalized web protection evidence from approved offline inventories.
import { choice, fail, object, timestamp } from './common.js';

const DAY = 86_400_000;
const coverageStates = ['collected', 'partial', 'unavailable'];
function sha(value) {
  fail(typeof value === 'string' && /^[a-f0-9]{64}$/.test(value), 400, 'invalid_browser_posture_digest');
  return value;
}
function rows(value, max, normalize, key) {
  fail(Array.isArray(value) && value.length <= max, 400, 'invalid_browser_posture_rows');
  const result = value.map(normalize);
  fail(new Set(result.map(key)).size === result.length, 400, 'duplicate_browser_posture_row');
  return result;
}
// CG-206: review administrative access based on approved evidence, without probing listeners.
function normalizeAdminPaths(input, checkedAt) {
  return rows(input, 200, row => {
    object(row, ['device_sha256', 'service_sha256', 'protocol', 'reachability', 'source', 'mode',
      'management_zone', 'access_path', 'mfa', 'capabilities', 'at', 'evidence_sha256'], 'browser_posture_admin_path');
    const capabilities = object(row.capabilities, ['bastion', 'ztna', 'mfa'], 'browser_posture_admin_capabilities');
    const support = field => choice(capabilities[field], ['supported', 'unsupported', 'unknown'], 'browser_posture_admin_support');
    return { device_sha256: sha(row.device_sha256), service_sha256: sha(row.service_sha256),
      protocol: choice(row.protocol, ['ssh', 'rdp', 'snmp', 'http', 'https', 'vpn'], 'browser_posture_admin_protocol'),
      reachability: choice(row.reachability, ['public', 'private', 'unknown'], 'browser_posture_admin_reachability'),
      source: choice(row.source, ['inventory', 'network-policy', 'external-observation'], 'browser_posture_admin_source'),
      mode: choice(row.mode, ['enabled', 'disabled', 'unknown'], 'browser_posture_admin_mode'),
      management_zone: choice(row.management_zone, ['trusted', 'shared', 'unknown'], 'browser_posture_admin_zone'),
      access_path: choice(row.access_path, ['direct', 'bastion', 'ztna', 'vpn', 'unknown'], 'browser_posture_admin_access_path'),
      mfa: choice(row.mfa, ['enforced', 'not-enforced', 'unknown'], 'browser_posture_admin_mfa'),
      capabilities: { bastion: support('bastion'), ztna: support('ztna'), mfa: support('mfa') },
      at: checkedAt(row.at), evidence_sha256: sha(row.evidence_sha256)
    };
  }, row => [row.device_sha256, row.service_sha256, row.protocol].join(':'));
}

function assessAdminPath(row, current) {
  if (!current(row)) return { device_sha256: row.device_sha256, service_sha256: row.service_sha256,
    protocol: row.protocol, exposure: 'stale-evidence', recommendations: [] };
  const inconsistent = row.mode === 'disabled' && row.reachability === 'public';
  const exposure = inconsistent ? 'conflicting-evidence' : row.reachability === 'public' ?
    (row.source === 'external-observation' ? 'public-observed' : 'public-declared') :
    (row.reachability === 'private' ? 'private-reported' : 'unknown');
  const recommendations = [];
  if (inconsistent || row.mode === 'unknown' || row.reachability === 'unknown') recommendations.push('verify-evidence');
  if (row.mode !== 'disabled') {
    if (row.management_zone !== 'trusted' || row.reachability === 'public') recommendations.push('review-trusted-zone');
    if (row.protocol === 'http') recommendations.push('review-secure-management-transport');
    if (row.access_path === 'direct' || row.access_path === 'unknown') {
      const options = ['bastion', 'ztna'].filter(option => row.capabilities[option] === 'supported');
      recommendations.push(...(options.length ? options.map(option => 'review-' + option) : ['verify-access-path-capability']));
    }
    if (row.mfa !== 'enforced') {
      recommendations.push(row.capabilities.mfa === 'supported' ? 'review-mfa' :
        row.capabilities.mfa === 'unsupported' ? 'review-mfa-at-intermediary' : 'verify-mfa-capability');
    }
  }
  return { ...row, exposure, recommendations };
}

export function normalizeBrowserPosture(data, observedAt, now = Date.now()) {
  object(data, ['scope_sha256', 'approval_sha256', 'coverage', 'browsers', 'management', 'admin_paths'], 'browser_posture');
  const coverage = object(data.coverage, ['browsers', 'management'], 'browser_posture_coverage');
  const lists = {
    browsers: choice(coverage.browsers, coverageStates, 'browser_posture_browser_coverage'),
    management: choice(coverage.management, coverageStates, 'browser_posture_management_coverage')
  };
  function checkedAt(raw) {
    const at = timestamp(raw, 'browser_posture_at', now);
    fail(at <= observedAt && Date.parse(observedAt) - Date.parse(at) <= 30 * DAY, 400, 'browser_posture_outside_window');
    return at;
  }
  const browsers = rows(data.browsers, 200, row => {
    object(row, ['device_sha256', 'profile_sha256', 'platform', 'browser', 'safe_browsing', 'network_protection', 'extensions', 'downloads', 'at', 'evidence_sha256'], 'browser_posture_browser');
    return {
      device_sha256: sha(row.device_sha256), profile_sha256: sha(row.profile_sha256),
      platform: choice(row.platform, ['windows', 'macos', 'linux', 'other'], 'browser_posture_platform'),
      browser: choice(row.browser, ['edge', 'chrome', 'firefox', 'other'], 'browser_posture_browser'),
      safe_browsing: choice(row.safe_browsing, ['enabled', 'disabled', 'unknown'], 'browser_posture_safe_browsing'),
      network_protection: choice(row.network_protection, ['block', 'audit', 'off', 'unknown'], 'browser_posture_network_protection'),
      extensions: choice(row.extensions, ['approved-only', 'restricted', 'unrestricted', 'unknown'], 'browser_posture_extensions'),
      downloads: choice(row.downloads, ['restricted', 'standard', 'unrestricted', 'unknown'], 'browser_posture_downloads'),
      at: checkedAt(row.at), evidence_sha256: sha(row.evidence_sha256)
    };
  }, row => row.device_sha256 + ':' + row.browser + ':' + row.profile_sha256);
  const management = rows(data.management, 200, row => {
    object(row, ['service_sha256', 'reachability', 'source', 'suspicion', 'review', 'at', 'evidence_sha256'], 'browser_posture_management');
    const source = choice(row.source, ['inventory', 'network-policy', 'external-observation'], 'browser_posture_exposure_source');
    const reachability = choice(row.reachability, ['public', 'private', 'unknown'], 'browser_posture_reachability');
    const suspicion = choice(row.suspicion, ['reported', 'not-reported', 'unknown'], 'browser_posture_suspicion');
    let review = null;
    if (row.review !== null) {
      object(row.review, ['environment', 'state', 'at', 'evidence_sha256'], 'browser_posture_review');
      fail(suspicion === 'reported', 400, 'browser_posture_review_needs_signal');
      const at = checkedAt(row.review.at);
      fail(at >= checkedAt(row.at), 400, 'browser_posture_review_before_signal');
      review = { environment: choice(row.review.environment, ['isolated'], 'browser_posture_review_environment'),
        state: choice(row.review.state, ['queued', 'reported-reviewed'], 'browser_posture_review_state'),
        at, evidence_sha256: sha(row.review.evidence_sha256) };
    }
    return { service_sha256: sha(row.service_sha256), reachability, source, suspicion, review,
      at: checkedAt(row.at), evidence_sha256: sha(row.evidence_sha256) };
  }, row => row.service_sha256);
  fail((lists.browsers !== 'unavailable' || !browsers.length) &&
    (lists.management !== 'unavailable' || !management.length), 400, 'browser_posture_coverage_conflict');
  return { scope_sha256: sha(data.scope_sha256), approval_sha256: sha(data.approval_sha256), coverage: lists, browsers, management,
    ...(data.admin_paths === undefined ? {} : { admin_paths: normalizeAdminPaths(data.admin_paths, checkedAt) }) };
}

export function assessBrowserPosture(data, { stale = false, now = Date.now() } = {}) {
  const current = row => now - Date.parse(row.at) <= 7 * DAY;
  const browsers = stale ? [] : data.browsers.map(row => {
    if (!current(row)) return { device_sha256: row.device_sha256, browser: row.browser, at: row.at, state: 'stale-evidence', gaps: [] };
    const gaps = [];
    if (row.safe_browsing !== 'enabled') gaps.push('browser-reputation');
    if (row.network_protection !== 'block') gaps.push('network-protection');
    if (['unrestricted', 'unknown'].includes(row.extensions)) gaps.push('extension-policy');
    if (['unrestricted', 'unknown'].includes(row.downloads)) gaps.push('download-policy');
    return { ...row, gaps, state: gaps.length ? 'review-controls' : 'source-reported-controls' };
  });
  const management = stale ? [] : data.management.map(row => {
    if (!current(row)) return { service_sha256: row.service_sha256, at: row.at, exposure: 'stale-evidence', isolation: 'unknown' };
    const exposure = row.reachability === 'public' ?
      (row.source === 'external-observation' ? 'public-observed' : 'public-declared') :
      (row.reachability === 'private' ? 'private-reported' : 'unknown');
    const isolation = row.suspicion !== 'reported' ? 'no-review-signal' :
      (row.review && current(row.review) ? row.review.state : 'isolated-review-required');
    return { ...row, exposure, isolation };
  });
  return { visibility: stale ? 'stale-or-revoked' : 'source-reported', coverage: data.coverage, browsers, management,
    admin_paths: stale ? [] : (data.admin_paths || []).map(row => assessAdminPath(row, current)),
    admin_path_visibility: stale ? 'stale-or-revoked' : data.admin_paths === undefined ? 'not-collected' : 'source-reported',
    prevention_verified: false, active_checks_performed: false };
}
