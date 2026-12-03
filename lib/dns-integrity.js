// CG-198: imports minimized evidence for DNS configuration and activity.
import { choice, digest, fail, object, timestamp } from './common.js';

const DAY = 86_400_000;
const coverageStates = ['collected', 'partial', 'unavailable'];
const actions = ['dynamic-update', 'zone-transfer', 'configuration-change', 'encrypted-dns'];
const controls = ['restricted', 'disabled', 'unrestricted', 'unknown'];

function sha(value) {
  fail(typeof value === 'string' && /^[a-f0-9]{64}$/.test(value), 400, 'invalid_dns_integrity_hash');
  return value;
}
function uniqueRows(value, limit, normalize, key) {
  fail(Array.isArray(value) && value.length <= limit, 400, 'invalid_dns_integrity_rows');
  const rows = value.map(normalize);
  fail(new Set(rows.map(key)).size === rows.length, 400, 'duplicate_dns_integrity_row');
  return rows;
}

export function normalizeDnsIntegrity(input, observedAt, now = Date.now()) {
  object(input, ['scope_sha256', 'approval_sha256', 'export_sha256', 'coverage', 'servers', 'activity'], 'dns_integrity');
  object(input.coverage, ['servers', 'activity'], 'dns_integrity_coverage');
  const coverage = {
    servers: choice(input.coverage.servers, coverageStates, 'dns_integrity_server_coverage'),
    activity: choice(input.coverage.activity, coverageStates, 'dns_integrity_activity_coverage')
  };
  const servers = uniqueRows(input.servers, 100, row => {
    object(row, ['server_sha256', 'role', 'dnssec', 'dynamic_updates', 'zone_transfers', 'configuration_sha256', 'baseline', 'backup', 'evidence_sha256'], 'dns_integrity_server');
    const role = choice(row.role, ['authoritative', 'recursive', 'mixed'], 'dns_integrity_role');
    object(row.dnssec, ['signing', 'validation'], 'dns_integrity_dnssec');
    const signing = choice(row.dnssec.signing, ['enabled', 'disabled', 'unknown', 'not-applicable'], 'dns_integrity_signing');
    const validation = choice(row.dnssec.validation, ['enabled', 'disabled', 'unknown', 'not-applicable'], 'dns_integrity_validation');
    fail((role === 'recursive') === (signing === 'not-applicable') &&
      (role === 'authoritative') === (validation === 'not-applicable'), 400, 'dns_integrity_role_mismatch');
    const snapshot = (value, label) => {
      if (value === null) return null;
      object(value, ['sha256', 'at', 'evidence_sha256'], label);
      const at = timestamp(value.at, label, now);
      fail(at <= observedAt, 400, 'dns_integrity_future_snapshot');
      return { sha256: sha(value.sha256), at, evidence_sha256: sha(value.evidence_sha256) };
    };
    return {
      server_sha256: sha(row.server_sha256), role, dnssec: { signing, validation },
      dynamic_updates: choice(row.dynamic_updates, controls, 'dns_integrity_dynamic_updates'),
      zone_transfers: choice(row.zone_transfers, controls, 'dns_integrity_zone_transfers'),
      configuration_sha256: sha(row.configuration_sha256),
      baseline: snapshot(row.baseline, 'dns_integrity_baseline'),
      backup: snapshot(row.backup, 'dns_integrity_backup'),
      evidence_sha256: sha(row.evidence_sha256)
    };
  }, row => row.server_sha256);
  const ids = new Set(servers.map(row => row.server_sha256));
  const activity = uniqueRows(input.activity, 500, row => {
    object(row, ['event_sha256', 'server_sha256', 'subject_sha256', 'kind', 'transport', 'outcome', 'at', 'policy', 'evidence_sha256'], 'dns_integrity_activity');
    const kind = choice(row.kind, actions, 'dns_integrity_activity_kind');
    const transport = choice(row.transport, ['doh', 'dot', 'doq', 'unknown', 'not-applicable'], 'dns_integrity_transport');
    fail((kind === 'encrypted-dns') === (transport !== 'not-applicable'), 400, 'dns_integrity_transport_mismatch');
    const at = timestamp(row.at, 'dns_integrity_activity_at', now);
    fail(at <= observedAt && Date.parse(observedAt) - Date.parse(at) <= 30 * DAY, 400, 'dns_integrity_activity_outside_window');
    fail(ids.has(row.server_sha256), 400, 'dns_integrity_unknown_server');
    let policy = null;
    if (row.policy !== null) {
      object(row.policy, ['decision', 'evidence_sha256'], 'dns_integrity_policy');
      policy = {
        decision: choice(row.policy.decision, ['permitted', 'denied'], 'dns_integrity_policy_decision'),
        evidence_sha256: sha(row.policy.evidence_sha256)
      };
    }
    return {
      event_sha256: sha(row.event_sha256), server_sha256: sha(row.server_sha256),
      subject_sha256: sha(row.subject_sha256), kind, transport,
      outcome: choice(row.outcome, ['succeeded', 'blocked', 'unknown'], 'dns_integrity_outcome'),
      at, policy, evidence_sha256: sha(row.evidence_sha256)
    };
  }, row => row.server_sha256 + ':' + row.event_sha256);
  fail((coverage.servers !== 'unavailable' || !servers.length) &&
    (coverage.activity !== 'unavailable' || !activity.length), 400, 'dns_integrity_coverage_conflict');
  return { scope_sha256: sha(input.scope_sha256), approval_sha256: sha(input.approval_sha256),
    export_sha256: sha(input.export_sha256), coverage, servers, activity };
}

export function scoreDnsIntegrity(data, { stale = false } = {}) {
  const servers = stale ? [] : data.servers.map(row => ({
    ...row,
    configuration_state: !row.baseline ? 'unknown' :
      row.baseline.sha256 === row.configuration_sha256 ? 'matches-baseline' : 'configuration-drift',
    backup_state: !row.backup ? 'unknown' :
      row.backup.sha256 === row.configuration_sha256 ? 'matches-configuration' : 'different-configuration'
  }));
  const activity = stale ? [] : data.activity.map(row => ({
    ...row,
    review_state: row.policy?.decision === 'denied' && row.outcome === 'succeeded' ? 'policy-conflict' :
      row.policy?.decision === 'permitted' && row.outcome === 'succeeded' ? 'reported-permitted' :
      row.outcome === 'blocked' ? 'reported-blocked' : 'needs-review'
  }));
  return { coverage: data.coverage, visibility: stale ? 'stale-or-revoked' : 'source-reported',
    servers, activity, active_checks_performed: false, restore_verified: false };
}

export function prepareDnsIntegrity({ scopeRef, authorizationRef, metadata, observedAt }) {
  for (const value of [scopeRef, authorizationRef]) {
    fail(typeof value === 'string' && /^[a-z0-9_.:-]{1,140}$/i.test(value), 400, 'invalid_dns_integrity_reference');
  }
  object(metadata, ['coverage', 'servers', 'activity'], 'dns_integrity_export');
  return normalizeDnsIntegrity({
    ...metadata, scope_sha256: digest(scopeRef), approval_sha256: digest(authorizationRef), export_sha256: digest(metadata)
  }, observedAt);
}
