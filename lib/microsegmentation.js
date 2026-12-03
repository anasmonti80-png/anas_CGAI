// CG-203: evaluate declared internal boundary and flow evidence without probing assets.
import { choice, fail, integer, object, timestamp } from './common.js';

const DAY = 86_400_000;
const coverageStates = ['collected', 'partial', 'unavailable'];
const expectedRoles = ['lab', 'user', 'directory', 'backup', 'management'];
const restrictedRoles = new Set(['directory', 'backup', 'management']);
const decisions = ['allow', 'deny', 'unknown'];

function digestRef(value) {
  fail(typeof value === 'string' && /^[a-f0-9]{64}$/.test(value), 400, 'invalid_microsegmentation_digest');
  return value;
}
function list(input, limit, normalize, key) {
  fail(Array.isArray(input) && input.length <= limit, 400, 'invalid_microsegmentation_rows');
  const rows = input.map(normalize);
  fail(new Set(rows.map(key)).size === rows.length, 400, 'duplicate_microsegmentation_row');
  return rows;
}
const flowKey = flow => [flow.from_sha256, flow.to_sha256, flow.service_sha256].join(':');

// CG-204: derive review-only exceptions from observed tuples and business-owner evidence.
function normalizeDefaultDeny(input, flowRows, window, now) {
  object(input, ['coverage', 'evidence_sha256', 'tuples'], 'microsegmentation_default_deny');
  const coverage = choice(input.coverage, coverageStates, 'microsegmentation_default_deny_coverage');
  const existing = new Map(flowRows.map(flow => [flowKey(flow), flow]));
  const tuples = list(input.tuples, 600, row => {
    object(row, ['from_sha256', 'to_sha256', 'service_sha256', 'source_sha256', 'destination_sha256',
      'protocol', 'port', 'observed_count', 'last_seen_at', 'approval', 'evidence_sha256'], 'microsegmentation_exception');
    const from_sha256 = digestRef(row.from_sha256), to_sha256 = digestRef(row.to_sha256), service_sha256 = digestRef(row.service_sha256);
    const flow = existing.get(flowKey({ from_sha256, to_sha256, service_sha256 }));
    fail(flow, 400, 'microsegmentation_exception_flow_binding');
    const observed_count = integer(row.observed_count, 1, flow.observed_count, 'microsegmentation_exception_count');
    const last_seen_at = timestamp(row.last_seen_at, 'microsegmentation_exception_seen', now);
    fail(last_seen_at >= window.start && last_seen_at <= window.end, 400, 'microsegmentation_exception_window');
    const approval = row.approval === null ? null :
      object(row.approval, ['owner_sha256', 'evidence_sha256', 'expires_at'], 'microsegmentation_exception_approval');
    return {
      from_sha256, to_sha256, service_sha256, source_sha256: digestRef(row.source_sha256),
      destination_sha256: digestRef(row.destination_sha256), protocol: choice(row.protocol, ['tcp', 'udp', 'sctp'], 'microsegmentation_exception_protocol'),
      port: integer(row.port, 1, 65535, 'microsegmentation_exception_port'), observed_count, last_seen_at,
      approval: approval && { owner_sha256: digestRef(approval.owner_sha256), evidence_sha256: digestRef(approval.evidence_sha256),
        expires_at: timestamp(approval.expires_at, 'microsegmentation_exception_expires', now + 90 * DAY) },
      evidence_sha256: digestRef(row.evidence_sha256)
    };
  }, row => [row.source_sha256, row.destination_sha256, row.protocol, row.port].join(':'));
  const totals = new Map();
  for (const row of tuples) {
    const key = flowKey(row), count = (totals.get(key) || 0) + row.observed_count;
    fail(count <= existing.get(key).observed_count, 400, 'microsegmentation_exception_count_mismatch');
    totals.set(key, count);
  }
  fail(coverage !== 'unavailable' || !tuples.length, 400, 'microsegmentation_exception_coverage_conflict');
  return { coverage, evidence_sha256: digestRef(input.evidence_sha256), tuples };
}

function assessDefaultDeny(data, stale, now) {
  const input = data.default_deny;
  if (!input || stale) return { state: stale ? 'stale-or-revoked' : 'not-collected',
    coverage: 'unavailable', exceptions: [], unresolved_required_flows: null, unreviewed_observed_flows: null, deployable: false };
  const flows = new Map(data.flows.map(row => [flowKey(row), row]));
  const candidates = new Map();
  const exceptions = input.tuples.map(row => {
    const key = flowKey(row), flow = flows.get(key);
    const review_state = flow.policy !== 'allow' ? 'current-allow-not-evidenced' :
      flow.dependency !== 'required' ? 'business-need-unverified' :
      !row.approval || Date.parse(row.approval.expires_at) <= now ? 'owner-approval-missing-or-expired' : 'candidate-for-review';
    if (review_state === 'candidate-for-review') candidates.set(key, (candidates.get(key) || 0) + row.observed_count);
    return { ...row, review_state };
  });
  const unresolved_required_flows = data.flows.filter(flow => flow.dependency === 'required' &&
    (!flow.observed_count || candidates.get(flowKey(flow)) !== flow.observed_count)).length;
  const scopeReady = data.coverage.zones === 'collected' && data.coverage.flows === 'collected' &&
    input.coverage === 'collected' && Date.parse(data.window.end) - Date.parse(data.window.start) >= 7 * DAY;
  const unreviewed_observed_flows = data.flows.filter(flow => flow.dependency === 'unknown' && flow.observed_count > 0).length;
  const state = scopeReady && candidates.size && !unresolved_required_flows && !unreviewed_observed_flows ? 'review-in-simulation' : 'hold-for-evidence';
  return { state, coverage: input.coverage, evidence_sha256: input.evidence_sha256, unresolved_required_flows, unreviewed_observed_flows, exceptions, deployable: false };
}

export function normalizeMicrosegmentation(data, observedAt, now = Date.now()) {
  object(data, ['scope_sha256', 'approval_sha256', 'coverage', 'window', 'zones', 'flows', 'default_deny'], 'microsegmentation');
  const coverage = object(data.coverage, ['zones', 'flows'], 'microsegmentation_coverage');
  const window = object(data.window, ['start', 'end'], 'microsegmentation_window');
  const start = timestamp(window.start, 'microsegmentation_start', now);
  const end = timestamp(window.end, 'microsegmentation_end', now);
  fail(start < end && end <= observedAt && Date.parse(end) - Date.parse(start) <= 30 * DAY, 400, 'microsegmentation_window');
  const zones = list(data.zones, 150, zone => {
    object(zone, ['zone_sha256', 'role', 'vlan_sha256', 'vrf_sha256', 'boundary', 'evidence_sha256'], 'microsegmentation_zone');
    return {
      zone_sha256: digestRef(zone.zone_sha256), role: choice(zone.role, [...expectedRoles, 'other'], 'microsegmentation_role'),
      vlan_sha256: zone.vlan_sha256 === null ? null : digestRef(zone.vlan_sha256),
      vrf_sha256: zone.vrf_sha256 === null ? null : digestRef(zone.vrf_sha256),
      boundary: choice(zone.boundary, ['dedicated', 'shared', 'unknown'], 'microsegmentation_boundary'),
      evidence_sha256: digestRef(zone.evidence_sha256)
    };
  }, zone => zone.zone_sha256);
  const zoneIds = new Set(zones.map(zone => zone.zone_sha256));
  const flows = list(data.flows, 600, flow => {
    object(flow, ['from_sha256', 'to_sha256', 'service_sha256', 'policy', 'proposed', 'dependency', 'observed_count', 'evidence_sha256'], 'microsegmentation_flow');
    fail(zoneIds.has(flow.from_sha256) && zoneIds.has(flow.to_sha256) && flow.from_sha256 !== flow.to_sha256,
      400, 'microsegmentation_flow_zone_binding');
    const proposed = flow.proposed === null ? null : object(flow.proposed, ['decision', 'evidence_sha256'], 'microsegmentation_proposed');
    return {
      from_sha256: flow.from_sha256, to_sha256: flow.to_sha256, service_sha256: digestRef(flow.service_sha256),
      policy: choice(flow.policy, decisions, 'microsegmentation_policy'),
      proposed: proposed && { decision: choice(proposed.decision, decisions, 'microsegmentation_proposal'),
        evidence_sha256: digestRef(proposed.evidence_sha256) },
      dependency: choice(flow.dependency, ['required', 'not-required', 'unknown'], 'microsegmentation_dependency'),
      observed_count: integer(flow.observed_count, 0, 100_000_000, 'microsegmentation_observed_count'),
      evidence_sha256: digestRef(flow.evidence_sha256)
    };
  }, flowKey);
  const statuses = { zones: choice(coverage.zones, coverageStates, 'microsegmentation_zone_coverage'),
    flows: choice(coverage.flows, coverageStates, 'microsegmentation_flow_coverage') };
  fail((statuses.zones !== 'unavailable' || !zones.length) && (statuses.flows !== 'unavailable' || !flows.length),
    400, 'microsegmentation_coverage_conflict');
  return { scope_sha256: digestRef(data.scope_sha256), approval_sha256: digestRef(data.approval_sha256),
    coverage: statuses, window: { start, end }, zones, flows,
    ...(data.default_deny === undefined ? {} : { default_deny: normalizeDefaultDeny(data.default_deny, flows, { start, end }, now) }) };
}

export function assessMicrosegmentation(data, { stale = false, now = Date.now() } = {}) {
  stale ||= now - Date.parse(data.window.end) > 7 * DAY;
  const zones = stale ? [] : data.zones.map(zone => {
    const shared_context = zone.vlan_sha256 !== null && zone.vrf_sha256 !== null && data.zones.some(other =>
      other.zone_sha256 !== zone.zone_sha256 && other.role !== zone.role &&
      other.vlan_sha256 === zone.vlan_sha256 && other.vrf_sha256 === zone.vrf_sha256);
    return { ...zone, shared_context };
  });
  const roles = new Map(zones.map(zone => [zone.zone_sha256, zone.role]));
  const observedRoles = new Set(roles.values());
  const missing_roles = expectedRoles.filter(role => !observedRoles.has(role));
  const flows = stale ? [] : data.flows.map(flow => {
    const from_role = roles.get(flow.from_sha256), to_role = roles.get(flow.to_sha256);
    const policy_review = flow.policy === 'allow' && restrictedRoles.has(to_role) && flow.dependency !== 'required';
    let change_impact = 'unknown';
    if (flow.proposed?.decision === 'deny') {
      if (flow.dependency === 'required') change_impact = 'required-flow-at-risk';
      else if (flow.observed_count > 0) change_impact = 'observed-flow-at-risk';
      else change_impact = data.coverage.flows === 'collected' ? 'no-observed-use-in-window' : 'unknown';
    } else if (flow.proposed?.decision === 'allow') change_impact = 'allowed-by-proposal';
    return { ...flow, from_role, to_role, policy_review, change_impact };
  });
  return { visibility: stale ? 'stale-or-revoked' : 'source-reported', coverage: data.coverage,
    window: data.window, missing_roles, zones, flows, default_deny: assessDefaultDeny(data, stale, now), isolation_verified: false, execution_allowed: false };
}
