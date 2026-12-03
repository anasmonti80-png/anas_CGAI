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

export function normalizeMicrosegmentation(data, observedAt, now = Date.now()) {
  object(data, ['scope_sha256', 'approval_sha256', 'coverage', 'window', 'zones', 'flows'], 'microsegmentation');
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
    coverage: statuses, window: { start, end }, zones, flows };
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
    window: data.window, missing_roles, zones, flows, isolation_verified: false, execution_allowed: false };
}
