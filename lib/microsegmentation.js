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

// CG-205: compare reported outbound observations to a separate baseline.
function normalizeEgress(input, window, now) {
  object(input, ['baseline', 'observation_coverage', 'observations', 'policy_changes'], 'egress_review');
  const baseline = object(input.baseline, ['start', 'end', 'coverage', 'profiles', 'evidence_sha256'], 'egress_baseline');
  const start = timestamp(baseline.start, 'egress_baseline_start', now);
  const end = timestamp(baseline.end, 'egress_baseline_end', now);
  fail(start < end && end <= window.start && Date.parse(end) - Date.parse(start) <= 90 * DAY, 400, 'egress_baseline_window');
  const coverage = choice(baseline.coverage, coverageStates, 'egress_baseline_coverage');
  const profiles = list(baseline.profiles, 150, row => {
    object(row, ['source_sha256', 'ports', 'locations', 'evidence_sha256'], 'egress_profile');
    const ports = list(row.ports, 100, port => integer(port, 1, 65535, 'egress_port'), port => port);
    const locations = list(row.locations, 100, digestRef, location => location);
    return { source_sha256: digestRef(row.source_sha256), ports, locations, evidence_sha256: digestRef(row.evidence_sha256) };
  }, row => row.source_sha256);
  const observation_coverage = choice(input.observation_coverage, coverageStates, 'egress_observation_coverage');
  const inWindow = raw => {
    const at = timestamp(raw, 'egress_at', now);
    fail(at >= window.start && at <= window.end, 400, 'egress_observation_window');
    return at;
  };
  const observations = list(input.observations, 300, row => {
    object(row, ['event_sha256', 'source_sha256', 'destination_sha256', 'location_sha256', 'port', 'at', 'service', 'evidence_sha256'], 'egress_observation');
    let service = null;
    if (row.service !== null) {
      const value = object(row.service, ['class', 'approval', 'evidence_sha256'], 'egress_service');
      service = { class: choice(value.class, ['saas', 'cdn', 'other'], 'egress_service_class'),
        approval: choice(value.approval, ['reported-approved', 'unknown'], 'egress_service_authorization'),
        evidence_sha256: digestRef(value.evidence_sha256) };
    }
    return { event_sha256: digestRef(row.event_sha256), source_sha256: digestRef(row.source_sha256),
      destination_sha256: digestRef(row.destination_sha256), location_sha256: row.location_sha256 === null ? null : digestRef(row.location_sha256),
      port: row.port === null ? null : integer(row.port, 1, 65535, 'egress_port'), at: inWindow(row.at), service,
      evidence_sha256: digestRef(row.evidence_sha256) };
  }, row => row.event_sha256);
  const policy_changes = list(input.policy_changes, 200, change => {
    object(change, ['policy_sha256', 'before_sha256', 'after_sha256', 'at', 'review', 'evidence_sha256'], 'egress_policy_change');
    const before_sha256 = digestRef(change.before_sha256), after_sha256 = digestRef(change.after_sha256);
    fail(before_sha256 !== after_sha256, 400, 'egress_policy_not_changed');
    return { policy_sha256: digestRef(change.policy_sha256), before_sha256, after_sha256, at: inWindow(change.at),
      review: choice(change.review, ['reviewed', 'not-reviewed', 'unknown'], 'egress_policy_review'),
      evidence_sha256: digestRef(change.evidence_sha256) };
  }, change => change.policy_sha256 + ':' + change.at);
  fail((coverage !== 'unavailable' || !profiles.length) && (observation_coverage !== 'unavailable' || !observations.length),
    400, 'egress_coverage_conflict');
  return { baseline: { start, end, coverage, profiles, evidence_sha256: digestRef(baseline.evidence_sha256) },
    observation_coverage, observations, policy_changes };
}

function assessEgress(input, stale, now) {
  if (!input || stale) return { state: stale ? 'stale-or-revoked' : 'not-collected', observation_coverage: 'unavailable',
    observations: [], policy_changes: [], blocking_allowed: false };
  const { profiles, ...baseline } = input.baseline;
  const complete = baseline.coverage === 'collected' && now - Date.parse(baseline.end) <= 30 * DAY;
  const bySource = new Map(profiles.map(row => [row.source_sha256, row]));
  const observations = input.observations.map(row => {
    const profile = bySource.get(row.source_sha256);
    const compare = (current, values) => !complete || current === null || !values?.length ? 'insufficient-evidence' :
      values.includes(current) ? 'observed-in-baseline' : 'outside-baseline';
    const port_state = compare(row.port, profile?.ports);
    const location_state = compare(row.location_sha256, profile?.locations);
    return { ...row, port_state, location_state, review_required: port_state !== 'observed-in-baseline' || location_state !== 'observed-in-baseline' };
  });
  return { state: 'source-reported', baseline, observation_coverage: input.observation_coverage,
    observations, policy_changes: input.policy_changes, blocking_allowed: false };
}

// CG-207: review offline IDS trials and independently reported IPS receipts.
function normalizeIpsTrials(input, window, zoneIds, now) {
  return list(input, 120, trial => {
    object(trial, ['zone_sha256', 'rule_sha256', 'metrics', 'limits', 'rollback', 'ips_receipt', 'evidence_sha256'], 'microsegmentation_ips_trial');
    const zone_sha256 = digestRef(trial.zone_sha256);
    fail(zoneIds.has(zone_sha256), 400, 'microsegmentation_ips_zone_binding');
    const rule_sha256 = digestRef(trial.rule_sha256);
    const m = object(trial.metrics, ['reviewed_alerts', 'false_positives', 'packets', 'dropped_packets', 'p95_latency_ms'], 'microsegmentation_ips_metrics');
    const reviewed_alerts = integer(m.reviewed_alerts, 0, 1_000_000, 'ips_reviewed_alerts');
    const packets = integer(m.packets, 0, 1_000_000_000, 'ips_packets');
    const metrics = { reviewed_alerts, packets,
      false_positives: integer(m.false_positives, 0, reviewed_alerts, 'ips_false_positives'),
      dropped_packets: integer(m.dropped_packets, 0, packets, 'ips_dropped_packets'),
      p95_latency_ms: m.p95_latency_ms === null ? null : integer(m.p95_latency_ms, 0, 60_000, 'ips_latency') };
    const l = object(trial.limits, ['minimum_alerts', 'minimum_packets', 'false_positive_bps', 'drop_bps', 'p95_latency_ms'], 'microsegmentation_ips_limits');
    const limits = { minimum_alerts: integer(l.minimum_alerts, 1, 1_000_000, 'ips_min_alerts'),
      minimum_packets: integer(l.minimum_packets, 1, 1_000_000_000, 'ips_min_packets'),
      false_positive_bps: integer(l.false_positive_bps, 0, 10_000, 'ips_false_positive_limit'),
      drop_bps: integer(l.drop_bps, 0, 10_000, 'ips_drop_limit'),
      p95_latency_ms: integer(l.p95_latency_ms, 1, 60_000, 'ips_latency_limit') };
    function inWindow(value) {
      const at = timestamp(value, 'ips_evidence_at', now);
      fail(at >= window.start && at <= window.end, 400, 'microsegmentation_ips_evidence_window');
      return at;
    }
    let rollback = null;
    if (trial.rollback !== null) {
      const r = object(trial.rollback, ['plan_sha256', 'owner_sha256', 'outcome', 'at', 'evidence_sha256'], 'microsegmentation_ips_rollback');
      rollback = { plan_sha256: digestRef(r.plan_sha256), owner_sha256: digestRef(r.owner_sha256),
        outcome: choice(r.outcome, ['reported-pass', 'reported-fail', 'unknown'], 'ips_rollback_outcome'),
        at: inWindow(r.at), evidence_sha256: digestRef(r.evidence_sha256) };
    }
    let ips_receipt = null;
    if (trial.ips_receipt !== null) {
      const r = object(trial.ips_receipt, ['zone_sha256', 'rule_sha256', 'mode', 'decision', 'at', 'evidence_sha256'], 'microsegmentation_ips_receipt');
      fail(r.zone_sha256 === zone_sha256 && r.rule_sha256 === rule_sha256, 400, 'microsegmentation_ips_receipt_binding');
      const mode = choice(r.mode, ['inline', 'passive', 'unknown'], 'ips_receipt_mode');
      const decision = choice(r.decision, ['block', 'alert', 'unknown'], 'ips_receipt_decision');
      fail(decision !== 'block' || mode === 'inline', 400, 'microsegmentation_ips_passive_block');
      ips_receipt = { zone_sha256, rule_sha256, mode, decision, at: inWindow(r.at), evidence_sha256: digestRef(r.evidence_sha256) };
    }
    const evidence_sha256 = digestRef(trial.evidence_sha256);
    fail(!ips_receipt || ips_receipt.evidence_sha256 !== evidence_sha256, 400, 'microsegmentation_ips_independent_receipt_required');
    return { zone_sha256, rule_sha256, metrics, limits, rollback, ips_receipt, evidence_sha256 };
  }, row => row.zone_sha256 + ':' + row.rule_sha256);
}

function assessIpsTrials(input, stale) {
  if (!input || stale) return { state: stale ? 'stale-or-revoked' : 'not-collected', items: [], execution_allowed: false };
  return { state: 'source-reported', execution_allowed: false, items: input.map(row => {
    const { metrics: m, limits: l } = row;
    const false_positive_bps = m.reviewed_alerts ? Math.ceil(m.false_positives * 10_000 / m.reviewed_alerts) : null;
    const drop_bps = m.packets ? Math.ceil(m.dropped_packets * 10_000 / m.packets) : null;
    const reasons = [];
    if (m.reviewed_alerts < l.minimum_alerts || m.packets < l.minimum_packets) reasons.push('insufficient-sample');
    if (false_positive_bps === null || false_positive_bps > l.false_positive_bps) reasons.push('false-positive-limit');
    if (drop_bps === null || drop_bps > l.drop_bps) reasons.push('drop-limit');
    if (m.p95_latency_ms === null || m.p95_latency_ms > l.p95_latency_ms) reasons.push('latency-limit');
    if (row.rollback?.outcome !== 'reported-pass') reasons.push('rollback-not-evidenced');
    return { ...row, false_positive_bps, drop_bps, reasons,
      recommendation: reasons.length ? 'remain-in-ids-review' : 'review-limited-ips-pilot',
      block_evidence: row.ips_receipt?.decision === 'block' ? 'inline-block-reported' : 'block-not-evidenced' };
  }) };
}

// CG-209: bind temporary permits to device-enforced expiry, owner and ticket, and require evidence the path re-closed.
const CLOSURE_GRACE_MS = 15 * 60_000;
const impactStates = ['not-affected', 'affected', 'unknown'];
function normalizeRuleLifetimes(input, zoneIds, now) {
  return list(input, 300, row => {
    object(row, ['permit_sha256', 'zone_sha256', 'enforcement_rule_sha256', 'owner_sha256', 'ticket_sha256', 'granted_at', 'expires_at',
      'enforcement_expires_at', 'closure', 'service_impact', 'recovery', 'evidence_sha256'], 'rule_lifetime');
    const zone_sha256 = digestRef(row.zone_sha256);
    fail(zoneIds.has(zone_sha256), 400, 'rule_lifetime_zone_binding');
    const optional = value => value === null ? null : digestRef(value);
    const granted_at = timestamp(row.granted_at, 'rule_lifetime_granted', now);
    const expires_at = timestamp(row.expires_at, 'rule_lifetime_expires', now + 30 * DAY);
    fail(granted_at < expires_at && Date.parse(expires_at) - Date.parse(granted_at) <= 30 * DAY, 400, 'rule_lifetime_ttl');
    const enforcement_expires_at = row.enforcement_expires_at === null ? null :
      timestamp(row.enforcement_expires_at, 'rule_lifetime_enforcement_expires', now + 365 * DAY);
    let closure = null;
    if (row.closure !== null) {
      const c = object(row.closure, ['checked_at', 'result', 'evidence_sha256'], 'rule_lifetime_closure');
      const checked_at = timestamp(c.checked_at, 'rule_lifetime_closure_checked', now);
      fail(checked_at >= expires_at, 400, 'rule_lifetime_closure_before_expiry');
      closure = { checked_at, result: choice(c.result, ['path-closed', 'path-open', 'unknown'], 'rule_lifetime_closure_result'),
        evidence_sha256: digestRef(c.evidence_sha256) };
    }
    const i = object(row.service_impact, ['voip', 'dns', 'directory', 'evidence_sha256'], 'rule_lifetime_impact');
    const service_impact = { voip: choice(i.voip, impactStates, 'rule_lifetime_voip'), dns: choice(i.dns, impactStates, 'rule_lifetime_dns'),
      directory: choice(i.directory, impactStates, 'rule_lifetime_directory'), evidence_sha256: digestRef(i.evidence_sha256) };
    let recovery = null;
    if (row.recovery !== null) {
      const r = object(row.recovery, ['plan_sha256', 'outcome', 'evidence_sha256'], 'rule_lifetime_recovery');
      recovery = { plan_sha256: digestRef(r.plan_sha256), outcome: choice(r.outcome, ['reported-pass', 'reported-fail', 'unknown'], 'rule_lifetime_recovery_outcome'),
        evidence_sha256: digestRef(r.evidence_sha256) };
    }
    const evidence_sha256 = digestRef(row.evidence_sha256);
    fail(!closure || closure.evidence_sha256 !== evidence_sha256, 400, 'rule_lifetime_independent_closure_required');
    return { permit_sha256: digestRef(row.permit_sha256), zone_sha256, enforcement_rule_sha256: optional(row.enforcement_rule_sha256),
      owner_sha256: optional(row.owner_sha256), ticket_sha256: optional(row.ticket_sha256), granted_at, expires_at,
      enforcement_expires_at, closure, service_impact, recovery, evidence_sha256 };
  }, row => row.permit_sha256);
}

function assessRuleLifetimes(input, stale, now) {
  if (!input || stale) return { state: stale ? 'stale-or-revoked' : 'not-collected', items: [], execution_allowed: false };
  return { state: 'source-reported', execution_allowed: false, items: input.map(row => {
    const reasons = [];
    if (!row.enforcement_rule_sha256) reasons.push('not-mapped-to-enforcement-rule');
    if (!row.owner_sha256 || !row.ticket_sha256) reasons.push('owner-or-ticket-missing');
    if (!row.enforcement_expires_at || Date.parse(row.enforcement_expires_at) > Date.parse(row.expires_at) + 60_000) reasons.push('expiry-not-enforced-on-device');
    const impacts = ['voip', 'dns', 'directory'].map(key => row.service_impact[key]);
    if (impacts.includes('unknown')) reasons.push('critical-service-impact-unknown');
    if (impacts.includes('affected') && row.recovery?.outcome !== 'reported-pass') reasons.push('critical-service-recovery-not-evidenced');
    let closure_state;
    if (now < Date.parse(row.expires_at)) closure_state = 'active-until-expiry';
    else if (!row.closure || row.closure.result === 'unknown') closure_state = 'closure-unverified';
    else if (row.closure.result === 'path-open') closure_state = 'path-still-open';
    else closure_state = Date.parse(row.closure.checked_at) - Date.parse(row.expires_at) <= CLOSURE_GRACE_MS ? 'closed-within-grace' : 'closure-checked-late';
    if (!['active-until-expiry', 'closed-within-grace'].includes(closure_state)) reasons.push(closure_state);
    return { ...row, closure_state, reasons, review_required: reasons.length > 0 };
  }) };
}

// CG-210: weigh NAC-reported 802.1X, MDM and EDR trust signals with owner context; a new MAC alone never means quarantine.
const SIGNAL_FRESH_MS = DAY;
function normalizeNacTrust(input, zoneIds, now) {
  return list(input, 500, row => {
    object(row, ['device_sha256', 'zone_sha256', 'owner_sha256', 'new_mac', 'criticality', 'signals', 'emergency_exception', 'evidence_sha256'], 'nac_trust');
    const zone_sha256 = digestRef(row.zone_sha256);
    fail(zoneIds.has(zone_sha256), 400, 'nac_trust_zone_binding');
    fail(typeof row.new_mac === 'boolean', 400, 'invalid_nac_trust_new_mac');
    const g = object(row.signals, ['product', 'reported_at', 'dot1x_certificate', 'mdm', 'edr', 'evidence_sha256'], 'nac_trust_signals');
    const signals = { product: choice(g.product, ['cisco-ise', 'aruba-clearpass', 'forescout', 'packetfence', 'other'], 'nac_trust_product'),
      reported_at: timestamp(g.reported_at, 'nac_trust_reported', now),
      dot1x_certificate: choice(g.dot1x_certificate, ['valid', 'expired', 'revoked', 'absent', 'unknown'], 'nac_trust_certificate'),
      mdm: choice(g.mdm, ['compliant', 'non-compliant', 'unenrolled', 'unknown'], 'nac_trust_mdm'),
      edr: choice(g.edr, ['healthy', 'unhealthy', 'absent', 'unknown'], 'nac_trust_edr'), evidence_sha256: digestRef(g.evidence_sha256) };
    let emergency_exception = null;
    if (row.emergency_exception !== null) {
      const e = object(row.emergency_exception, ['owner_sha256', 'ticket_sha256', 'expires_at', 'segment', 'evidence_sha256'], 'nac_trust_exception');
      emergency_exception = { owner_sha256: digestRef(e.owner_sha256), ticket_sha256: digestRef(e.ticket_sha256),
        expires_at: timestamp(e.expires_at, 'nac_trust_exception_expires', now + 7 * DAY),
        segment: choice(e.segment, ['isolated', 'shared'], 'nac_trust_exception_segment'), evidence_sha256: digestRef(e.evidence_sha256) };
    }
    return { device_sha256: digestRef(row.device_sha256), zone_sha256, owner_sha256: row.owner_sha256 === null ? null : digestRef(row.owner_sha256),
      new_mac: row.new_mac, criticality: choice(row.criticality, ['critical', 'standard', 'unknown'], 'nac_trust_criticality'),
      signals, emergency_exception, evidence_sha256: digestRef(row.evidence_sha256) };
  }, row => row.device_sha256);
}

function assessNacTrust(input, stale, now) {
  if (!input || stale) return { state: stale ? 'stale-or-revoked' : 'not-collected', items: [], execution_allowed: false };
  return { state: 'source-reported', execution_allowed: false, items: input.map(row => {
    const g = row.signals, fresh = now - Date.parse(g.reported_at) <= SIGNAL_FRESH_MS;
    const negative = [], missing = [];
    if (!fresh) missing.push('signals-stale');
    else {
      if (['expired', 'revoked'].includes(g.dot1x_certificate)) negative.push('certificate-' + g.dot1x_certificate);
      else if (g.dot1x_certificate !== 'valid') missing.push('certificate-' + g.dot1x_certificate);
      if (g.mdm === 'non-compliant') negative.push('mdm-non-compliant'); else if (g.mdm !== 'compliant') missing.push('mdm-' + g.mdm);
      if (g.edr === 'unhealthy') negative.push('edr-unhealthy'); else if (g.edr !== 'healthy') missing.push('edr-' + g.edr);
    }
    const ex = row.emergency_exception;
    let recommendation;
    if (ex) recommendation = Date.parse(ex.expires_at) <= now ? 'exception-expired-review' :
      ex.segment !== 'isolated' ? 'exception-not-isolated-review' : 'emergency-exception-isolated';
    else if (negative.length) recommendation = !row.owner_sha256 ? 'quarantine-review-owner-unknown' :
      row.criticality !== 'standard' ? 'quarantine-review-with-owner-critical' : 'quarantine-review-with-owner';
    else if (missing.length) recommendation = 'collect-trust-signals';
    else recommendation = 'trusted-by-reported-signals';
    return { ...row, signals_fresh: fresh, negative, missing, recommendation,
      new_mac_only: row.new_mac && !negative.length, review_required: recommendation !== 'trusted-by-reported-signals' };
  }) };
}

// CG-208: compare reported IPv4 and IPv6 rule intents and first-hop protections without claiming a secure firewall.
const familyDecisions = ['allow', 'deny', 'absent'];
const firstHopStates = ['enforced', 'not-enforced', 'not-supported', 'unknown'];
function normalizeIpv6Parity(input, zoneIds) {
  object(input, ['coverage', 'ipv6_scope', 'evidence_sha256', 'zones'], 'ipv6_parity');
  const coverage = choice(input.coverage, coverageStates, 'ipv6_parity_coverage');
  const ipv6_scope = choice(input.ipv6_scope, ['in-scope', 'out-of-scope', 'unknown'], 'ipv6_parity_scope');
  const zones = list(input.zones, 150, zone => {
    object(zone, ['zone_sha256', 'stack', 'rules', 'ra_guard', 'nd_inspection', 'evidence_sha256'], 'ipv6_parity_zone');
    const zone_sha256 = digestRef(zone.zone_sha256);
    fail(zoneIds.has(zone_sha256), 400, 'ipv6_parity_zone_binding');
    const stack = choice(zone.stack, ['ipv4-only', 'dual-stack', 'ipv6-only', 'unknown'], 'ipv6_parity_stack');
    const rules = list(zone.rules, 400, rule => {
      object(rule, ['intent_sha256', 'ipv4', 'ipv6', 'evidence_sha256'], 'ipv6_parity_rule');
      const ipv4 = choice(rule.ipv4, familyDecisions, 'ipv6_parity_ipv4');
      const ipv6 = choice(rule.ipv6, familyDecisions, 'ipv6_parity_ipv6');
      fail(ipv4 !== 'absent' || ipv6 !== 'absent', 400, 'ipv6_parity_empty_rule');
      fail(stack !== 'ipv4-only' || ipv6 !== 'allow', 400, 'ipv6_parity_stack_conflict');
      return { intent_sha256: digestRef(rule.intent_sha256), ipv4, ipv6, evidence_sha256: digestRef(rule.evidence_sha256) };
    }, rule => rule.intent_sha256);
    return { zone_sha256, stack, rules, ra_guard: choice(zone.ra_guard, firstHopStates, 'ipv6_parity_ra_guard'),
      nd_inspection: choice(zone.nd_inspection, firstHopStates, 'ipv6_parity_nd_inspection'),
      evidence_sha256: digestRef(zone.evidence_sha256) };
  }, zone => zone.zone_sha256);
  fail(coverage !== 'unavailable' || !zones.length, 400, 'ipv6_parity_coverage_conflict');
  fail(ipv6_scope !== 'out-of-scope' || zones.every(zone => zone.rules.every(rule => rule.ipv6 === 'absent')), 400, 'ipv6_parity_scope_conflict');
  return { coverage, ipv6_scope, evidence_sha256: digestRef(input.evidence_sha256), zones };
}

function ruleGap(rule) {
  if (rule.ipv4 === rule.ipv6) return null;
  if (rule.ipv6 === 'allow') return 'ipv6-more-permissive';
  if (rule.ipv4 === 'allow' && rule.ipv6 === 'absent') return 'ipv6-rule-missing';
  if (rule.ipv4 === 'allow') return 'ipv6-more-restrictive';
  return 'ipv4-rule-missing';
}

function assessIpv6Parity(input, zones, stale) {
  if (!input || stale) return { state: stale ? 'stale-or-revoked' : 'not-collected', ipv6_scope: 'unknown',
    coverage: 'unavailable', zones: [], unassessed_zones: null, secure_claim: 'withheld-not-collected', execution_allowed: false };
  const reported = new Set(input.zones.map(zone => zone.zone_sha256));
  const items = input.zones.map(zone => {
    const rule_gaps = zone.rules.map(rule => ({ ...rule, gap: ruleGap(rule) })).filter(rule => rule.gap);
    const ipv6Present = zone.stack !== 'ipv4-only';
    const first_hop = [];
    for (const [name, value] of [['ra-guard', zone.ra_guard], ['nd-inspection', zone.nd_inspection]]) {
      if (value === 'not-enforced') first_hop.push(name + '-not-enforced');
      else if (value === 'unknown') first_hop.push(name + '-unknown');
      else if (value === 'not-supported') first_hop.push(name + '-not-supported-by-device');
    }
    const reasons = [];
    if (zone.stack === 'unknown') reasons.push('stack-unknown');
    if (rule_gaps.length) reasons.push('rule-gaps');
    if (ipv6Present && first_hop.some(item => !item.endsWith('not-supported-by-device'))) reasons.push('first-hop-protection-gap');
    if (!ipv6Present && zone.ra_guard !== 'enforced') reasons.push('ipv4-only-rogue-ra-exposure-unverified');
    return { zone_sha256: zone.zone_sha256, stack: zone.stack, ra_guard: zone.ra_guard, nd_inspection: zone.nd_inspection,
      rule_count: zone.rules.length, rule_gaps, first_hop, reasons, evidence_sha256: zone.evidence_sha256 };
  });
  const unassessed_zones = zones.filter(zone => !reported.has(zone.zone_sha256)).length;
  let secure_claim = 'source-reported-parity';
  if (input.ipv6_scope !== 'in-scope') secure_claim = 'withheld-ipv6-out-of-scope';
  else if (input.coverage !== 'collected' || unassessed_zones || items.some(item => item.stack === 'unknown')) secure_claim = 'withheld-incomplete';
  else if (items.some(item => item.reasons.length)) secure_claim = 'withheld-gaps';
  return { state: 'source-reported', ipv6_scope: input.ipv6_scope, coverage: input.coverage, evidence_sha256: input.evidence_sha256,
    zones: items, unassessed_zones, secure_claim, execution_allowed: false };
}

export function normalizeMicrosegmentation(data, observedAt, now = Date.now()) {
  object(data, ['scope_sha256', 'approval_sha256', 'coverage', 'window', 'zones', 'flows', 'default_deny', 'egress', 'ips_trials', 'ipv6_parity', 'rule_lifetimes', 'nac_trust'], 'microsegmentation');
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
    ...(data.default_deny === undefined ? {} : { default_deny: normalizeDefaultDeny(data.default_deny, flows, { start, end }, now) }),
    ...(data.egress === undefined ? {} : { egress: normalizeEgress(data.egress, { start, end }, now) }),
    ...(data.ips_trials === undefined ? {} : { ips_trials: normalizeIpsTrials(data.ips_trials, { start, end }, zoneIds, now) }),
    ...(data.ipv6_parity === undefined ? {} : { ipv6_parity: normalizeIpv6Parity(data.ipv6_parity, zoneIds) }),
    ...(data.rule_lifetimes === undefined ? {} : { rule_lifetimes: normalizeRuleLifetimes(data.rule_lifetimes, zoneIds, now) }),
    ...(data.nac_trust === undefined ? {} : { nac_trust: normalizeNacTrust(data.nac_trust, zoneIds, now) }) };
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
    window: data.window, missing_roles, zones, flows, default_deny: assessDefaultDeny(data, stale, now),
    egress: assessEgress(data.egress, stale, now), ips_trials: assessIpsTrials(data.ips_trials, stale),
    ipv6_parity: assessIpv6Parity(data.ipv6_parity, data.zones, stale),
    rule_lifetimes: assessRuleLifetimes(data.rule_lifetimes, stale, now),
    nac_trust: assessNacTrust(data.nac_trust, stale, now), isolation_verified: false, execution_allowed: false };
}
