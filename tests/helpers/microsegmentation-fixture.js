const hash = char => char.repeat(64);
export function microsegmentationFixture(at) {
  const makeZone = (id, role, vlan) => ({
    zone_sha256: hash(id), role, vlan_sha256: hash(vlan), vrf_sha256: hash('f'),
    boundary: 'dedicated', evidence_sha256: hash('d')
  });
  const flow = { from_sha256: hash('1'), to_sha256: hash('2'), service_sha256: hash('5'),
    policy: 'allow', proposed: { decision: 'deny', evidence_sha256: hash('e') },
    dependency: 'required', observed_count: 8, evidence_sha256: hash('d') };
  return { scope_sha256: hash('a'), approval_sha256: hash('b'), coverage: { zones: 'partial', flows: 'partial' },
    window: { start: new Date(Date.parse(at) - 86_400_000).toISOString(), end: at },
    zones: [makeZone('1', 'user', 'c'), makeZone('2', 'directory', 'c'), makeZone('3', 'backup', 'b')],
    flows: [flow, { ...flow, service_sha256: hash('6'), dependency: 'unknown', observed_count: 0 }] };
}

export function defaultDenyFixture(at) {
  const data = microsegmentationFixture(at);
  data.coverage = { zones: 'collected', flows: 'collected' };
  data.window.start = new Date(Date.parse(at) - 8 * 86_400_000).toISOString();
  const flow = data.flows[0];
  data.default_deny = { coverage: 'collected', evidence_sha256: hash('a'), tuples: [{
    from_sha256: flow.from_sha256, to_sha256: flow.to_sha256, service_sha256: flow.service_sha256,
    source_sha256: hash('7'), destination_sha256: hash('8'), protocol: 'tcp', port: 8443,
    observed_count: 8, last_seen_at: at, evidence_sha256: hash('d'),
    approval: { owner_sha256: hash('f'), evidence_sha256: hash('e'),
      expires_at: new Date(Date.parse(at) + 86_400_000).toISOString() }
  }] };
  return data;
}

export function egressFixture(at) {
  const data = defaultDenyFixture(at), end = data.window.start;
  const start = new Date(Date.parse(end) - 14 * 86_400_000).toISOString();
  const flow = { source_sha256: hash('7'), destination_sha256: hash('8'), location_sha256: hash('9'), port: 8443, at,
    evidence_sha256: hash('4'), service: { class: 'cdn', approval: 'reported-approved', evidence_sha256: hash('e') } };
  data.egress = {
    baseline: { start, end, coverage: 'collected', evidence_sha256: hash('5'),
      profiles: [{ source_sha256: hash('7'), ports: [443], locations: [hash('0')], evidence_sha256: hash('5') }] },
    observation_coverage: 'partial',
    observations: [{ ...flow, event_sha256: hash('1') }, { ...flow, event_sha256: hash('2'), port: null, location_sha256: null }],
    policy_changes: [{ policy_sha256: hash('3'), before_sha256: hash('b'), after_sha256: hash('c'), at,
      review: 'not-reviewed', evidence_sha256: hash('6') }]
  };
  return data;
}

export function ipsTrialFixture(at) {
  const data = egressFixture(at);
  data.ips_trials = [{
    zone_sha256: data.zones[0].zone_sha256, rule_sha256: hash('1'), evidence_sha256: hash('9'),
    metrics: { reviewed_alerts: 100, false_positives: 1, packets: 10000, dropped_packets: 1, p95_latency_ms: 3 },
    limits: { minimum_alerts: 50, minimum_packets: 10000, false_positive_bps: 150, drop_bps: 10, p95_latency_ms: 5 },
    rollback: { plan_sha256: hash('7'), owner_sha256: hash('8'), outcome: 'reported-pass', at, evidence_sha256: hash('6') },
    ips_receipt: null
  }];
  return data;
}

export function ipv6ParityFixture(at) {
  const data = ipsTrialFixture(at);
  data.ipv6_parity = { coverage: 'collected', ipv6_scope: 'in-scope', evidence_sha256: hash('c'), zones: data.zones.map(zone => ({
    zone_sha256: zone.zone_sha256, stack: 'dual-stack', ra_guard: 'enforced', nd_inspection: 'enforced', evidence_sha256: hash('d'),
    rules: [{ intent_sha256: hash('5'), ipv4: 'allow', ipv6: 'allow', evidence_sha256: hash('e') }]
  })) };
  return data;
}

export function ruleLifetimeFixture(at) {
  const data = ipv6ParityFixture(at), t = Date.parse(at), iso = ms => new Date(t + ms).toISOString();
  const permit = { zone_sha256: data.zones[0].zone_sha256, enforcement_rule_sha256: hash('2'), owner_sha256: hash('3'), ticket_sha256: hash('4'),
    granted_at: iso(-3_600_000), expires_at: iso(-1_800_000), enforcement_expires_at: iso(-1_800_000),
    closure: { checked_at: iso(-1_500_000), result: 'path-closed', evidence_sha256: hash('5') },
    service_impact: { voip: 'not-affected', dns: 'not-affected', directory: 'not-affected', evidence_sha256: hash('6') },
    recovery: null, evidence_sha256: hash('7') };
  data.rule_lifetimes = [{ ...permit, permit_sha256: hash('1') },
    { ...permit, permit_sha256: hash('8'), expires_at: iso(1_800_000), enforcement_expires_at: iso(1_800_000), closure: null }];
  return data;
}

export function nacTrustFixture(at) {
  const data = ruleLifetimeFixture(at);
  const device = { zone_sha256: data.zones[0].zone_sha256, owner_sha256: hash('3'), new_mac: true, criticality: 'standard',
    signals: { product: 'cisco-ise', reported_at: at, dot1x_certificate: 'valid', mdm: 'compliant', edr: 'healthy', evidence_sha256: hash('4') },
    emergency_exception: null, evidence_sha256: hash('5') };
  data.nac_trust = [{ ...device, device_sha256: hash('1') },
    { ...device, device_sha256: hash('2'), signals: { ...device.signals, edr: 'unhealthy' } }];
  return data;
}
