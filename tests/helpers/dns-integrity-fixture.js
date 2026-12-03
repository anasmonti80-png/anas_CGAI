const ref = char => char.repeat(64);

export function dnsIntegrityFixture(at) {
  const common = {
    server_sha256: ref('a'), role: 'mixed', dnssec: { signing: 'enabled', validation: 'enabled' },
    dynamic_updates: 'restricted', zone_transfers: 'restricted', configuration_sha256: ref('b'),
    baseline: { sha256: ref('c'), at, evidence_sha256: ref('d') },
    backup: { sha256: ref('b'), at, evidence_sha256: ref('e') }, evidence_sha256: ref('f')
  };
  const activity = {
    server_sha256: ref('a'), subject_sha256: ref('8'), at, evidence_sha256: ref('7'), outcome: 'succeeded'
  };
  return {
    coverage: { servers: 'collected', activity: 'partial' },
    servers: [common, {
      ...common, server_sha256: ref('9'), role: 'recursive',
      dnssec: { signing: 'not-applicable', validation: 'disabled' }, baseline: null, backup: null
    }],
    activity: [
      { ...activity, event_sha256: ref('1'), kind: 'dynamic-update', transport: 'not-applicable',
        policy: { decision: 'denied', evidence_sha256: ref('6') } },
      { ...activity, event_sha256: ref('2'), kind: 'zone-transfer', transport: 'not-applicable',
        policy: { decision: 'permitted', evidence_sha256: ref('6') } },
      { ...activity, event_sha256: ref('3'), kind: 'encrypted-dns', transport: 'doh', policy: null }
    ]
  };
}

export function encryptedDnsFixture(at) {
  const path = { protocol: 'doh', segment_sha256: ref('4'), application_sha256: ref('5'), resolver_sha256: ref('a') };
  const from = new Date(Date.parse(at) - 60_000).toISOString();
  const until = new Date(Date.parse(at) + 60_000).toISOString();
  const observation = { ...path, at, source: 'endpoint-reported', evidence_sha256: ref('6') };
  return {
    policy_coverage: 'collected', observation_coverage: 'partial',
    policies: [{ ...path, decision: 'permitted', from, until, evidence_sha256: ref('7') }],
    observations: [
      { ...observation, observation_sha256: ref('1') },
      { ...observation, observation_sha256: ref('2'), source: 'network-suspected' },
      { ...observation, observation_sha256: ref('3'), protocol: 'dot' }
    ]
  };
}
