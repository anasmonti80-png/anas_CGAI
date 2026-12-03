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
