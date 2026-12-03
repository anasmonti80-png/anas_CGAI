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
