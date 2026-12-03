const hash = char => char.repeat(64);
export function browserPostureFixture(at) {
  return {
    scope_sha256: hash('a'), approval_sha256: hash('b'), coverage: { browsers: 'collected', management: 'partial' },
    browsers: [{ device_sha256: hash('c'), profile_sha256: hash('d'), platform: 'windows', browser: 'edge',
      safe_browsing: 'enabled', network_protection: 'audit', extensions: 'approved-only', downloads: 'restricted',
      at, evidence_sha256: hash('e') }],
    management: [
      { service_sha256: hash('1'), reachability: 'public', source: 'external-observation', suspicion: 'reported', review: null, at, evidence_sha256: hash('2') },
      { service_sha256: hash('3'), reachability: 'public', source: 'inventory', suspicion: 'unknown', review: null, at, evidence_sha256: hash('4') }
    ]
  };
}
