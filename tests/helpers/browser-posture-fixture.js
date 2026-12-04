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

export function secureAdminFixture(at) {
  const data = browserPostureFixture(at);
  const path = { device_sha256: hash('c'), service_sha256: hash('1'), protocol: 'rdp', reachability: 'public',
    source: 'external-observation', mode: 'enabled', management_zone: 'shared', access_path: 'direct',
    mfa: 'not-enforced', capabilities: { bastion: 'supported', ztna: 'unknown', mfa: 'unsupported' },
    at, evidence_sha256: hash('2') };
  data.admin_paths = [path, { ...path, protocol: 'https', service_sha256: hash('3'), mode: 'disabled' }];
  return data;
}
