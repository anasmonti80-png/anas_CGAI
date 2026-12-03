const hash = value => value.repeat(64);

export function mailGuardFixture(at) {
  const start = new Date(Date.parse(at) - 21 * 86_400_000).toISOString();
  return {
    domain_sha256: hash('a'), ownership_sha256: hash('b'), approval_sha256: hash('c'),
    dns: { spf: 'present', dkim: 'present', dmarc: 'present', policy: 'none', evidence_sha256: hash('d') },
    tls: { status: 'verified', evidence_sha256: hash('e') },
    aggregate: { start, end: at, coverage: 'collected', reviewed: true, policy: 'none', evidence_sha256: hash('f') },
    senders: [{ sender_sha256: hash('1'), ownership: 'authorized', total: 25, aligned: 25, evidence_sha256: hash('2') }]
  };
}
