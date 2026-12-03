const ref = char => char.repeat(64);

export function phishingExposureFixture(at) {
  return {
    scope_sha256: ref('a'), approval_sha256: ref('b'), coverage: 'partial',
    rows: [{
      recipient_sha256: ref('c'), message_sha256: ref('d'), sender_domain_sha256: ref('e'),
      evidence_sha256: ref('f'), at, delivery: 'delivered',
      links: [{
        link_sha256: ref('1'), domain_sha256: ref('2'), interaction: 'blocked-click',
        verdicts: [
          { provider: 'safe-browsing', result: 'malicious', at, evidence_sha256: ref('3') },
          { provider: 'enterprise-mail', result: 'no-match', at, evidence_sha256: ref('4') }
        ]
      }]
    }]
  };
}
