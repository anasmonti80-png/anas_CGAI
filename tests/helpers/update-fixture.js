import { generateKeyPairSync, createHash } from 'node:crypto';
import { signDescriptor } from '../../lib/update-channel.js';
// Synthetic publisher key generated per run; nothing here is a real signing key.
export function updateFixture() {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519'), pem = publicKey.export({ type: 'spki', format: 'pem' });
  const trust = { publishers: [{ public_key_pem: pem, components: ['cyberguard', 'detection-rules'], source_repo: 'https://github.com/fixture/cyberguard', builder_id: 'https://github.com/fixture/cyberguard/.github/workflows/release.yml@refs/heads/main' }],
    allowed_hosts: ['releases.example.test'], canary: { min_soak_hours: 24, max_failure_bps: 100, min_installs: 2 } };
  const sha = s => createHash('sha256').update(s).digest('hex');
  const offer = (version, channel, content, over = {}) => { const artifact_sha256 = sha(content);
    return signDescriptor({ component: 'cyberguard', version, channel, artifact_sha256, artifact_size: content.length, url: `https://releases.example.test/cyberguard-${version}.tgz`,
      attestation: { predicate_type: 'https://slsa.dev/provenance/v1', builder_id: trust.publishers[0].builder_id, source_repo: trust.publishers[0].source_repo, source_commit: '0123456789abcdef0123456789abcdef01234567', subject_sha256: artifact_sha256 },
      released_at: '2026-11-01T00:00:00Z', ...over }, privateKey, pem); };
  return { trust, offer, sha, other: generateKeyPairSync('ed25519') };
}
