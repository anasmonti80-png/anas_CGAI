// CG-220 Signed updates and rollback channel for CyberGuard, its agents and detection rule packs. An update offer is a
// descriptor signed with Ed25519 by a publisher whose public key the installation pinned (update-trust.json in the data
// directory) for that component. Before anything is installed the descriptor signature, the artifact SHA-256, an
// in-toto/SLSA provenance subject and builder, the download URL (HTTPS on a pinned host only, never an unverified link)
// and the version order are checked. Canary first: an artifact reaches Stable only after it soaked in Canary for the
// pinned number of hours with a failure rate under the pinned limit, by the same digest. A lower version is accepted
// only as a rollback to a version this installation previously installed and verified, by the same digest.
// CyberGuard decides and records; it never downloads or installs by itself.
import { createHash, createPublicKey, sign, verify } from 'node:crypto';
import { fail, object, choice, text, timestamp } from './common.js';

export const COMPONENTS = ['cyberguard', 'agent-windows', 'agent-linux', 'agent-macos', 'detection-rules'];
export const CHANNELS = ['canary', 'stable'];
const SLSA = 'https://slsa.dev/provenance/v1';
const SEMVER = /^(\d+)\.(\d+)\.(\d+)$/;
const cmp = (a, b) => { const x = a.match(SEMVER).slice(1).map(Number), y = b.match(SEMVER).slice(1).map(Number); for (let i = 0; i < 3; i++) if (x[i] !== y[i]) return x[i] - y[i]; return 0; };
const BODY_KEYS = ['component', 'version', 'channel', 'artifact_sha256', 'artifact_size', 'url', 'attestation', 'released_at'];
const canonical = d => JSON.stringify(BODY_KEYS.map(k => [k, k === 'attestation' ? Object.keys(d.attestation).sort().map(a => [a, d.attestation[a]]) : d[k]]));
export const fingerprint = pem => createHash('sha256').update(createPublicKey(pem).export({ type: 'spki', format: 'der' })).digest('hex');

export function normalizeDescriptor(d) {
  object(d, [...BODY_KEYS, 'signer_fingerprint', 'signature'], 'update_descriptor');
  const a = object(d.attestation, ['predicate_type', 'builder_id', 'source_repo', 'source_commit', 'subject_sha256'], 'update_attestation');
  fail(typeof d.version === 'string' && SEMVER.test(d.version), 400, 'invalid_update_version');
  fail(/^[0-9a-f]{64}$/.test(d.artifact_sha256) && /^[0-9a-f]{64}$/.test(a.subject_sha256) && /^[0-9a-f]{64}$/.test(d.signer_fingerprint), 400, 'invalid_update_digest');
  fail(/^[0-9a-f]{40}$/.test(a.source_commit), 400, 'invalid_update_source_commit');
  fail(Number.isInteger(d.artifact_size) && d.artifact_size > 0 && d.artifact_size <= 2 ** 34, 400, 'invalid_update_size');
  fail(typeof d.signature === 'string' && /^[A-Za-z0-9+/=]{40,200}$/.test(d.signature), 400, 'invalid_update_signature_format');
  return { component: choice(d.component, COMPONENTS, 'update_component'), version: d.version, channel: choice(d.channel, CHANNELS, 'update_channel'), artifact_sha256: d.artifact_sha256,
    artifact_size: d.artifact_size, url: text(d.url, 'update_url', 500), released_at: (timestamp(d.released_at, 'update_released_at'), d.released_at),
    attestation: { predicate_type: text(a.predicate_type, 'update_predicate', 100), builder_id: text(a.builder_id, 'update_builder', 300), source_repo: text(a.source_repo, 'update_source_repo', 300), source_commit: a.source_commit, subject_sha256: a.subject_sha256 },
    signer_fingerprint: d.signer_fingerprint, signature: d.signature };
}

export function signDescriptor(body, privateKey, publicKeyPem) {
  return { ...body, signer_fingerprint: fingerprint(publicKeyPem), signature: sign(null, Buffer.from(canonical(body)), privateKey).toString('base64') };
}

// trust: { publishers: [{ public_key_pem, components, source_repo, builder_id }], allowed_hosts, canary: { min_soak_hours, max_failure_bps, min_installs } }
export function normalizeTrust(t) {
  if (!t) return null;
  object(t, ['publishers', 'allowed_hosts', 'canary'], 'update_trust');
  fail(Array.isArray(t.publishers) && t.publishers.length <= 20 && Array.isArray(t.allowed_hosts) && t.allowed_hosts.every(h => typeof h === 'string' && /^[a-z0-9.-]+$/.test(h)), 400, 'invalid_update_trust');
  const c = object(t.canary, ['min_soak_hours', 'max_failure_bps', 'min_installs'], 'update_trust_canary');
  return { publishers: t.publishers.map(p => { object(p, ['public_key_pem', 'components', 'source_repo', 'builder_id'], 'update_publisher'); return { public_key_pem: p.public_key_pem, fingerprint: fingerprint(p.public_key_pem), components: p.components.filter(x => COMPONENTS.includes(x)), source_repo: p.source_repo, builder_id: p.builder_id }; }),
    allowed_hosts: t.allowed_hosts, canary: { min_soak_hours: Math.max(1, Number(c.min_soak_hours) || 24), max_failure_bps: Math.max(0, Number(c.max_failure_bps) || 0), min_installs: Math.max(1, Number(c.min_installs) || 1) } };
}

// installs: [{ component, version, channel, artifact_sha256, result: 'success'|'failure'|'rolled-back', at }]
export function evaluateOffer(d, artifactObservedSha256, trust, installs, now = Date.now()) {
  const checks = [], add = (id, ok, detail = null) => checks.push({ id, ok, detail });
  const pub = trust?.publishers.find(p => p.fingerprint === d.signer_fingerprint);
  add('pinned-publisher', !!pub && pub.components.includes(d.component), pub ? null : 'signer not pinned by this installation');
  let sigOk = false; if (pub) { try { sigOk = verify(null, Buffer.from(canonical(d)), createPublicKey(pub.public_key_pem), Buffer.from(d.signature, 'base64')); } catch { sigOk = false; } }
  add('descriptor-signature', sigOk);
  add('artifact-digest', artifactObservedSha256 === d.artifact_sha256, artifactObservedSha256 ? null : 'artifact not hashed before install');
  add('provenance', d.attestation.predicate_type === SLSA && d.attestation.subject_sha256 === d.artifact_sha256 && !!pub && d.attestation.source_repo === pub.source_repo && d.attestation.builder_id === pub.builder_id);
  let host = null; try { const u = new URL(d.url); host = u.protocol === 'https:' && !u.username && !u.password ? u.hostname : null; } catch { host = null; }
  add('trusted-url', !!host && !!trust?.allowed_hosts.includes(host), host ? null : 'not an HTTPS URL');
  const mine = installs.filter(i => i.component === d.component), current = [...mine].reverse().find(i => i.result === 'success');
  const lower = current && cmp(d.version, current.version) < 0;
  const previous = mine.find(i => i.result === 'success' && i.version === d.version && i.artifact_sha256 === d.artifact_sha256);
  const kind = !current ? 'first-install' : cmp(d.version, current.version) === 0 ? (current.artifact_sha256 !== d.artifact_sha256 ? 'same-version-different-artifact' : current.channel === d.channel ? 'already-installed' : 'channel-promotion') : lower ? 'rollback' : 'upgrade';
  add('version-order', ['upgrade', 'first-install', 'already-installed', 'channel-promotion'].includes(kind) || (kind === 'rollback' && !!previous), kind === 'rollback' && !previous ? 'downgrade to a version never installed here with this digest' : kind === 'same-version-different-artifact' ? 'same version, different artifact' : null);
  const canary = installs.filter(i => i.component === d.component && i.channel === 'canary' && i.artifact_sha256 === d.artifact_sha256 && i.version === d.version);
  const first = canary.length ? Math.min(...canary.map(i => Date.parse(i.at))) : null, failures = canary.filter(i => i.result !== 'success').length;
  const soak_hours = first === null ? 0 : (now - first) / 3_600_000, failure_bps = canary.length ? Math.round(failures / canary.length * 10000) : null;
  const promotion = !trust ? 'no-policy' : !canary.length ? 'not-in-canary' : failure_bps > trust.canary.max_failure_bps ? 'canary-failures' : soak_hours < trust.canary.min_soak_hours || canary.length < trust.canary.min_installs ? 'soaking' : 'eligible-for-stable';
  if (d.channel === 'stable' && kind !== 'rollback') add('canary-soak', promotion === 'eligible-for-stable', promotion);
  const refused = checks.filter(c => !c.ok).map(c => c.id);
  return { component: d.component, version: d.version, channel: d.channel, kind, artifact_sha256: d.artifact_sha256, url: d.url, signer_fingerprint: d.signer_fingerprint,
    checks, decision: refused.length ? 'refused' : kind === 'already-installed' ? 'nothing-to-do' : kind === 'rollback' ? 'rollback-allowed' : 'install-allowed', refused,
    canary: { installs: canary.length, failures, soak_hours: Math.round(soak_hours * 10) / 10, failure_bps, promotion }, installs_automatically: false };
}

export function rollbackTargets(component, installs) {
  const ok = installs.filter(i => i.component === component && i.result === 'success'), current = ok.at(-1);
  return current ? [...new Map(ok.filter(i => i.version !== current.version).map(i => [i.version + i.artifact_sha256, { version: i.version, artifact_sha256: i.artifact_sha256, installed_at: i.at }])).values()].reverse() : [];
}
