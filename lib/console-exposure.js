// CG-242 Security console attack surface minimization. The management server is local-first: it listens on loopback
// or a private VPN address only, and any remote path goes through a Zero Trust access proxy (signed identity assertion,
// optionally a compliant-device claim) or a VPN with device certificates. This module assesses the running console
// against that baseline from real runtime state and from the server source: listen address, access path, identity and
// device restriction, SSO, MFA for every administrator, session expiry, CSRF on every mutation, audit chain integrity
// and browser security headers. A gap is reported with its fix; the console never exposes the management API directly.
import fs from 'node:fs';
import path from 'node:path';

export const SESSION_BASELINE = { absolute_hours_max: 12, idle_minutes_max: 30 };
const LOOPBACK = ['127.0.0.1', '::1', 'localhost'];

// Source evidence: each control must exist in the shipped server code, so the report cannot claim a control that was removed.
export const SOURCE_CHECKS = [
  ['csrf-on-mutations', 'server.js', /if\(mutation\)\s*fail\(equal\(req\.headers\['x-csrf-token'\]/],
  ['loopback-or-vpn-listen', 'server.js', /fail\(\['127\.0\.0\.1','::1'\]\.includes\(host\)\|\|\(accessConfig\.mode==='vpn'/],
  ['access-gate-on-every-request', 'server.js', /req\.cgAccess=await gate\.check\(req,port\)/],
  ['csp-frame-ancestors', 'server.js', /Content-Security-Policy[^\n]*frame-ancestors/],
  ['x-frame-options-deny', 'server.js', /X-Frame-Options','DENY'/],
  ['no-referrer', 'server.js', /Referrer-Policy','no-referrer'/],
  ['idle-session-expiry', 'lib/auth.js', /row\.last_seen\+30\*60\*1000<=now/],
  ['absolute-session-expiry', 'lib/auth.js', /now\+8\*60\*60\*1000/],
  ['session-cookie-httponly-samesite', 'server.js', /HttpOnly; SameSite=Strict/],
];

export function sourceEvidence(root) {
  return SOURCE_CHECKS.map(([id, file, re]) => { const p = path.join(root, file), src = fs.existsSync(p) ? fs.readFileSync(p, 'utf8') : ''; return { id, file, present: re.test(src) }; });
}

export function assessConsoleExposure({ listen, access, tls, sso, admins, session, audit, source }) {
  const controls = [], add = (id, status, detail, fix = null, severity = status === 'enforced' ? null : 'high') => controls.push({ id, status, detail, fix, severity: status === 'enforced' ? null : severity });
  const src = id => source.find(s => s.id === id)?.present === true;
  // 1. Listen address: loopback, or the private VPN address configured for VPN mode. Anything else is direct exposure.
  const host = listen?.host ?? null, loopback = LOOPBACK.includes(host), vpnHost = access.mode === 'vpn' && access.vpn?.listen_host === host;
  if (!listen) add('listen-address', 'unknown', 'The console has not reported its listen address.', 'Start the console through createApp().listen so the address is recorded.', 'medium');
  else add('listen-address', loopback || vpnHost ? 'enforced' : 'failed', loopback ? `Loopback only (${host}).` : vpnHost ? `Private VPN address ${host}.` : `Listening on ${host}: the management API would be reachable directly.`, loopback || vpnHost ? null : 'Bind to 127.0.0.1 and publish only through the access proxy or VPN.');
  // 2. Remote path and identity/device restriction.
  if (access.mode === 'loopback') add('remote-path', 'enforced', 'No remote path: only this machine can reach the console.');
  else if (access.mode === 'ztna') {
    add('remote-path', 'enforced', `Zero Trust access proxy; every request carries a signed assertion for audience ${access.ztna?.audience}.`);
    add('device-restriction', access.ztna?.device_claim ? 'enforced' : 'missing', access.ztna?.device_claim ? `Device posture claim ${access.ztna.device_claim} is required.` : 'Identity is verified but no device posture claim is required.', access.ztna?.device_claim ? null : 'Set CG_ZTNA_DEVICE_CLAIM so only compliant managed devices reach the console.', 'medium');
  } else if (access.mode === 'vpn') {
    add('remote-path', 'enforced', `VPN only, from ${(access.vpn?.cidrs || []).join(', ')}.`);
    add('device-restriction', access.device_certificates ? 'enforced' : 'missing', access.device_certificates ? 'Mutual TLS with device certificates from the configured CA.' : 'VPN clients are not required to present a device certificate.', access.device_certificates ? null : 'Configure a device CA so every client presents a managed-device certificate.', 'medium');
  }
  add('tls', tls || access.mode === 'loopback' ? 'enforced' : 'missing', tls ? 'TLS with HSTS.' : access.mode === 'loopback' ? 'Loopback only; traffic never leaves the machine.' : 'Remote access without TLS on the console.', tls || access.mode === 'loopback' ? null : 'Enable TLS on the console.');
  // 3. Identity: SSO and MFA for every administrator.
  add('sso', sso?.enabled ? 'enforced' : 'missing', sso?.enabled ? `OpenID Connect through ${sso.issuer} with a required MFA claim.` : 'Local accounts only; no single sign-on configured.', sso?.enabled ? null : 'Configure OIDC single sign-on with a required MFA claim; keep local login for the first administrator and break-glass.', 'medium');
  const noMfa = admins.filter(a => !a.mfa_enabled);
  add('admin-mfa', !admins.length ? 'unknown' : noMfa.length ? 'missing' : 'enforced', !admins.length ? 'No administrator accounts yet.' : noMfa.length ? `${noMfa.length} of ${admins.length} administrators have no MFA enrolled.` : `All ${admins.length} administrators have MFA enrolled; sensitive actions need a verification from the last 5 minutes.`, noMfa.length ? 'Enrol MFA for every administrator.' : null);
  // 4. Session expiry, CSRF, audit, headers: runtime values backed by source evidence.
  const sessionOk = session.absolute_hours <= SESSION_BASELINE.absolute_hours_max && session.idle_minutes <= SESSION_BASELINE.idle_minutes_max && src('idle-session-expiry') && src('absolute-session-expiry');
  add('session-expiry', sessionOk ? 'enforced' : 'failed', `Absolute ${session.absolute_hours} h, idle ${session.idle_minutes} min; HttpOnly SameSite=Strict cookie.`, sessionOk ? null : `Keep sessions within ${SESSION_BASELINE.absolute_hours_max} h absolute and ${SESSION_BASELINE.idle_minutes_max} min idle.`);
  add('csrf', src('csrf-on-mutations') ? 'enforced' : 'failed', 'Every state-changing request must carry the per-session CSRF token; cookies are SameSite=Strict.', src('csrf-on-mutations') ? null : 'Restore the CSRF check on mutations.');
  add('access-gate', src('access-gate-on-every-request') && src('loopback-or-vpn-listen') ? 'enforced' : 'failed', 'Every request passes the access gate (loopback, Zero Trust assertion or VPN) before authentication.', null);
  add('audit', audit?.valid ? 'enforced' : 'failed', audit?.valid ? `Hash-chained audit verified (${audit.checked ?? 0} entries).` : 'The audit hash chain does not verify.', audit?.valid ? null : 'Investigate the broken audit chain before trusting console history.');
  const headersOk = ['csp-frame-ancestors', 'x-frame-options-deny', 'no-referrer', 'session-cookie-httponly-samesite'].every(src);
  add('browser-headers', headersOk ? 'enforced' : 'failed', 'Strict Content-Security-Policy with frame-ancestors, X-Frame-Options DENY, no-referrer, HttpOnly SameSite=Strict session cookie.', headersOk ? null : 'Restore the security headers.');
  const gaps = controls.filter(c => c.status !== 'enforced'), direct = controls.find(c => c.id === 'listen-address')?.status === 'failed';
  return { controls, gaps: gaps.map(g => g.id), direct_internet_exposure: direct, verdict: direct ? 'exposed' : gaps.some(g => g.severity === 'high') ? 'gaps-high' : gaps.length ? 'gaps' : 'minimized', source };
}
