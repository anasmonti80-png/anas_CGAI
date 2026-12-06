// CG-241 Mobile step-up approval for dangerous actions. An approval sent from a phone or tablet for a disruptive
// action (isolation, quarantine, shutdown, port down, stopping or disabling a service, an impactful block, permanent
// removal) needs a fresh impact review first: who and what is affected, how long the effect lasts and how it is
// undone. The review is single use, bound to the approver, the action, the current action state and the browser
// session, and expires after two minutes; the approver must then re-verify with MFA after seeing it. If the session
// ends, the state changes or the review expires, nothing is applied: there is no offline queue and no retry.
export const STEP_UP_POLICY = Object.freeze({ review_ttl_seconds: 120, reverify_after_review: true, mfa_methods: ['totp', 'oidc'], single_use: true, session_bound: true, offline_queue: false });

const DANGEROUS = /(?:isolate|quarantine|shutdown|admin-down|stop-service|disable-service|disable-access-key|block-|remove-service|change-service-permanent)/;
export const isDangerous = type => DANGEROUS.test(String(type || ''));

// Client class from User-Agent Client Hints first, then the User-Agent string.
export function classifyClient(headers = {}) {
  const hint = String(headers['sec-ch-ua-mobile'] || '').trim(), ua = String(headers['user-agent'] || '');
  if (/\b(iPad|Tablet|PlayBook|Silk)\b/i.test(ua) || (/Android/i.test(ua) && !/Mobile/i.test(ua))) return 'tablet';
  if (hint === '?1' || /\b(iPhone|iPod|Android.*Mobile|Windows Phone|Mobile Safari|Mobi)\b/i.test(ua)) return 'mobile';
  return 'desktop';
}
export const needsStepUp = (client, type) => (client === 'mobile' || client === 'tablet') && isDangerous(type);

// What the approver must see before deciding.
export function impactReview({ action, spec, asset, context, dependents = [] }) {
  const until = action.expires_at;
  return {
    action: { id: action.id, type: action.type, risk: spec?.risk || null, target: action.target ?? null },
    affected: { asset_ref: asset.external_id, hostname: asset.hostname || null, device_type: asset.device_type || null, criticality: asset.criticality || null, business_service: context?.business_service || null, owner: context?.owner || null, dependents: dependents.slice(0, 20) },
    duration: spec?.inverse ? { kind: 'until-rollback', note: 'The effect lasts until the inverse action is approved and executed.', request_expires_at: until } : { kind: 'permanent-or-until-restored', note: 'No inverse action exists; recovery needs the recorded restore method.', request_expires_at: until },
    rollback: spec?.inverse ? { method: 'inverse-action', action_type: spec.inverse } : { method: 'restore-method', detail: action.restore_method || 'none recorded' },
  };
}
