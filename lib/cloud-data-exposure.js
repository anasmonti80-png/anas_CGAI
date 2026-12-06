// CG-214 Cloud data exposure inventory. An offline, read-only import per provider lists buckets, databases and secrets
// with what the provider reports about network exposure, anonymous and cross-account access, encryption at rest and
// whether encryption in transit is enforced (so a client could not bypass it). Each resource may name a CG-109 data
// store; the store gives the accountable owner and the classification. An access change may only be proposed once both
// are known. Object names found in an exposed location are masked by default (SHA-256 and extension only) and shown in
// clear only when that store carries an approved content-inspection record (legal reference, privacy reviewer, scope).
import { createHash } from 'node:crypto';
import { fail, object, choice, text } from './common.js';

const UNKNOWN = 'unknown';
export const KINDS = ['bucket', 'database', 'secret'];
const ACCOUNT = { aws: /^\d{12}$/, azure: /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/, gcp: /^[a-z][a-z0-9-]{4,28}[a-z0-9]$/ };

export function normalizeDataExposure(d) {
  object(d, ['inventory_ref', 'provider', 'resources'], 'details');
  const provider = choice(d.provider, ['aws', 'azure', 'gcp'], 'cloud_provider');
  fail(Array.isArray(d.resources) && d.resources.length >= 1 && d.resources.length <= 10000, 400, 'invalid_data_exposure_resources');
  const seen = new Set();
  const resources = d.resources.map((r, i) => {
    object(r, ['resource_id', 'account_id', 'kind', 'exposure', 'encryption', 'store_id', 'object_samples', 'evidence_ref'], `data_exposure_${i}`);
    const resource_id = text(r.resource_id, 'data_exposure_resource', 500);
    fail(!seen.has(resource_id), 400, 'duplicate_data_exposure_resource'); seen.add(resource_id);
    fail(typeof r.account_id === 'string' && ACCOUNT[provider].test(r.account_id), 400, 'invalid_data_exposure_account');
    const e = object(r.exposure, ['network', 'anonymous_access', 'cross_account'], 'data_exposure_access');
    const c = object(r.encryption, ['at_rest', 'in_transit', 'bypass_allowed'], 'data_exposure_encryption');
    fail(r.object_samples === undefined || (Array.isArray(r.object_samples) && r.object_samples.length <= 20), 400, 'invalid_data_exposure_samples');
    return { resource_id, account_id: r.account_id, kind: choice(r.kind, KINDS, 'data_exposure_kind'),
      exposure: { network: choice(e.network, ['public', 'restricted', 'private', UNKNOWN], 'data_exposure_network'),
        anonymous_access: choice(e.anonymous_access, ['allowed', 'blocked', UNKNOWN], 'data_exposure_anonymous'),
        cross_account: choice(e.cross_account, ['present', 'absent', UNKNOWN], 'data_exposure_cross_account') },
      encryption: { at_rest: choice(c.at_rest, ['customer-key', 'provider-key', 'disabled', UNKNOWN], 'data_exposure_at_rest'),
        in_transit: choice(c.in_transit, ['enforced', 'not-enforced', UNKNOWN], 'data_exposure_in_transit'),
        bypass_allowed: choice(c.bypass_allowed, ['yes', 'no', UNKNOWN], 'data_exposure_bypass') },
      store_id: r.store_id === null || r.store_id === undefined ? null : text(r.store_id, 'data_exposure_store', 200),
      object_samples: (r.object_samples || []).map((n, j) => text(n, `data_exposure_sample_${j}`, 300)),
      evidence_ref: text(r.evidence_ref, 'data_exposure_evidence', 300) };
  });
  return { inventory_ref: text(d.inventory_ref, 'data_exposure_inventory', 200), provider, resources };
}

const mask = name => ({ sha256: createHash('sha256').update(name).digest('hex'), extension: (name.match(/\.([A-Za-z0-9]{1,8})$/) || [])[1]?.toLowerCase() || null });
const SENSITIVE = new Set(['confidential', 'restricted']);

export function assessDataExposure(resource, store) {
  const x = resource.exposure, c = resource.encryption;
  const exposure_state = x.network === 'public' || x.anonymous_access === 'allowed' ? 'exposed' :
    x.cross_account === 'present' ? 'shared-cross-account' :
    [x.network, x.anonymous_access, x.cross_account].includes(UNKNOWN) ? 'exposure-unknown' : 'not-exposed-reported';
  const encryption_state = c.at_rest === 'disabled' || c.in_transit === 'not-enforced' || c.bypass_allowed === 'yes' ? 'bypass-possible' :
    [c.at_rest, c.in_transit, c.bypass_allowed].includes(UNKNOWN) ? 'encryption-unknown' : 'enforced-reported';
  const owner = store?.owner || null, classification = store?.classification || null;
  const change_readiness = owner && classification ? 'owner-and-classification-known' : 'blocked-until-owner-and-classification';
  let severity = 'info';
  if (exposure_state === 'exposed') severity = classification === null || SENSITIVE.has(classification) ? 'critical' : classification === 'internal' ? 'high' : 'low';
  else if (encryption_state === 'bypass-possible') severity = classification === 'public' ? 'low' : 'high';
  else if (exposure_state === 'shared-cross-account' || exposure_state === 'exposure-unknown' || encryption_state === 'encryption-unknown') severity = 'medium';
  const reveal = store?.content_inspection?.approved === true;
  return { ...resource, object_samples: undefined, samples: reveal ? resource.object_samples.map(name => ({ name })) : resource.object_samples.map(mask),
    samples_masked: !reveal, exposure_state, encryption_state, owner, classification, change_readiness, severity, execution_allowed: false };
}
