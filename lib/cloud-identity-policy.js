import {createHash} from 'node:crypto';
import {reviewGrant} from './cloud-access.js';
import {assessOAuthLifecycle} from './oauth-lifecycle.js';

const ref=(...values)=>createHash('sha256').update(JSON.stringify(values)).digest('hex');
const families=[
  ['entra','conditional-access','identity.conditional_access_risk','tenant_sha256',d=>({
    count:d.policies.length,review:d.policies.filter(p=>p.state!=='enabled'||!p.risk_conditions_known||p.conditions_limited).length
  })],
  ['oauth','oauth-bindings','identity.oauth_lifecycle','scope_sha256',(d,now)=>({
    count:d.bindings.length,review:assessOAuthLifecycle(d,{now}).bindings.filter(b=>b.warnings.length).length
  })],
  ['entra','service-principals','identity.workload_identities','tenant_id',d=>({
    count:d.service_principals.length,
    review:d.service_principals.filter(s=>s.enabled && (s.kind!=='single-tenant' ||
      !d.ca_policies.some(p=>p.state==='enabled'&&p.risk&&p.include.includes(s.id)&&!p.exclude.includes(s.id)))).length
  })]
];

export function identityPolicyView(store,{limit=25,offset=0,q=''}={},now=Date.now()) {
  const fresh=r=>!r.revoked&&now-Date.parse(r.observed_at)<=r.stale_seconds*1000;
  const result=[];
  for (const [provider,family,kind,field,measure] of families) {
    const snapshots=store.all(`WITH scoped AS (
      SELECT e.id,e.payload,e.observed_at,s.revoked,s.stale_seconds,
        row_number() OVER (PARTITION BY e.source_id,json_extract(e.payload,?)
          ORDER BY e.observed_at DESC,e.received_at DESC,e.id DESC) AS position
      FROM events e JOIN sources s ON s.id=e.source_id WHERE e.kind=?
    ) SELECT * FROM scoped WHERE position=1`,'$.details.'+field,kind);
    for (const row of snapshots) {
      const details=JSON.parse(row.payload).details;
      result.push({provider,family,scope_ref:ref(provider,family,details[field]),scope_type:field==='scope_sha256'?'export':'tenant',
        observed_at:row.observed_at,event_id:row.id,...(fresh(row)?measure(details,now):{count:null,review:null}),
        state:fresh(row)?'source-reported':'stale-or-revoked',scope_class:'inventory'});
    }
  }
  const grants=store.all(`WITH scoped AS (
    SELECT e.id,e.observed_at,s.revoked,s.stale_seconds,g.value AS grant_data,
      row_number() OVER (PARTITION BY e.source_id,json_extract(g.value,'$.provider'),json_extract(g.value,'$.scope_type'),
        json_extract(g.value,'$.scope_ref'),json_extract(g.value,'$.grant_id')
        ORDER BY e.observed_at DESC,e.received_at DESC,e.id DESC) AS position
    FROM events e JOIN sources s ON s.id=e.source_id
    JOIN json_each(e.payload,'$.details.grants') g
    WHERE e.kind='cloud.access_grant' AND json_extract(g.value,'$.provider') IN ('aws','gcp')
  ) SELECT * FROM scoped WHERE position=1`);
  for (const row of grants) {
    const g=JSON.parse(row.grant_data);
    const narrow=(g.provider==='aws'&&g.scope_type==='account'&&/^\d{12}$/.test(g.scope_ref)) ||
      (g.provider==='gcp'&&g.scope_type==='project'&&/^projects\/[a-z0-9-]+$/.test(g.scope_ref));
    const status=fresh(row)?reviewGrant(g,now).status:'stale-or-revoked';
    result.push({provider:g.provider,family:'iam-grant',scope_ref:ref(g.provider,g.scope_type,g.scope_ref),
      scope_type:g.scope_type,observed_at:row.observed_at,event_id:row.id,count:fresh(row)?1:null,
      review:fresh(row)?Number(!narrow||['warning','violation'].includes(status)):null,
      state:status,scope_class:narrow?'account-or-project':'broader-or-unknown'});
  }
  const search=q.toLowerCase(), matching=result.filter(r=>!search||[r.provider,r.family,r.scope_ref,r.state].some(value=>value.includes(search)));
  matching.sort((a,b)=>b.observed_at.localeCompare(a.observed_at)||a.event_id.localeCompare(b.event_id));
  return {items:matching.slice(offset,offset+limit),total:matching.length,offset,limit,
    execution_allowed:false,provider_enforcement_verified:false};
}
