import {choice,fail,object,text} from './common.js';

const providers=['aws','gcp','azure'];
const scopes={
  aws:/^[0-9]{12}$/,
  gcp:/^(?:[a-z][a-z0-9-]{4,28}[a-z0-9]|[0-9]{6,20})$/,
  azure:/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/
};

export function normalizeCloudData(value,storeType) {
  object(value,['provider','scope_ref','resource_ref','access','encryption_policy'],'cloud_data_evidence');
  fail(['database','object-storage','secret-store'].includes(storeType),400,'invalid_cloud_data_store_type');
  const provider=choice(value.provider,providers,'cloud_data_provider');
  const scope_ref=text(value.scope_ref,'cloud_data_scope',64).toLowerCase();
  fail(scopes[provider].test(scope_ref),400,'invalid_cloud_data_scope');
  return {provider,scope_ref,resource_ref:text(value.resource_ref,'cloud_data_resource',500),
    access:choice(value.access,['public','restricted','unknown'],'cloud_data_access'),
    encryption_policy:choice(value.encryption_policy,['required','bypass-reported','unknown'],'cloud_data_encryption_policy')};
}

export function cloudDataExposureView(store,{limit=25,offset=0,q=''}={},now=Date.now()) {
  const rows=store.all(`WITH snapshots AS (
    SELECT e.id,e.payload,e.observed_at,s.revoked,s.stale_seconds,
      row_number() OVER (PARTITION BY e.source_id,json_extract(e.payload,'$.details.cloud.provider'),
        json_extract(e.payload,'$.details.cloud.scope_ref'),json_extract(e.payload,'$.details.cloud.resource_ref')
        ORDER BY e.observed_at DESC,e.received_at DESC,e.id DESC) AS position
    FROM events e JOIN sources s ON s.id=e.source_id
    WHERE e.kind='data.store' AND json_type(e.payload,'$.details.cloud')='object'
  ) SELECT * FROM snapshots WHERE position=1 ORDER BY observed_at DESC,id DESC`);
  const resources=new Map();
  for (const row of rows) {
    const data=JSON.parse(row.payload).details, {provider,scope_ref,resource_ref}=data.cloud;
    const key=JSON.stringify([provider,scope_ref,resource_ref]);
    const group=resources.get(key)??{provider,scope_ref,resource_ref,observed_at:row.observed_at,evidence:[],current:[]};
    group.evidence.push(row.id);
    if (!row.revoked && now-Date.parse(row.observed_at)<=row.stale_seconds*1000) group.current.push(data);
    resources.set(key,group);
  }
  const consensus=values=>{
    const unique=[...new Set(values)];
    return unique.length===1?unique[0]??'unknown':unique.length?'conflicting':'unknown';
  };
  const items=[...resources.values()].map(({current,...r})=>{
    const owner=consensus(current.map(d=>d.owner)), classification=consensus(current.map(d=>d.classification));
    const access=consensus(current.map(d=>d.cloud.access)), encryption_policy=consensus(current.map(d=>d.cloud.encryption_policy));
    const finding=current.some(d=>d.cloud.access==='public'||d.cloud.encryption_policy==='bypass-reported'||d.encryption_at_rest==='disabled');
    return {...r,store_type:consensus(current.map(d=>d.store_type)),owner,classification,access,encryption_policy,
      encryption_at_rest:consensus(current.map(d=>d.encryption_at_rest)),finding,
      owner_and_classification_known:!!current.length&&!['unknown','conflicting'].includes(owner)&&
        !['unknown','conflicting'].includes(classification),
      visibility:current.length?'source-reported':'stale-or-revoked'};
  });
  const query=q.toLowerCase(),matching=items.filter(i=>!query||[i.provider,i.resource_ref,i.scope_ref,i.access,i.encryption_policy].some(value=>value.toLowerCase().includes(query)));
  return {items:matching.slice(offset,offset+limit),total:matching.length,offset,limit,contents_collected:false,execution_allowed:false};
}
