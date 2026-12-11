export const policyGrants={
  review_id:'synthetic-cg213',
  grants:[
    {provider:'aws',scope_type:'account',scope_ref:'000000000013',roles:['SecurityAudit'],mechanism:'assume-role',max_session_seconds:3600},
    {provider:'gcp',scope_type:'folder',scope_ref:'folders/1234',roles:['roles/viewer'],mechanism:'standing-assignment',max_session_seconds:null}
  ].map(g=>({...g,grant_id:'cg213-shared-id',principal_ref:'private-fixture-principal',
    privilege:'read',expires_at:null,conditions:[],evidence_ref:'synthetic-grant-review'}))
};
