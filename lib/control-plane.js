// CG-189: source-reported enterprise control-plane classification and privileged path review.
// Deliberately does not authorize a provider write or infer a trusted identity from a generic local admin.
import { object, text, choice, fail, timestamp } from './common.js';
export const controlPlaneRoles=['domain-controller','entra-id','certificate-authority','pam','network-management'];
const identityKinds=['dedicated-environment-admin','general-admin','service-identity','unknown'];
function ref(v,n){const x=text(v,n,160);fail(/^[A-Za-z0-9][A-Za-z0-9._:@/-]*$/.test(x),400,'invalid_control_plane_reference');return x;}
export function normalizeControlPlane(d,at,now){
  object(d,['classification_ref','roles','environment','evidence_ref','paths'],'control_plane');
  const classification_ref=ref(d.classification_ref,'control_plane_classification'),environment=ref(d.environment,'control_plane_environment'),evidence_ref=ref(d.evidence_ref,'control_plane_evidence');
  fail(Array.isArray(d.roles)&&d.roles.length>0&&d.roles.length<=controlPlaneRoles.length,400,'invalid_control_plane_roles');
  const roles=d.roles.map(v=>choice(v,controlPlaneRoles,'control_plane_role'));fail(new Set(roles).size===roles.length,400,'duplicate_control_plane_role');
  fail(Array.isArray(d.paths)&&d.paths.length<=200,400,'invalid_control_plane_paths');
  const paths=d.paths.map(p=>{
    object(p,['path_ref','identity_ref','identity_kind','identity_environment','device_ref','device_posture','dedicated_device','target_role','privilege_ref','approval_ref','expires_at','evidence_ref'],'control_plane_path');
    fail(typeof p.dedicated_device==='boolean',400,'invalid_control_plane_dedicated_device');
    const identity_kind=choice(p.identity_kind,identityKinds,'control_plane_identity_kind'),device_posture=choice(p.device_posture,['compliant','noncompliant','unknown'],'control_plane_device_posture'),target_role=choice(p.target_role,roles,'control_plane_target_role');
    const expires_at=p.expires_at==null?null:timestamp(p.expires_at,'control_plane_expiry',Math.min(now,Date.parse(at))+24*60*60*1000);
    fail(!expires_at||Date.parse(expires_at)<=Date.parse(at)+24*60*60*1000,400,'control_plane_expiry_exceeds_24_hours');
    return {path_ref:ref(p.path_ref,'control_plane_path_ref'),identity_ref:ref(p.identity_ref,'control_plane_identity_ref'),identity_kind,identity_environment:ref(p.identity_environment,'control_plane_identity_environment'),device_ref:ref(p.device_ref,'control_plane_device_ref'),device_posture,dedicated_device:p.dedicated_device,target_role,privilege_ref:ref(p.privilege_ref,'control_plane_privilege'),approval_ref:p.approval_ref==null?null:ref(p.approval_ref,'control_plane_approval'),expires_at,evidence_ref:ref(p.evidence_ref,'control_plane_path_evidence')};
  });
  fail(new Set(paths.map(p=>p.path_ref)).size===paths.length,400,'duplicate_control_plane_path');
  return {classification_ref,roles,environment,evidence_ref,paths};
}
export function projectControlPlane(rows,now){
  const identityEnvironments=new Map();
  for(const r of rows)for(const p of r.paths){if(!identityEnvironments.has(p.identity_ref.toLowerCase()))identityEnvironments.set(p.identity_ref.toLowerCase(),new Set());identityEnvironments.get(p.identity_ref.toLowerCase()).add(r.environment);}
  return rows.map(r=>{
    const stale=now-Date.parse(r.observed_at)>r.stale_seconds*1000||!!r.source_revoked;
    const paths=r.paths.map(p=>{
      const reasons=[];
      if(stale)reasons.push('source-stale-or-revoked');
      if(p.identity_kind!=='dedicated-environment-admin')reasons.push('identity-not-dedicated');
      if(p.identity_environment!==r.environment||r.environment==='unknown')reasons.push('environment-mismatch');
      if(identityEnvironments.get(p.identity_ref.toLowerCase()).size>1)reasons.push('identity-cross-environment');
      if(p.device_posture!=='compliant'||!p.dedicated_device)reasons.push('device-not-dedicated-compliant');
      if(!p.approval_ref||!p.expires_at||Date.parse(p.expires_at)<=now)reasons.push('approval-missing-or-expired');
      return {...p,reasons,state:reasons.length?'blocked-or-unverified':'source-reported-scoped-path',provider_authorized:false};
    });
    return {...r,plane:'control-plane',stale,paths,path_state:paths.length===0?'unverified':paths.some(p=>p.reasons.length)?'gaps':'source-reported-scoped-path',general_admin_permitted:false,provider_authorized:false,execution_allowed:false};
  });
}
