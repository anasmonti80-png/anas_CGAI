const DAY=86400000;
export const RANSOMWARE_PROFILE_URL='https://csrc.nist.gov/pubs/ir/8374/r1/final';

export function ransomwareLayers(details,{now=Date.now(),stale=false}={}) {
  const {platform_controls:controls,file_activity:files,backup_integrity:backup,recovery_store:store}=details;
  const layer=(id,outcome,state,reason,evidence=[])=>({
    id,outcome,state:stale?'stale-or-revoked':state,reason:stale?'source-evidence-unavailable':reason,
    evidence:stale?[]:evidence.filter(Boolean)
  });
  const cfa=controls.controlled_folder_access,available=controls.asr_rules.filter(rule=>rule.mode!=='not-available');
  const endpointGap=['disabled','audit'].includes(cfa)||available.some(rule=>rule.mode!=='block');
  const endpointReported=cfa==='enabled'&&available.some(rule=>rule.mode==='block')&&controls.evidence_ref;
  const endpointUnavailable=cfa==='not-available'&&!available.length;
  const signalEnd=Date.parse(files.ends_at),observed=signalEnd<=now&&now-signalEnd<=DAY;
  const checked=Date.parse(backup.last_verified_at),backupAt=Date.parse(backup.last_backup_at);
  const integrity=backup.verification_result==='passed'&&backup.evidence_ref&&checked<=now&&now-checked<=7*DAY&&backupAt<=checked;
  const storeGap=!backup.immutable||!store.separate_credentials||!store.network_isolated||store.deletion_protection==='disabled';
  const storeReported=backup.evidence_ref&&store.evidence_ref&&store.deletion_protection==='enabled';
  return [
    layer('least-privilege','PR.AA-05','unknown','endpoint-privilege-review-needed'),
    layer('endpoint-protection','PR.PS-05',endpointGap?'gap':endpointReported?'reported':endpointUnavailable?'platform-unavailable':'unknown',
      endpointGap?'endpoint-protection-not-enforcing':'cfa-and-asr-evidence',[controls.evidence_ref]),
    layer('file-monitoring','DE.CM-09',observed?'reported':'unknown',observed?'file-monitoring-window-reported':'current-file-monitoring-window-needed',
      observed?[files.evidence_ref]:[]),
    layer('incident-response','RS.MA-01','unknown','incident-plan-exercise-needed'),
    layer('protected-backups','PR.DS-11',storeGap?'gap':storeReported?'reported':'unknown',
      storeGap?'backup-protection-gap':'backup-protection-evidence',[backup.evidence_ref,store.evidence_ref]),
    layer('backup-integrity','RC.RP-03',backup.verification_result==='failed'?'gap':integrity?'reported':'unknown',
      integrity?'recent-integrity-verification-reported':'current-integrity-verification-needed',[backup.evidence_ref]),
    layer('restoration','RC.RP-05','unknown','actual-restore-verification-needed')
  ];
}
