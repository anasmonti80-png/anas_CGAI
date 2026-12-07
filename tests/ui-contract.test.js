import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';

const read=name=>fs.readFileSync(new URL(`../public/${name}`,import.meta.url),'utf8');

test('SOC shell exposes every required navigation destination as an operable view',()=>{
  const app=read('app.js');
  const required=['Overview','Discover','Assets','Network Map','Threats','Incidents','Vulnerabilities','Identity','Cloud','Policies','Response','AI Analyst','Reports','Settings'];
  let cursor=-1;
  for(const label of required){const next=app.indexOf(`'${label}'`,cursor+1);assert.ok(next>cursor,`${label} is present in the required order`);cursor=next;}
  for(const id of ['network-map','vulnerabilities','identity','cloud','policies','ai-analyst','reports']) assert.ok(app.includes(`${id}:`)||app.includes(`'${id}':`),`${id} has a rendered capability view`);
  assert.match(app,/No full acceptance evidence/);
});

test('bilingual RTL and responsive contracts cover desktop, tablet and mobile layouts',()=>{
  const app=read('app.js'),styles=read('styles.css'),soc=read('soc.css'),html=read('index.html');
  assert.match(app,/document\.documentElement\.lang=state\.lang/);
  assert.match(app,/document\.documentElement\.dir=state\.lang==='ar'\?'rtl':'ltr'/);
  assert.match(styles,/@media\(max-width:1100px\)/);
  assert.match(styles,/@media\(max-width:760px\)/);
  assert.match(soc,/@media\(max-width:390px\)/);
  assert.match(html,/styles\.css/);assert.match(html,/soc\.css/);
});

test('security posture UI keeps unknown, not configured and unverified evidence explicit',()=>{
  const app=read('app.js'),dashboard=read('dashboard.js');
  for(const marker of ['غير معروف','Unknown','لم تُضبط المصادر','Not configured','المنع الأمني غير متحقق','Prevention not verified']) assert.ok(app.includes(marker)||dashboard.includes(marker),marker);
  assert.match(app,/Missing data is never converted into a safe result/);
  assert.match(dashboard,/Insufficient evidence for assessment/);
  assert.match(dashboard,/not a security guarantee or an environment coverage percentage/);
});

test('discovery view exposes authorization, evidence boundaries and central asset observations',()=>{
  const app=read('app.js');
  assert.match(app,/\/api\/discovery/);
  assert.match(app,/Public discovery addresses are rejected/);
  assert.match(app,/this path performs no network probe/);
  assert.match(app,/authorization_ref:'SYNTHETIC-AUTHORIZATION-REFERENCE'/);
  for(const field of ['networks','routes','vlans','interfaces','services']) assert.ok(app.includes(field),field);
});

test('settings exposes all operating modes and the PC visibility boundary',()=>{
  const app=read('app.js'),server=fs.readFileSync(new URL('../server.js',import.meta.url),'utf8');
  assert.match(app,/\/api\/modes/);
  for(const mode of ['PC Local','Enterprise Collectors','Authorized Defense Validation Lab']) assert.ok(app.includes(mode),mode);
  for(const marker of ['behind a switch','SPAN/TAP observations','flow logs','managed agents']) assert.ok(server.includes(marker),marker);
});

test('action review exposes dry run, impact, approval lifecycle, verification, audit and rollback evidence',()=>{
  const app=read('app.js'),domain=fs.readFileSync(new URL('../lib/domain.js',import.meta.url),'utf8');
  for(const marker of ['Dry-run result','Affected records','Rollback plan','Action lifecycle and audit','Local audit-chain integrity']) assert.ok(app.includes(marker),marker);
  for(const stage of ['action.previewed','action.approved','action.executed','action.verified','action.rollback.executed','action.rollback.verified']) assert.ok(domain.includes(stage),stage);
});

test('response view exposes every typed CG-029 action and authenticated connector evidence without raw commands',()=>{
  const app=read('app.js'),domain=fs.readFileSync(new URL('../lib/domain.js',import.meta.url),'utf8'),catalog=fs.readFileSync(new URL('../lib/response-actions.js',import.meta.url),'utf8'),server=fs.readFileSync(new URL('../server.js',import.meta.url),'utf8');
  for(const marker of ['Governed response action catalog','Block IP','Allow IP','Block TCP/UDP port','Allow TCP/UDP port','Block application','Allow application','Block domain','Allow domain','Stop service','Disable service','Quarantine file','Isolate device','Reconnect device','Shutdown managed host','Switch port admin-down','CG-029']) assert.ok(app.includes(marker),marker);
  for(const marker of ['network.block-ip','network.allow-ip','network.block-port','network.allow-port','endpoint.block-app','endpoint.allow-app','dns.block-domain','dns.allow-domain','endpoint.stop-service','endpoint.disable-service','endpoint.quarantine-file','endpoint.isolate-device','endpoint.reconnect-device','endpoint.shutdown-host','network.switch-port-admin-down']) assert.ok(catalog.includes(marker),marker);
  for(const marker of ['raw_command_allowed:false','typed_only:true','ncc-scoped-api','physical-switch-port','provenance_ref']) assert.ok(catalog.includes(marker),marker);
  for(const marker of ['response.capability','responseJobs','completeResponseJob','action.dispatched','action.rollback.requested']) assert.ok(domain.includes(marker),marker);
  assert.match(server,/\/api\/response-actions/);assert.match(server,/response-jobs/);
});

test('response view marks permanent service work as CG-030 high risk with preflight, recovery and separate safety approval',()=>{
  const app=read('app.js'),domain=fs.readFileSync(new URL('../lib/domain.js',import.meta.url),'utf8'),catalog=fs.readFileSync(new URL('../lib/response-actions.js',import.meta.url),'utf8'),server=fs.readFileSync(new URL('../server.js',import.meta.url),'utf8');
  for(const marker of ['High-risk service removal','Permanent service change','Recovery method','Recovery artifact ref','Recovery steps — one per line','Recovery verification — one per line','Independently approve recovery plan','Separate safety approval','CG-030'])assert.ok(app.includes(marker),marker);
  for(const marker of ['endpoint.remove-service','endpoint.change-service-permanent','requires_service_preflight:true','requires_safety_approval:true','permanent-service-removal','permanent-service-change'])assert.ok(catalog.includes(marker),marker);
  for(const marker of ['response.service_preflight','servicePreflights','current_recoverable_service_preflight_required','service_preflight_stale','safetyApproveAction','action.safety-approved','separate_safety_approval_required'])assert.ok(domain.includes(marker),marker);
  assert.match(server,/safety-approve/);
});

test('response view exposes CG-031 exact temporary permits, independent approval and expiration evidence',()=>{
  const app=read('app.js'),domain=fs.readFileSync(new URL('../lib/domain.js',import.meta.url),'utf8'),store=fs.readFileSync(new URL('../lib/store.js',import.meta.url),'utf8'),server=fs.readFileSync(new URL('../server.js',import.meta.url),'utf8');
  for(const marker of ['Scoped temporary permits','Request temporary permit','Device / user','Source → destination','Duration / owner','Status / revocation proof','Submit for approval','approve-temporary-permit','revoke-temporary-permit','CG-031'])assert.ok(app.includes(marker),marker);
  for(const marker of ['temporaryPermits','requestTemporaryPermit','approveTemporaryPermit','revokeTemporaryPermit','expireTemporaryPermits','temporary-permit.expired','independent_permit_approver_required','temporary_permit_${name}_must_be_explicit'])assert.ok(domain.includes(marker),marker);
  assert.ok(store.includes('CREATE TABLE temporary_permits'));assert.match(server,/\/api\/temporary-permits/);
});

test('response safety contract enforces CG-033 management-channel and protected-infrastructure guards',()=>{
  const app=read('app.js'),domain=fs.readFileSync(new URL('../lib/domain.js',import.meta.url),'utf8'),catalog=fs.readFileSync(new URL('../lib/response-actions.js',import.meta.url),'utf8');
  for(const marker of ['requires_management_preflight:true','endpoint.isolate-device','endpoint.shutdown-host','network.switch-port-admin-down'])assert.ok(catalog.includes(marker),marker);
  for(const marker of ['response.management_preflight','managementPreflights','requireManagementPreflight','management_channel_impact_unknown','management_channel_would_be_cut','protected_infrastructure_disruption_prohibited','management_preflight_event_id'])assert.ok(domain.includes(marker),marker);
  for(const marker of ['management preflight','core switch','domain controller','security platform'])assert.ok(app.includes(marker)||domain.includes(marker),marker);
});

test('settings exposes CG-034 recent MFA two-person control bounded break-glass and append-only evidence',()=>{
  const app=read('app.js'),auth=fs.readFileSync(new URL('../lib/auth.js',import.meta.url),'utf8'),domain=fs.readFileSync(new URL('../lib/domain.js',import.meta.url),'utf8'),store=fs.readFileSync(new URL('../lib/store.js',import.meta.url),'utf8'),server=fs.readFileSync(new URL('../server.js',import.meta.url),'utf8');
  for(const marker of ['Recent multi-factor authentication','Controlled break-glass','capped at 60 minutes and 5 actions','second approval','mfa-enroll','break-glass-request'])assert.ok(app.includes(marker),marker);
  for(const marker of ['totpCode','requireRecentMfa','requestBreakGlass','decideBreakGlass','break-glass.used'])assert.ok(auth.includes(marker),marker);
  for(const marker of ['CREATE TABLE user_mfa','CREATE TABLE mfa_assertions','CREATE TABLE break_glass_grants','audit_no_update','audit_no_delete'])assert.ok(store.includes(marker),marker);
  assert.ok(domain.includes('recent_mfa_required'));assert.match(server,/\/api\/auth\/mfa/);assert.match(server,/\/api\/break-glass/);
});

test('CG-035 incident playbooks cover supported incident types and gate low-risk automation behind approval',()=>{
  const app=read('app.js'),playbooks=fs.readFileSync(new URL('../lib/incident-playbooks.js',import.meta.url),'utf8'),domain=fs.readFileSync(new URL('../lib/domain.js',import.meta.url),'utf8'),server=fs.readFileSync(new URL('../server.js',import.meta.url),'utf8');
  for(const marker of ['malware','ransomware','identity-compromise','remote-access','network-intrusion','data-exposure','vulnerability-exploitation','defense-tamper','service-disruption','cloud-saas-compromise','open-investigation-case','requires_independent_approval','external_change:false'])assert.ok(playbooks.includes(marker),marker);
  for(const marker of ['requestPlaybookRun','decidePlaybookRun','executePlaybookRun','playbook_automation_not_low_risk','independent_playbook_approver_required'])assert.ok(domain.includes(marker),marker);
  for(const marker of ['Incident playbooks and evidence paths','Low-risk automation requests','Local case creation only after MFA and independent approval','playbook-request','playbook-execute'])assert.ok(app.includes(marker),marker);
  assert.match(server,/\/api\/incident-playbooks/);assert.match(server,/\/api\/playbook-runs/);
});
test('CG-036 local analyst exposes bilingual what why evidence confidence and solution without an external model',()=>{
  const app=read('app.js'),analyst=fs.readFileSync(new URL('../lib/ai-analyst.js',import.meta.url),'utf8'),domain=fs.readFileSync(new URL('../lib/domain.js',import.meta.url),'utf8'),server=fs.readFileSync(new URL('../server.js',import.meta.url),'utf8');for(const marker of ['What happened?','Why suspicious?','Evidence','Confidence','Solution','External AI used','ai-explain'])assert.ok(app.includes(marker),marker);for(const marker of ['what_happened','why_suspicious','evidence','confidence','solution','external_ai_used:false','ليس إثباتًا مستقلًا'])assert.ok(analyst.includes(marker),marker);assert.ok(domain.includes('aiAnalysis'));assert.ok(server.includes('ai-analysis'));
});
test('CG-037 analyst shows a recorded source for every claim and withholds unsupported facts',()=>{const app=read('app.js'),analyst=fs.readFileSync(new URL('../lib/ai-analyst.js',import.meta.url),'utf8');for(const marker of ['Claim sources','مصادر الادعاءات','All claims grounded','Unsupported claims rejected','CG-037'])assert.ok(app.includes(marker),marker);for(const marker of ['cg.ai-grounding/1','every-claim-requires-recorded-source','all_claims_grounded','unsupported_claims_rejected','documented-reference',"type:'advisory'",'ungrounded_ai_claim'])assert.ok(analyst.includes(marker),marker);});
test('CG-038 keeps local analysis primary and gates optional cloud use behind consent and fixed redaction',()=>{const app=read('app.js'),policy=fs.readFileSync(new URL('../lib/ai-model-policy.js',import.meta.url),'utf8'),server=fs.readFileSync(new URL('../server.js',import.meta.url),'utf8'),store=fs.readFileSync(new URL('../lib/store.js',import.meta.url),'utf8');for(const marker of ['Model policy','سياسة النماذج','Primary route','Optional Cloud AI','CG-038','Allowed outbound fields','Prohibited classes'])assert.ok(app.includes(marker),marker);for(const marker of ['cg.ai-model-policy/1',"default_route:'local'",'requires_customer_consent:true','redacted_only:true','cg.ai-cloud-redacted/1','raw_evidence_included:false','identifiers_included:false'])assert.ok(policy.includes(marker),marker);assert.ok(server.includes('cloudAiInvoke'));assert.ok(server.includes('/api/ai-cloud-consents'));assert.match(store,/CREATE TABLE ai_cloud_consents/);});

test('source health UI distinguishes managed agents, log forwarders and delivery failures',()=>{
  const app=read('app.js');
  for(const marker of ['Managed Agent','Log Forwarder','source_type','monitor_state']) assert.ok(app.includes(marker),marker);
});

test('remote access UI distinguishes application presence, connection phase and evidence assessment',()=>{
  const app=read('app.js'),domain=fs.readFileSync(new URL('../lib/domain.js',import.meta.url),'utf8');
  for(const marker of ['Application presence','Observed phase','Assessment']) assert.ok(app.includes(marker),marker);
  for(const marker of ['remote.application_present','authorized_remote_requires_reference','suspicious_remote_requires_rationale','CG-REMOTE-SUSPICIOUS']) assert.ok(domain.includes(marker),marker);
});

test('policies view maps all six NIST CSF 2.0 functions to evidence and coverage gaps',()=>{
  const app=read('app.js');assert.match(app,/\/api\/security-outcomes/);
  for(const marker of ['GOVERN','IDENTIFY','PROTECT','DETECT','RESPOND','RECOVER','Coverage gaps']) assert.ok(app.includes(marker)||fs.readFileSync(new URL('../lib/domain.js',import.meta.url),'utf8').includes(marker),marker);
});

test('policies view exposes a versioned threat model for every registered environment',()=>{
  const app=read('app.js'),domain=fs.readFileSync(new URL('../lib/domain.js',import.meta.url),'utf8');assert.match(app,/\/api\/threat-models/);
  for(const marker of ['Threat models by environment','Valuable assets','Trust boundaries','Attack scenarios','Service outage impact','Data disclosure impact','Threat-model evidence']) assert.ok(app.includes(marker),marker);
  for(const marker of ['governance.threat_model','unknown_scenario_asset_ref','Latest versioned threat model per registered environment']) assert.ok(domain.includes(marker),marker);
});

test('reports view exposes the institutional risk register and review deadlines',()=>{
  const app=read('app.js'),domain=fs.readFileSync(new URL('../lib/domain.js',import.meta.url),'utf8');assert.match(app,/\/api\/risk-register/);
  for(const marker of ['Versioned institutional risk register','Risk / owner','Coverage','Evidence','Remediation','Exception','Risk acceptance / review','Review due','Risk-record evidence','Active exception','Risk accepted','Review scheduled']) assert.ok(app.includes(marker),marker);
  for(const marker of ['governance.risk_record','accepted_risk_requires_review','invalid_risk_review_window','Latest versioned record per risk']) assert.ok(domain.includes(marker),marker);
});

test('reports view exposes a legacy compatibility matrix without converting not-tested into support',()=>{
  const app=read('app.js'),domain=fs.readFileSync(new URL('../lib/domain.js',import.meta.url),'utf8');assert.match(app,/\/api\/compatibility-matrix/);
  for(const marker of ['Legacy compatibility matrix','Agent availability / access','Read-only support / network isolation','Tested capabilities / evidence basis','Performance / licensing constraints','Compatibility evidence']) assert.ok(app.includes(marker),marker);
  for(const marker of ['windows-server-2008-r2','windows-server-2012-r2','unsupported-linux','legacy-network-device','not_tested_cannot_claim_capability']) assert.ok(domain.includes(marker),marker);
});

test('reports view exposes evidence-backed legacy compensating controls through migration',()=>{
  const app=read('app.js'),domain=fs.readFileSync(new URL('../lib/domain.js',import.meta.url),'utf8');assert.match(app,/\/api\/compensating-controls/);
  for(const marker of ['Legacy compensating controls','Network segmentation','Jump host / MFA','Internet access','Backup / restore','Monitoring','Migration','Controls evidence']) assert.ok(app.includes(marker),marker);
  for(const marker of ['asset.compensating_controls','enforced_segmentation_requires_boundary','enforced_jump_host_requires_host','enforced_mfa_requires_method','passed_restore_test_requires_evidence','migration_plan_requires_owner_target_due']) assert.ok(domain.includes(marker),marker);
});

test('reports view exposes backup copy separation, immutability, change monitoring and permission review',()=>{
  const app=read('app.js'),domain=fs.readFileSync(new URL('../lib/domain.js',import.meta.url),'utf8');assert.match(app,/\/api\/backup-security/);
  for(const marker of ['Backup security','Copies / separation','Immutability','Modification / deletion monitoring','Backup permissions','Backup-security evidence']) assert.ok(app.includes(marker),marker);
  for(const marker of ['resilience.backup_security','backup_security_requires_multiple_copies','unsupported_immutability_must_be_not_applicable','monitored_backup_changes_require_signal_and_evidence','current_backup_permission_review_requires_evidence']) assert.ok(domain.includes(marker),marker);
});

test('reports view keeps backup presence separate from restore readiness and measured RPO or RTO',()=>{
  const app=read('app.js'),domain=fs.readFileSync(new URL('../lib/domain.js',import.meta.url),'utf8');assert.match(app,/\/api\/restore-readiness/);
  for(const marker of ['Restore readiness','Backup presence / readiness','Target / measured RPO','Target / measured RTO','Backup integrity','Periodic restore test','Restore-readiness evidence']) assert.ok(app.includes(marker),marker);
  for(const marker of ['resilience.restore_readiness','passed_restore_test_requires_measurements_and_evidence','verified_backup_integrity_requires_evidence','recoverability_state']) assert.ok(domain.includes(marker),marker);
});

test('reports view exposes ordered incident recovery and blocks reconnection before threat clearance',()=>{
  const app=read('app.js'),domain=fs.readFileSync(new URL('../lib/domain.js',import.meta.url),'utf8');assert.match(app,/\/api\/incident-recovery/);
  for(const marker of ['Incident recovery workflows','Containment','Identity / configuration / device recovery','Threat clearance','Reconnection','Recovery-workflow evidence']) assert.ok(app.includes(marker),marker);
  for(const marker of ['resilience.incident_recovery','recovery_requires_completed_containment','threat_clearance_requires_recovered_identity_configuration_and_devices','threat_clearance_requires_zero_findings','reconnection_requires_completed_threat_clearance','completed_reconnection_requires_approval']) assert.ok(domain.includes(marker),marker);
});

test('reports view exposes evidence-gated network and SOC resilience controls with an expiring automatic policy fail-safe',()=>{
  const app=read('app.js'),domain=fs.readFileSync(new URL('../lib/domain.js',import.meta.url),'utf8');assert.match(app,/\/api\/resilience-controls/);
  for(const marker of ['Resilience controls','Network configuration backups','Out-of-band management','Alternate management connector','SOC engine outage playbook','Temporary-policy fail-safe','Resilience-control evidence']) assert.ok(app.includes(marker),marker);
  for(const marker of ['resilience.controls','current_network_configuration_backup_requires_separated_evidence','pathControl','alternate_management_connector_ready_requires_test_evidence','ready_soc_engine_outage_playbook_requires_exercise_evidence','armed_temporary_policy_fail_safe_requires_automatic_expiry_evidence','fail_safe_active','resilience_state']) assert.ok(domain.includes(marker),marker);
});

test('identity view exposes AD and Entra privilege, change, service-account, trust and sign-in policy audit evidence',()=>{
  const app=read('app.js'),domain=fs.readFileSync(new URL('../lib/domain.js',import.meta.url),'utf8');assert.match(app,/\/api\/directory-audits/);
  for(const marker of ['AD / Entra audit','Tier 0 / control plane','Domain Admin changes','Service accounts','Trust relationships','Sign-in policies','Directory-audit evidence']) assert.ok(app.includes(marker),marker);
  for(const marker of ['directoryLabel','Member added','Bidirectional','Conditional','Unreviewed']) assert.ok(app.includes(marker),marker);
  for(const marker of ['identity.directory_audit','reviewed_tier0_control_plane_requires_evidence','tier0_principal_status_requires_evidence','service_account_posture_requires_evidence','known_trust_relationship_requires_review_evidence','known_sign_in_policy_requires_evidence','unapproved_domain_admin_changes','audit_state']) assert.ok(domain.includes(marker),marker);
});

test('identity view exposes per-device Windows LAPS policy, rotation failures and secret-view audit metadata without secret values',()=>{
  const app=read('app.js'),domain=fs.readFileSync(new URL('../lib/domain.js',import.meta.url),'utf8');assert.match(app,/\/api\/laps-posture/);
  for(const marker of ['Windows LAPS posture','Password-rotation policy','Local administrator','Rotation status','Secret-view audit','Secret values','Not collected','LAPS-posture evidence','CG-083','configured:[','managed:[','enabled:[','failed:[']) assert.ok(app.includes(marker),marker);
  for(const marker of ['identity.laps_posture','configured_laps_policy_requires_rotation_and_evidence','failed_laps_rotation_requires_failure_evidence','enabled_laps_access_audit_requires_review_evidence','secret_values_collected:false','does not retrieve a LAPS secret']) assert.ok(domain.includes(marker),marker);
});

test('identity view exposes AD CS services and issuance, Kerberos delegation, legacy NTLM and access-decided authentication changes',()=>{
  const app=read('app.js'),domain=fs.readFileSync(new URL('../lib/domain.js',import.meta.url),'utf8');assert.match(app,/\/api\/adcs-kerberos-posture/);
  for(const marker of ['AD CS and Kerberos posture','AD CS services','Templates / issuance','Kerberos delegation','Legacy NTLM','Authentication changes','Sensitive material / evidence','Not collected','CG-084']) assert.ok(app.includes(marker),marker);
  for(const marker of ['identity.adcs_kerberos_posture','deployed_adcs_requires_service_template_evidence','known_adcs_service_requires_evidence','allowed_authentication_change_requires_authorization','delegation_gaps','ntlm_gaps','credential_material_collected:false','No private keys']) assert.ok(domain.includes(marker),marker);
});

test('identity view exposes JIT and PIM, PAW posture, temporary administrative sessions and high-sensitivity review evidence',()=>{
  const app=read('app.js'),domain=fs.readFileSync(new URL('../lib/domain.js',import.meta.url),'utf8');assert.match(app,/\/api\/privileged-access/);
  for(const marker of ['Privileged Access Management','JIT / PIM','PAW device','Administrative session','Review / authorization','Not executed','PAM evidence','CG-085']) assert.ok(app.includes(marker),marker);
  for(const marker of ['identity.privileged_access','approved_privileged_activation_requires_bounded_reviewed_mfa_evidence','known_paw_posture_requires_device_evidence','approved_privileged_review_requires_authorization_evidence','session_controlled','privilege_grant_executed:false','does not grant privilege']) assert.ok(domain.includes(marker),marker);
});

test('identity view inventories SaaS OAuth applications and service identities with owners, credential rotation, permissions and activities',()=>{
  const app=read('app.js'),domain=fs.readFileSync(new URL('../lib/domain.js',import.meta.url),'utf8');assert.match(app,/\/api\/saas-service-inventory/);
  for(const marker of ['SaaS, OAuth and service identity inventory','Application / owner','Service identity','Credentials / rotation','Permissions','Observed activities','Sensitive values / evidence','Identity-inventory evidence','CG-086']) assert.ok(app.includes(marker),marker);
  for(const marker of ['identity.saas_service_inventory','current_service_credential_requires_rotation_dates','admin_service_permission_requires_review_authorization','credential_gaps','permission_gaps','credential_values_collected:false','Credential values are rejected']) assert.ok(domain.includes(marker),marker);
});

test('identity view correlates sign-in MFA token privilege file resource and network evidence without confirming an attack',()=>{
  const app=read('app.js'),domain=fs.readFileSync(new URL('../lib/domain.js',import.meta.url),'utf8');assert.match(app,/\/api\/identity-attack-correlations/);
  for(const marker of ['Identity attack correlation','Sign-in / MFA','Tokens / privilege','Files / resources','Movement / sequence','Attack confirmed','Token values','Identity-correlation evidence','CG-087']) assert.ok(app.includes(marker),marker);
  for(const marker of ['identity.attack_correlation','correlation_requires_identity_and_downstream_signal','missing_signal_types','sequence_valid','unapproved_sensitive_changes','token_values_collected:false','attack_confirmed:false','does not confirm an attack']) assert.ok(domain.includes(marker),marker);
});

test('identity view shows help desk reset verification approval audit and temporary-access follow-up without secret values',()=>{
  const app=read('app.js'),domain=fs.readFileSync(new URL('../lib/domain.js',import.meta.url),'utf8');assert.match(app,/\/api\/helpdesk-resets/);
  for(const marker of ['Help desk abuse controls','Identity verification','Approval','Execution / audit','Temporary access / follow-up','Approver is the operator','Temporary secret values','Executed by CyberGuard','Help-desk request evidence','CG-088']) assert.ok(app.includes(marker),marker);
  for(const marker of ['identity.helpdesk_reset','verified_requester_requires_method_verifier_time_evidence','approved_reset_requires_approver_time_authorization_evidence','approver-not-independent','follow-up-overdue','secret_values_collected:false','reset_executed_by_cyberguard:false','performs no reset']) assert.ok(domain.includes(marker),marker);
});

test('threats view shows process causality tree, persistence changes, connections and masked command lines without a malware verdict',()=>{
  const app=read('app.js'),domain=fs.readFileSync(new URL('../lib/domain.js',import.meta.url),'utf8');assert.match(app,/\/api\/process-causality/);assert.match(app,/state\.view==='threats'\?await threatsView\(\)/);
  for(const marker of ['Process causality','Process tree','Services / scheduled tasks','Connections','Confidence / privacy','Personal data masked','Malicious verdict','Parent not observed','Process-causality evidence']) assert.ok(app.includes(marker),marker);
  for(const marker of ['endpoint.process_causality','causality_record_references_unknown_process','causality_record_outside_window','[EMAIL]','[NATIONAL-ID]','[PHONE]','raw_personal_data_stored:false','malicious_verdict:false','not a malware verdict']) assert.ok(domain.includes(marker),marker);
});

test('threats view shows defense tamper classification between authorized change, fault and suspected deliberate tampering',()=>{
  const app=read('app.js'),domain=fs.readFileSync(new URL('../lib/domain.js',import.meta.url),'utf8');assert.match(app,/\/api\/defense-tamper/);
  for(const marker of ['Defense tamper detection','Host / control','Actor / method','Classification','Recovery / evidence','Suspected deliberate tampering','Likely fault','Authorized change','Response by CyberGuard','Tamper evidence']) assert.ok(app.includes(marker),marker);
  for(const marker of ['endpoint.defense_tamper','tamper_action_not_valid_for_control','time_change_requires_skew','tamper_recovery_requires_evidence_after_change','suspected-deliberate','likely-fault','response_executed_by_cyberguard:false','it is not attribution']) assert.ok(domain.includes(marker),marker);
});

test('threats view shows anti-ransomware posture with CFA/ASR availability, file-activity indicators, backup integrity and recovery store',()=>{
  const app=read('app.js'),domain=fs.readFileSync(new URL('../lib/domain.js',import.meta.url),'utf8');assert.match(app,/\/api\/ransomware-posture/);
  for(const marker of ['Anti-ransomware posture','CFA / ASR','File activity','Backup integrity','Recovery store','Indicators / gaps','Not available on platform','Ransomware confirmed','Ransomware-posture evidence']) assert.ok(app.includes(marker),marker);
  for(const marker of ['endpoint.ransomware_posture','backup_verification_requires_time_and_evidence','modification-spike','shadow-copies-deleted','recovery-store-not-isolated','ransomware_confirmed:false','not a ransomware verdict']) assert.ok(domain.includes(marker),marker);
});

test('discover view shows the sequential discovery run with ordered stages, merged devices, neighbour links and a read-only local exporter',()=>{
  const app=read('app.js'),domain=fs.readFileSync(new URL('../lib/domain.js',import.meta.url),'utf8'),exporter=fs.readFileSync(new URL('../scripts/Export-LocalDiscovery.ps1',import.meta.url),'utf8');assert.match(app,/\/api\/discovery-sequences/);
  for(const marker of ['Sequential discovery','Discovery stages in order','Merged devices','Neighbour links','Coverage / evidence','Active scan','Discovery evidence','CG-006']) assert.ok(app.includes(marker),marker);
  for(const marker of ['discovery.sequence','discovery_stages_out_of_sequence','discovery_sequence_requires_every_method','discovery_finding_outside_scope','credentialed_discovery_stage_requires_credential_reference','active_scan_performed:false','No active scan is performed']) assert.ok(domain.includes(marker),marker);
  for(const marker of ['Get-NetNeighbor','Get-DnsClientCache','Win32_NetworkAdapterConfiguration','discovery.sequence','No upload performed']) assert.ok(exporter.includes(marker),marker);
  for(const forbidden of ['Invoke-WebRequest','Invoke-RestMethod','Test-Connection','Test-NetConnection','Set-','New-NetFirewall','Remove-','ping ']) assert.ok(!exporter.includes(forbidden),forbidden);
});

test('data sources view shows the distributed 20,000-device collector plan and the measured single-node benchmark',()=>{
  const app=read('app.js'),domain=fs.readFileSync(new URL('../lib/domain.js',import.meta.url),'utf8'),bench=fs.readFileSync(new URL('../scripts/scale-benchmark.js',import.meta.url),'utf8');assert.match(app,/\/api\/collector-capacity/);
  for(const marker of ['Distributed scale to 20,000 devices','Usable capacity','Headroom','Collector / site','Role / upstream','Capacity / utilization','Single-node benchmark','CG-009']) assert.ok(app.includes(marker),marker);
  for(const marker of ['scale.collector_capacity','capacity-below-target','site-single-point-of-failure','non_central_collector_requires_upstream','never a single PC for every device']) assert.ok(domain.includes(marker),marker);
  for(const marker of ['20000','devices_per_second','within_budget','Synthetic documentation-range data only']) assert.ok(bench.includes(marker),marker);
});

test('data sources view shows optional managed-device agents and both agents stay read only',()=>{
  const app=read('app.js'),domain=fs.readFileSync(new URL('../lib/domain.js',import.meta.url),'utf8'),win=fs.readFileSync(new URL('../scripts/agent/CyberGuard-Agent.ps1',import.meta.url),'utf8'),lnx=fs.readFileSync(new URL('../scripts/agent/cyberguard-agent.sh',import.meta.url),'utf8');assert.match(app,/\/api\/agents/);
  for(const marker of ['Optional managed-device agents','Log channels','Services / processes','Protection status','State / gaps','Command lines','Agent evidence','CG-010']) assert.ok(app.includes(marker),marker);
  for(const marker of ['agent.inventory_report','agent_enrollment_must_be_optional','collected_agent_channel_requires_event_count','signatures-older-than-7-days','command_lines_collected:false','Agents change nothing']) assert.ok(domain.includes(marker),marker);
  for(const marker of ['Get-WinEvent','Sysmon','Win32_Service','Get-MpComputerStatus','No upload performed']) assert.ok(win.includes(marker),marker);
  for(const marker of ['auditd','journalctl','syslog','systemctl list-units','ps -eo pid=,comm=','No upload performed']) assert.ok(lnx.includes(marker),marker);
  for(const forbidden of ['Invoke-WebRequest','Invoke-RestMethod','Set-','Remove-','Stop-','Start-Service','Restart-']) assert.ok(!win.includes(forbidden),forbidden);
  for(const forbidden of ['curl ','wget ','systemctl stop','systemctl start','systemctl enable','systemctl disable','rm -']) assert.ok(!lnx.includes(forbidden),forbidden);
});

test('policies view shows sensitive change monitoring and the snapshot monitor stays read only',()=>{
  const app=read('app.js'),domain=fs.readFileSync(new URL('../lib/domain.js',import.meta.url),'utf8'),monitor=fs.readFileSync(new URL('../scripts/Watch-SensitiveChanges.ps1',import.meta.url),'utf8');assert.match(app,/\/api\/sensitive-changes/);
  for(const marker of ['Sensitive change monitoring','Host / category','Before → after','Detection','Risk / review','Change evidence','CG-011']) assert.ok(app.includes(marker),marker);
  for(const marker of ['change.sensitive','added_change_requires_only_after_state','modified_change_requires_different_states','persistence-location','reverted_by_cyberguard:false','CyberGuard reverts nothing']) assert.ok(domain.includes(marker),marker);
  for(const marker of ['CurrentVersion\\Run','Win32_Service','Uninstall','Get-NetFirewallRule','Get-LocalUser','Policies','Get-FileHash','change.sensitive','No upload performed']) assert.ok(monitor.includes(marker),marker);
  for(const forbidden of ['Invoke-WebRequest','Invoke-RestMethod','Set-','Remove-','Stop-','Start-Service','New-NetFirewallRule','Disable-','Enable-']) assert.ok(!monitor.includes(forbidden),forbidden);
});

test('threats view lists the versioned malware, ransomware and tamper detection rules with alert counts',()=>{
  const app=read('app.js'),rules=fs.readFileSync(new URL('../lib/detection-rules.js',import.meta.url),'utf8');assert.match(app,/\/api\/detection-rules/);
  for(const marker of ['Malware, ransomware and tamper detection rules','Rule / version','What it detects','Evidence source','CG-012']) assert.ok(app.includes(marker),marker);
  for(const marker of ['CG-MAL-LOLBIN-001','CG-MAL-PERSIST-002','CG-MAL-USERPATH-003','CG-TAMPER-004','CG-RAN-005','CG-AGENT-NOAV-006','vssadmin','encodedcommand','they never act']) assert.ok(rules.includes(marker),marker);
});

test('vulnerabilities view shows software and update inventory linked to imported catalogs by installed version, and the exporter is read only',()=>{
  const app=read('app.js'),domain=fs.readFileSync(new URL('../lib/domain.js',import.meta.url),'utf8'),exporter=fs.readFileSync(new URL('../scripts/Export-SoftwareInventory.ps1',import.meta.url),'utf8');assert.match(app,/\/api\/software-vulnerabilities/);assert.match(app,/state\.view==='vulnerabilities'\?await vulnerabilitiesView\(\)/);
  for(const marker of ['Software, update and vulnerability inventory','Device / OS','Software / updates','Version-linked vulnerabilities','Fixed by update','Version unknown','Inventory evidence','CG-013']) assert.ok(app.includes(marker),marker);
  for(const marker of ['software.inventory','vulnerability.catalog','vulnerability_requires_affected_range_or_fixing_update','fixed-by-update','version-unknown','nothing is scanned or exploited']) assert.ok(domain.includes(marker),marker);
  for(const marker of ['Uninstall','Win32_QuickFixEngineering','Win32_OperatingSystem','software.inventory','No upload performed']) assert.ok(exporter.includes(marker),marker);
  for(const forbidden of ['Invoke-WebRequest','Invoke-RestMethod','Set-','Remove-','Install-','Uninstall-','Start-Process']) assert.ok(!exporter.includes(forbidden),forbidden);
});

test('identity view shows directory integration with group and privilege change monitoring, and the snapshot exporter is read only',()=>{
  const app=read('app.js'),domain=fs.readFileSync(new URL('../lib/domain.js',import.meta.url),'utf8'),exporter=fs.readFileSync(new URL('../scripts/Export-IdentitySnapshot.ps1',import.meta.url),'utf8');assert.match(app,/\/api\/identity-directories/);
  for(const marker of ['Identity directory integration and group/privilege change monitoring','Directory / connector','Privileged group members','Changes since previous snapshot','Microsoft Entra ID','AWS IAM','Identity snapshot evidence','CG-014']) assert.ok(app.includes(marker),marker);
  for(const marker of ['identity.directory_snapshot','identity_connector_must_be_read_only','remote_identity_connector_requires_credential_reference','CG-IDENT-PRIVADD-007','CG-IDENT-PRIVGRANT-008','write_access_used:false']) assert.ok(domain.includes(marker),marker);
  for(const marker of ['Get-LocalUser','Get-LocalGroupMember','S-1-5-32-544','adsisearcher','identity.directory_snapshot','No upload performed']) assert.ok(exporter.includes(marker),marker);
  for(const forbidden of ['Invoke-WebRequest','Invoke-RestMethod','Set-','Remove-','Add-LocalGroupMember','New-LocalUser','Disable-','Enable-']) assert.ok(!exporter.includes(forbidden),forbidden);
});

test('identity view shows identity threat findings and the account posture exporter is read only',()=>{
  const app=read('app.js'),lib=fs.readFileSync(new URL('../lib/identity-threats.js',import.meta.url),'utf8'),exporter=fs.readFileSync(new URL('../scripts/Export-AccountPosture.ps1',import.meta.url),'utf8');assert.match(app,/\/api\/identity-threats/);
  for(const marker of ['Identity threat detection','Password spraying','Impossible travel','Risky OAuth consent','Unauthorized IdP change','Account without MFA','Stale account','CG-015']) assert.ok(app.includes(marker),marker);
  for(const marker of ['password-spraying','brute-force-then-success','impossible-travel','risky-oauth-consent','idp-change-unauthorized','mfa-not-registered','stale-account','CG-IDENT-SPRAY-009']) assert.ok(lib.includes(marker),marker);
  for(const marker of ['Get-LocalUser','LastLogon','PasswordLastSet','4625','identity.account_posture','No upload performed']) assert.ok(exporter.includes(marker),marker);
  for(const forbidden of ['Invoke-WebRequest','Invoke-RestMethod','Set-','Remove-','Disable-','Enable-']) assert.ok(!exporter.includes(forbidden),forbidden);
});

test('no evidence schema field name is one that the secret redactor would erase',()=>{
  const domain=fs.readFileSync(new URL('../lib/domain.js',import.meta.url),'utf8'),keys=new Set([...domain.matchAll(/object\([a-zA-Z.]*,\[([^\]]*)\]/g)].flatMap(m=>[...m[1].matchAll(/'([a-z_]+)'/g)].map(k=>k[1])));
  const erased=[...keys].filter(k=>/password|passwd|secret|token|api.?key|authorization|cookie|community|private.?key/i.test(k)&&k!=='authorization_ref');
  assert.ok(keys.size>100,'schema keys found');assert.deepEqual(erased,[]);
});

test('settings view offers just-in-time privilege requests with approval, revocation and visible expiry',()=>{
  const app=read('app.js'),auth=fs.readFileSync(new URL('../lib/auth.js',import.meta.url),'utf8'),store=fs.readFileSync(new URL('../lib/store.js',import.meta.url),'utf8');assert.match(app,/\/api\/jit/);
  for(const marker of ['Just-in-time privileges','Request temporary privilege','Requested role','Action cap','Approve','Deny','Revoke','temporary until','CG-017']) assert.ok(app.includes(marker),marker);
  for(const marker of ['jit_self_approval_forbidden','jit_approver_must_be_standing_admin','jit_role_must_exceed_current_role','jit.requested','jit.used','exhausted','expired']) assert.ok(auth.includes(marker),marker);
  assert.match(store,/CREATE TABLE jit_grants/);assert.ok(app.includes("nav.filter(n=>state.user.role==='admin'||n[0]!=='audit')"),'settings reachable by every role for JIT requests');
});

test('events view shows normalised logs from every supported source family',()=>{
  const app=read('app.js'),norm=fs.readFileSync(new URL('../lib/log-normalizer.js',import.meta.url),'utf8'),conv=fs.readFileSync(new URL('../scripts/logs-to-telemetry.js',import.meta.url),'utf8');assert.match(app,/\/api\/normalized-logs/);assert.match(app,/state\.view==='events'\?await eventsView\(\)/);
  for(const marker of ['Normalised logs','Time / category','Source → destination','NetFlow/IPFIX','IDS/IPS','CG-018']) assert.ok(app.includes(marker),marker);
  for(const marker of ['syslog','journal','nfdump-csv','goflow-json','suricata-eve','bind-query','isc-dhcpd','openvpn','iptables','windows-firewall','pfsense-filterlog']) assert.ok(norm.includes(marker),marker);
  assert.match(conv,/No upload performed/);
});

test('network map view shows connection zones, Internet exposure, unusual DNS and lateral movement, and the connection exporter is read only',()=>{
  const app=read('app.js'),exporter=fs.readFileSync(new URL('../scripts/Export-ConnectionEvidence.ps1',import.meta.url),'utf8');assert.match(app,/\/api\/network-analysis/);
  for(const marker of ['Connections, exposure, DNS and lateral movement','Lateral-movement indicators','Internet exposure','Unusual DNS','Top connections','CG-019']) assert.ok(app.includes(marker),marker);
  for(const marker of ['Get-NetTCPConnection','Get-DnsClientCache','goflow-json','suricata-eve','No upload performed']) assert.ok(exporter.includes(marker),marker);
  for(const forbidden of ['Invoke-WebRequest','Test-Connection','Test-NetConnection','Set-','Remove-','Stop-']) assert.ok(!exporter.includes(forbidden),forbidden);
});

test('every browser script parses as valid JavaScript',async()=>{
  const {execFileSync}=await import('node:child_process'),{fileURLToPath}=await import('node:url');
  for(const file of fs.readdirSync(new URL('../public/',import.meta.url)).filter(name=>name.endsWith('.js')))assert.doesNotThrow(()=>execFileSync(process.execPath,['--check',fileURLToPath(new URL('../public/'+file,import.meta.url))],{stdio:'pipe'}),file);
});

test('policies view shows the firewall rule analyzer and the Windows rule exporter is read only',()=>{
  const app=read('app.js'),exporter=fs.readFileSync(new URL('../scripts/Export-FirewallRules.ps1',import.meta.url),'utf8');assert.match(app,/\/api\/firewall-rules/);
  for(const marker of ['Firewall rule analyzer','Shadowed by an earlier rule','Allow overridden by block','Any-any allow','Admin port open to any','Expired exception','Change since previous ruleset','unreadable without elevation','CG-020']) assert.ok(app.includes(marker),marker);
  for(const marker of ['Get-NetFirewallRule','Get-NetFirewallPortFilter','Get-NetFirewallAddressFilter','deny-overrides','filters_readable','No upload performed']) assert.ok(exporter.includes(marker),marker);
  for(const forbidden of ['Set-NetFirewall','New-NetFirewall','Remove-NetFirewall','Enable-NetFirewall','Disable-NetFirewall','Invoke-WebRequest']) assert.ok(!exporter.includes(forbidden),forbidden);
});

test('network map view shows device versions, DNS, VPN and management monitoring and both collectors keep secrets out',()=>{
  const app=read('app.js'),conv=fs.readFileSync(new URL('../scripts/convert-cisco-config.js',import.meta.url),'utf8'),host=fs.readFileSync(new URL('../scripts/Export-HostNetworkConfig.ps1',import.meta.url),'utf8');assert.match(app,/\/api\/device-configs/);
  for(const marker of ['Network device versions, DNS, VPN and management','Insecure management protocol','Management exposed','Vulnerable firmware','DNS changed','Firmware downgraded','CG-021']) assert.ok(app.includes(marker),marker);
  assert.match(conv,/Secrets were not copied/);for(const marker of ['Get-DnsClientServerAddress','Get-VpnConnection','fDenyTSConnections','WinRM','network.device_config','No upload performed']) assert.ok(host.includes(marker),marker);
  for(const forbidden of ['Set-','Remove-','Enable-','Disable-','Invoke-WebRequest']) assert.ok(!host.includes(forbidden),forbidden);
});

test('data sources view shows security control integrations for DNS security, WAF, IDS/IPS, NAC, NDR and ZTNA',()=>{
  const app=read('app.js');assert.match(app,/\/api\/security-integrations/);
  for(const marker of ['Security control integrations by environment','DNS security','Receiving, not declared','Not configured','Actually received','CG-023']) assert.ok(app.includes(marker),marker);
});

test('data sources view shows device capability negotiation with the reason for every unavailable capability',()=>{
  const app=read('app.js');assert.match(app,/\/api\/device-capabilities/);
  for(const marker of ['Read: telemetry only','Write: approved response jobs only','Response Connector (write only)']) assert.ok(app.includes(marker),marker);
  for(const marker of ['Device capability negotiation','Port shutdown','licence expired','version too old','scripts/Probe-LocalCapabilities.ps1','CG-044']) assert.ok(app.includes(marker),marker);
});

test('network map shows controller topology with device health and no guessed links',()=>{
  const app=read('app.js');assert.match(app,/\/api\/network-topology/);
  for(const marker of ['Controller topology and device health','topology-map','links down','scripts/cisco-connector.js catalyst-topology','scripts/huawei-connector.js vrp-lldp','Huawei iMaster NCE-Campus','CG-041','CG-042']) assert.ok(app.includes(marker),marker);
});

test('case view reconstructs the incident with proven timeline and graph separate from the attack-path hypothesis',()=>{
  const app=read('app.js');assert.match(app,/\/reconstruction/);
  assert.doesNotMatch(app,/join\('، '\)/,'list separators must follow the interface language: join(tr(\'، \',\', \'))');
  for(const marker of ['Incident reconstruction','Proven by evidence','Evidence graph','Analytic hypothesis','Competing hypothesis','not proof','CG-040']) assert.ok(app.includes(marker),marker);
});

test('AI analyst shows typed catalog proposals, their human decision state and rejected raw-command attempts',()=>{
  const app=read('app.js');assert.match(app,/\/api\/ai-action-proposals/);
  for(const marker of ['AI action proposals','Propose to a human','Rejected AI attempts','Promote to request','CG-039']) assert.ok(app.includes(marker),marker);
});

test('vulnerabilities view measures detection during tests and lists detection gaps',()=>{
  const app=read('app.js');assert.match(app,/\/api\/detection-coverage/);
  for(const marker of ['Detection measurement and gaps','Detection rate','Rule gap','Visibility gap','Settling','CG-027']) assert.ok(app.includes(marker),marker);
});

test('vulnerabilities view shows the non-bypassable critical production validation safety floor',()=>{
  const app=read('app.js'),domain=fs.readFileSync(new URL('../lib/domain.js',import.meta.url),'utf8'),tiers=fs.readFileSync(new URL('../lib/validation-tiers.js',import.meta.url),'utf8');assert.match(app,/\/api\/critical-production-protection/);
  for(const marker of ['Critical production asset protection','Administrator bypass','Broad network targets','CG-028']) assert.ok(app.includes(marker),marker);
  for(const marker of ['critical_production_requires_explicit_asset_targets','critical_production_rate_limit_exceeded','criticalProductionFloor']) assert.ok(domain.includes(marker)||tiers.includes(marker),marker);
  assert.match(tiers,/administrator_bypass:\s*false/);assert.match(tiers,/max_rate_per_minute:\s*6/);
});

test('vulnerabilities view shows the three validation tiers, their enforced rules and out-of-plan runs',()=>{
  const app=read('app.js');assert.match(app,/\/api\/validation-program/);
  for(const marker of ['Validation tiers','Passive','Low-impact authorized validation','Adversary emulation (lab only)','Out of plan','Within plan','CG-026']) assert.ok(app.includes(marker),marker);
  const script=fs.readFileSync(new URL('../scripts/Invoke-LowImpactValidation.ps1',import.meta.url),'utf8');
  for(const marker of ['validation.test_run','registry-policy-check','credentialed-config-check','No upload performed']) assert.ok(script.includes(marker),marker);
  for(const forbidden of ['Invoke-WebRequest','Set-ItemProperty','New-ItemProperty','Remove-Item','Start-Process','Invoke-Command']) assert.ok(!script.includes(forbidden),`low-impact script must stay read-only and local: ${forbidden}`);
});

test('vulnerabilities view ranks risk with visible factors, evidence and the CVSS-only rank for comparison',()=>{
  const app=read('app.js');assert.match(app,/\/api\/vulnerability-risk/);
  for(const marker of ['Vulnerability risk ranking','CVSS-only rank','Why','Missing inputs','How the score is built','CG-025']) assert.ok(app.includes(marker),marker);
});

test('vulnerabilities view shows authorized assessment scopes, feed freshness, KEV/EPSS/CVSS enrichment and exposure evidence',()=>{
  const app=read('app.js');assert.match(app,/\/api\/vulnerability-assessments/);
  for(const marker of ['Authorized vulnerability assessment','Intelligence feeds','CISA KEV','EPSS','Attack vector','Exposure','Outside authorized scope','Not assessed in window','needs user interaction','remotely reachable without interaction','CG-024']) assert.ok(app.includes(marker),marker);
});

test('network map view renders a bounded visibility-gap registry without guessed topology',()=>{
  const app=read('app.js'),domain=fs.readFileSync(new URL('../lib/domain.js',import.meta.url),'utf8');assert.match(app,/\/api\/visibility-gaps/);
  for(const marker of ['Visibility reason','Last seen','Recommendation','no guessed network links']) assert.ok(app.includes(marker),marker);
  for(const marker of ['no-agent','no-span','no-logs','no-authorization','outage']) assert.ok(domain.includes(marker),marker);
});

test('asset detail renders ownership, business context, site, sensitivity, maintenance and criticality evidence',()=>{
  const app=read('app.js');
  for(const marker of ['Owner','Business / operational service','Site','Data sensitivity','Maintenance windows','Service criticality','Context evidence']) assert.ok(app.includes(marker),marker);
});

test('asset detail renders lifecycle versions, support dates, extended support and the owned upgrade or replacement plan',()=>{
  const app=read('app.js'),domain=fs.readFileSync(new URL('../lib/domain.js',import.meta.url),'utf8');
  for(const marker of ['Product / version','OS lifecycle version','Vendor support status','Standard support end','Security updates end','Extended support','Upgrade / replacement plan','Lifecycle evidence']) assert.ok(app.includes(marker),marker);
  for(const marker of ['asset.lifecycle','extended_support_enrollment_requires_availability','lifecycle_plan_action']) assert.ok(domain.includes(marker),marker);
});

test('browser markup respects the style-src CSP and uses pattern attributes that compile under the v flag',()=>{
  // An inline style="" attribute is blocked by the page CSP (style-src 'self'); the evidence-readiness bar never filled because of one.
  for(const name of ['app.js','dashboard.js','index.html']) assert.doesNotMatch(read(name),/\sstyle="/,`${name} must not use inline style attributes`);
  // Browsers compile pattern="" with the v flag, where a bare "-" inside a class is invalid and the check is silently dropped.
  const app=read('app.js'),patterns=[...app.matchAll(/pattern="([^"]*)"/g)].map(m=>m[1].replaceAll(String.fromCharCode(92,92),String.fromCharCode(92)));
  assert.ok(patterns.length>=2);
  for(const p of patterns){const re=new RegExp(`^(?:${p})$`,'v');if(p.includes('{6}')){assert.equal(re.test('123456'),true,p);assert.equal(re.test('qa-admin'),false,p);}else{assert.equal(re.test('qa-admin'),true,p);assert.equal(re.test('bad name'),false,p);}}
});

test('every server description has an Arabic version and the interface shows it in the interface language',()=>{
  for(const file of ['../lib/domain.js','../lib/auth.js']){const src=fs.readFileSync(new URL(file,import.meta.url),'utf8');
    for(const m of src.matchAll(/claim:'((?:[^'\\]|\\.)*)'(,claim_ar:'((?:[^'\\]|\\.)*)')?/g)){if(m[1]==='not-independently-verified')continue;assert.ok(m[3]&&/[؀-ۿ]/.test(m[3]),`missing Arabic for claim: ${m[1].slice(0,60)}`);}}
  for(const name of ['app.js','dashboard.js'])assert.doesNotMatch(read(name),/\$\{h\([a-zA-Z]+\.claim\)\}/,`${name} shows a server claim without the Arabic version`);
});

test('cloud view shows AWS coverage per account and service with every gap and active finding',()=>{
  const app=read('app.js');assert.match(app,/\/api\/cloud-posture/);assert.ok(app.includes("state.view==='cloud'?await cloudView()"));
  for(const marker of ['Google Cloud','scripts/gcp-connector.js','Viewer role lacks the permission','CG-048','provider=gcp','Azure','scripts/azure-connector.js','Reader role lacks the permission','CG-047','provider=azure','Coverage per account and service','Visibility gaps','Active findings','Role refused','Read-only role lacks the permission','Security Hub CSPM','VPC Flow Logs','scripts/aws-connector.js','CG-046',"'cloud-audit'"]) assert.ok(app.includes(marker),marker);
  assert.doesNotMatch(app,/cloud:\{status:'not-configured'/);
});

test('cloud view reviews temporary least-privilege access with the reason for every violation (CG-049)',()=>{
  const app=read('app.js');assert.match(app,/\/api\/cloud-access/);
  for(const marker of ['Temporary least-privilege cloud access','root access keys exist','standing administrator','write across a whole organisation','session longer than one hour','PIM eligible (not active)','Short-lived impersonation','scripts/cloud-access-review.js','CG-049']) assert.ok(app.includes(marker),marker);
});

test('cloud view unifies inventory, alerts, policies, access, regional gaps and charges across providers (CG-050)',()=>{
  const app=read('app.js');assert.match(app,/\/api\/cloud-unified/);
  for(const marker of ['Unified cloud inventory','Resources by category','Regions with resources but no log coverage','Charges of the services read','Partly charged','No resource inventory','CG-050']) assert.ok(app.includes(marker),marker);
});

test('cloud view plans the NSG to VNet flow log migration with days left and an action per NSG (CG-051)',()=>{
  const app=read('app.js');assert.match(app,/\/api\/nsg-flow-migration/);
  for(const marker of ['NSG to VNet flow log migration','Migrate: enable a VNet flow log','Covered: disable the NSG flow log to avoid paying twice','NIC-only: enable a VNet flow log on its network','days to','CG-051']) assert.ok(app.includes(marker),marker);
});

test('login offers SSO with clear refusal reasons, settings manage SSO and per-user tenant/site/area scope, and site-limited users get a scoped workspace (CG-052)',()=>{
  const app=read('app.js');for(const p of ['/api/sso/status','/api/sso/config','/api/user-scopes','/api/scoped-overview']) assert.ok(app.includes(p),p);
  for(const marker of ['Sign in with SSO','The identity provider did not prove multi-factor authentication.','None of your groups is mapped to a CyberGuard role.','OIDC single sign-on and tenant/site scope','Tenant, site and area scope per user','Overview of your sites only.','This view aggregates every site; your access is limited to specific sites.','CG-052']) assert.ok(app.includes(marker),marker);
  assert.ok(app.includes("state.user.scope?.restricted"),'site-limited users get the scoped workspace');
});

test('settings explain how CyberGuard is reached remotely and whether devices must prove compliance (CG-053)',()=>{
  const app=read('app.js'),html=read('index.html');assert.match(app,/\/api\/remote-access/);assert.match(html,/manifest\.webmanifest/);
  for(const marker of ['Remote access and devices','Through a Zero Trust gateway','Over VPN with TLS','Device posture rule','Device certificates (mTLS)','Install app','CG-053']) assert.ok(app.includes(marker),marker);
});

test('settings manage connector secrets as write-only metadata with rotation status and explain separation of duties (CG-055)',()=>{
  const app=read('app.js');assert.match(app,/\/api\/secrets/);
  for(const marker of ['Connector secret store and separation of duties','Value (never shown after saving)','Rotation overdue','Delegate to source','approval by an independent administrator','CG-055']) assert.ok(app.includes(marker),marker);
  assert.ok(app.includes('type="password" required autocomplete="new-password"'),'the value field is a password input');
});
test('threats show measured detection and response quality and alerts take an analyst disposition (CG-058)',()=>{
  const app=read('app.js');assert.match(app,/\/api\/quality-metrics/);assert.match(app,/\/disposition`/);
  for(const marker of ['Detection and response quality','False positive','Benign true positive','Rule coverage','Device coverage','Response action failures','not measured','CG-058']) assert.ok(app.includes(marker),marker);
});
test('settings show the tenant isolation model, resource usage against limits and retention (CG-059)',()=>{
  const app=read('app.js');assert.match(app,/\/api\/tenant-policy/);
  for(const marker of ['Tenant isolation, limits and retention','Daily event limit','Activity retention (days)','Storage limit (MB)','Apply retention now','CG-059']) assert.ok(app.includes(marker),marker);
});
test('response shows outage reconciliation: waiting jobs, expired jobs, verified rollbacks and delivery backlog (CG-060)',()=>{
  const app=read('app.js');assert.match(app,/\/api\/reconciliation/);
  for(const marker of ['Outage operation and change reconciliation','Awaiting connector','Expired before execution','Rollbacks verified','Sources with backlog','New request and approval against current state','CG-060']) assert.ok(app.includes(marker),marker);
});
test('settings show rollout stages with measured gates and second-administrator approval (CG-062)',()=>{
  const app=read('app.js');assert.match(app,/\/api\/rollout/);
  for(const marker of ['Rollout stages: lab, pilot, expansion','Isolated lab with test data','Limited authorized pilot','Expansion on measured results','Gate for the next stage','Approve (another administrator)','CG-062']) assert.ok(app.includes(marker),marker);
});
test('achievements state whether the final development prompt may be generated and what blocks it (CG-063)',()=>{
  const app=read('app.js');for(const marker of ['data-development-prompt','The final development prompt is not written yet','node scripts/development-prompt.js --write','CG-063']) assert.ok(app.includes(marker),marker);
});
test('incidents show the documented incident study library with stage visibility here, rules, response and prevention (CG-064)',()=>{
  const app=read('app.js');assert.match(app,/\/api\/incident-studies/);
  for(const marker of ['Documented incident study library','Visible here','Blind here','Evidence and visibility','Prevention','rel="noopener noreferrer"','CG-064']) assert.ok(app.includes(marker),marker);
});
test('threats manage detection hypotheses from published evidence with manual testing and independent approval (CG-065)',()=>{
  const app=read('app.js');assert.match(app,/\/api\/hypotheses/);
  for(const marker of ['Detection hypotheses from published evidence','Manually tested','I reviewed the hypothesis and its results manually','Save as draft','Run test','CG-065']) assert.ok(app.includes(marker),marker);
});
test('threats show signed rule versions with rollback and signed update packs from trusted publishers (CG-066)',()=>{
  const app=read('app.js');for(const marker of ['/api/rule-keys','/api/rule-packs/export','/api/rule-packs/import','Rule signing, versions and update packs','Running version','Trust publisher (recent MFA required)','Import as drafts (recent MFA required)','CG-066']) assert.ok(app.includes(marker),marker);
  assert.match(app,/Roll back to v\$\{v\.version\}/);
});
test('threats show Detection-as-Code quality gates environment tuning false positives and signed rollback (CG-111)',()=>{const app=read('app.js'),hypotheses=fs.readFileSync(new URL('../lib/hypotheses.js',import.meta.url),'utf8'),server=fs.readFileSync(new URL('../server.js',import.meta.url),'utf8'),store=fs.readFileSync(new URL('../lib/store.js',import.meta.url),'utf8');for(const marker of ['Detection-as-Code','CG-111','Tuning environment','False-positive budget','Environment exclusion','Unit / quality test','False positives'])assert.ok(app.includes(marker),marker);for(const marker of ['validateEnvironmentTuning','false_positive_budget_percent','quality_gate','false_positive_analysis','environment_tuning'])assert.ok(hypotheses.includes(marker),marker);for(const marker of ['unit_and_quality_test:true','environment_tuning:true','false_positive_analysis:true','safe_update:true','signed_rollback:true'])assert.ok(server.includes(marker),marker);assert.match(store,/ALTER TABLE detection_hypotheses ADD COLUMN environment_tuning/);});
test('threats show indicator source, dates, confidence, expiry, redistribution rights and no automatic block (CG-112)',()=>{const app=read('app.js'),intel=fs.readFileSync(new URL('../lib/threat-intelligence.js',import.meta.url),'utf8'),server=fs.readFileSync(new URL('../server.js',import.meta.url),'utf8');for(const marker of ['Threat intelligence quality','CG-112','Source / date','Confidence','Expiry','Redistribution rights','Automatic blocking is not allowed','/api/threat-intelligence/export'])assert.ok(app.includes(marker),marker);for(const marker of ['source_ref','published_at','expires_at','confidence','redistribution_rights','auto_block_allowed:false','action_created:false'])assert.ok(intel.includes(marker),marker);assert.ok(server.includes("p==='/api/threat-intelligence/check'"));});
test('threats correlate endpoint identity network and cloud while preserving important alerts (CG-113)',()=>{const app=read('app.js'),server=fs.readFileSync(new URL('../server.js',import.meta.url),'utf8');for(const marker of ['data-multi-signal-correlation','Multi-signal correlation','ارتباط الإشارات المتعددة','important_alerts_preserved','No alert suppressed','لم يُسكت أي تنبيه'])assert.ok(app.includes(marker),marker);assert.ok(server.includes("p==='/api/multi-signal-correlation'"));});
test('alert details show the best fix for the environment with non-applicable options, verification and uncertainty (CG-067)',()=>{
  const app=read('app.js');for(const marker of ['/remediation`','data-remediation','Best way to fix','Not applicable here','Verify the fix','Low confidence','CG-067']) assert.ok(app.includes(marker),marker);
});
test('vulnerabilities show the external attack surface of authorized assets with not-probed targets (CG-072)',()=>{
  const app=read('app.js');assert.match(app,/\/api\/attack-surface/);
  for(const marker of ['External attack surface of authorized assets','Not probed (outside authorization)','Ownership verified by DNS','node scripts/attack-surface.js scan','CG-072']) assert.ok(app.includes(marker),marker);
});
test('vulnerabilities show prevention governance with owners, due dates, time-boxed exceptions and quality measures (CG-074)',()=>{
  const app=read('app.js');for(const marker of ['/api/vulnerability-governance','/api/vulnerability-exceptions','Prevention priority governance and quality','SLA compliance','Time-boxed exception','Input completeness','Approve exception (recent MFA required)','CG-074']) assert.ok(app.includes(marker),marker);
});
test('threats show suspicious file triage without execution with YARA, signature, reputation and quarantine (CG-092)',()=>{
  const app=read('app.js');assert.match(app,/\/api\/file-triage/);
  for(const marker of ['Suspicious file triage without execution','YARA rules','Known-bad hash','Not available on this system','node scripts/file-triage.js scan','CG-092']) assert.ok(app.includes(marker),marker);
});
test('threats show isolated lab detonation as not enabled until a sandbox is registered, with independent approval (CG-093)',()=>{
  const app=read('app.js');assert.match(app,/\/api\/detonations/);
  for(const marker of ['Isolated lab detonation','Not enabled','No sandbox registered; detonation is not enabled.','Awaiting another administrator','Isolation check stale','CG-093']) assert.ok(app.includes(marker),marker);
});
test('sources show Linux security coverage with eBPF reasons, sudo and persistence changes (CG-094)',()=>{
  const app=read('app.js');assert.match(app,/\/api\/linux-security/);
  for(const marker of ['Linux security: auditd, journald, eBPF, Falco, sudo and persistence','First snapshot (baseline)','Persistence changes','sudo bash scripts/agent/linux-security.sh','CG-094']) assert.ok(app.includes(marker),marker);
});
test('sources show macOS, mobile and BYOD coverage with platform visibility limits and privacy (CG-095)',()=>{
  const app=read('app.js');assert.match(app,/\/api\/mobile-coverage/);
  for(const marker of ['macOS, mobile and BYOD coverage','What management sees','Not visible','Jailbroken','node scripts/mdm-to-telemetry.js','CG-095']) assert.ok(app.includes(marker),marker);
});
test('the network map shows posture by area with not-collected and not-readable states (CG-096)',()=>{
  const app=read('app.js');assert.match(app,/\/api\/network-posture/);
  for(const marker of ['Network posture by area','Not collected','Not readable','Not in configuration','node scripts/network-posture.js','CG-096']) assert.ok(app.includes(marker),marker);
});
test('firewall review separates traffic classes and computes the impact of a change before applying it (CG-097)',()=>{
  const app=read('app.js');for(const marker of ['/api/firewall-rules/what-if','Firewall review: impact before change','Compute impact without applying','Partial overlap, different action','East-west fully open','Unfiltered egress','Flows opened','CG-097']) assert.ok(app.includes(marker),marker);
});
test('the network map shows NAC and Zero Trust posture per site against observed authentications (CG-098)',()=>{
  const app=read('app.js');assert.match(app,/\/api\/nac-posture/);
  for(const marker of ['Zero Trust and NAC: device and user authenticity, new-device policy','Observed in NAC logs over 30 days','MAC-based logins','Sites without a NAC policy','CG-098']) assert.ok(app.includes(marker),marker);
});
test('threats show cross-source network correlation with confirming sources and encryption limits (CG-099)',()=>{
  const app=read('app.js');assert.match(app,/\/api\/network-correlation/);
  for(const marker of ['Network threat correlation across sources','Confirming sources','Algorithm-like domain','TLS without server name','No correlated threats in the last 24 hours.','CG-099']) assert.ok(app.includes(marker),marker);
});
test('discovery shows OT/ICS safety mode with passive-first, scan exclusions, safety approvals and NIST SP 800-82 guidance (CG-100)',()=>{
  const app=read('app.js');assert.match(app,/\/api\/ot-safety/);
  for(const marker of ['OT/ICS safety mode','Passive first','Addresses excluded from any active scan','Actions awaiting safety approval','Safety system','CG-100']) assert.ok(app.includes(marker),marker);
});
test('asset details show the verified IP-MAC-port-VLAN-user path before isolation (CG-101)',()=>{
  const app=read('app.js');assert.match(app,/\/network-path`/);
  for(const marker of ['Path verification before isolation','Safe to isolate','Not safe to isolate','Blocks isolation','MAC → switch port','CG-101']) assert.ok(app.includes(marker),marker);
});
test('the network map shows management plane protection with session violations and insecure protocols (CG-102)',()=>{
  const app=read('app.js');assert.match(app,/\/api\/management-plane/);
  for(const marker of ['Management plane protection','Within the approved procedure','Not covered by a policy','Insecure management protocols in configurations','CG-102']) assert.ok(app.includes(marker),marker);
});
test('events show the OCSF normalization layer with per-format missing fields and meaning lost (CG-103)',()=>{
  const app=read('app.js');assert.match(app,/\/api\/ocsf\/export/);
  for(const marker of ['OCSF normalization layer','Missing fields','Records with meaning lost','Download OCSF events (JSON)','CG-103']) assert.ok(app.includes(marker),marker);
});
test('cloud shows detection coverage per provider and domain with control-plane-only storage (CG-104)',()=>{
  const app=read('app.js');assert.match(app,/\/api\/cloud-detection-coverage/);
  for(const marker of ['Cloud detection coverage','Control plane only','Visible, no detection','Blind','CG-104']) assert.ok(app.includes(marker),marker);
});
test('cloud shows Kubernetes and container security with per-cluster source coverage (CG-105)',()=>{
  const app=read('app.js');assert.match(app,/\/api\/kubernetes-security/);
  for(const marker of ['Kubernetes and container security','Audit log','Image scans','node scripts/k8s-to-telemetry.js','CG-105']) assert.ok(app.includes(marker),marker);
});
test('vulnerabilities show the software supply chain per project: SBOM, CI/CD review and artifact verification (CG-106)',()=>{
  const app=read('app.js');assert.match(app,/\/api\/supply-chain/);
  for(const marker of ['Software supply chain','Affected dependencies','CI/CD review','Published artifacts','Failed verification','CG-106']) assert.ok(app.includes(marker),marker);
});
test('vulnerabilities show API and web security from WAF events and authorized URL checks (CG-107)',()=>{
  const app=read('app.js');assert.match(app,/\/api\/web-security/);
  for(const marker of ['API and web security','Rate limit','events in 7 days','node scripts/web-check.js scan','CG-107']) assert.ok(app.includes(marker),marker);
});
test('identity shows email security: domain posture, analysed messages and forwarding rules (CG-108)',()=>{
  const app=read('app.js');assert.match(app,/\/api\/email-security/);
  for(const marker of ['Email security and phishing','No analysed messages.','Mail forwarding rules','node scripts/email-security.js domain','CG-108']) assert.ok(app.includes(marker),marker);
});

test('cloud shows data security posture and unusual egress without content inspection (CG-109)',()=>{
  const app=read('app.js');assert.match(app,/\/api\/data-security/);
  for(const marker of ['Data security posture and DLP','No data stores declared.','Approved for content inspection','Unusual egress','CG-109']) assert.ok(app.includes(marker),marker);
});

test('threats shows the ATT&CK and D3FEND mapping with live status and a Navigator layer download (CG-110)',()=>{
  const app=read('app.js');assert.match(app,/\/api\/attack-mapping/);assert.match(app,/navigator-layer/);
  for(const marker of ['ATT&CK and D3FEND mapping','Download ATT&CK Navigator layer','Techniques with sensor data','No sensor data','Success test','CG-110']) assert.ok(app.includes(marker),marker);
});

test('incidents show the evidence vault with integrity of evidence, events and the audit chain (CG-114)',()=>{
  const app=read('app.js');assert.match(app,/\/api\/evidence-integrity/);assert.match(app,/evidence-verify/);
  for(const marker of ['Evidence vault and chain of custody','Events hash-checked','Custody records','Every access to evidence content requires a purpose','CG-114']) assert.ok(app.includes(marker),marker);
});

test('vulnerabilities show the detection validation lab with expected and observed alerts per scenario (CG-115)',()=>{
  const app=read('app.js');assert.match(app,/\/api\/validation-lab/);assert.match(app,/lab-run/);
  for(const marker of ['Detection validation lab','Run all scenarios','Expected','Observed','Replays of stored events','CG-115']) assert.ok(app.includes(marker),marker);
});

test('events show the hunt workbench with time queries, saved hunts, notes and reports (CG-116)',()=>{
  const app=read('app.js');assert.match(app,/\/api\/hunts\/run/);assert.match(app,/hunt-report/);
  for(const marker of ['Hunt workbench','Run hunt','Save hunt','Saved hunts','No results in this window.','CG-116']) assert.ok(app.includes(marker),marker);
});

test('response shows a read-only preflight across IP, MAC, hostname and cloud id with blocking checks (CG-117)',()=>{
  const app=read('app.js');assert.match(app,/\/api\/response-preflight/);
  for(const marker of ['Response preflight','Run preflight','Blocking checks','Ready for the governed preview','No action (target and impact only)','CG-117']) assert.ok(app.includes(marker),marker);
});

test('response shows control outcomes: independent verification, duration in force and failed rollbacks (CG-118)',()=>{
  const app=read('app.js');assert.match(app,/\/api\/control-outcomes/);
  for(const marker of ['Control outcome verification','Independently verified','Connector-reported only','Rollback failed','still in force','CG-118']) assert.ok(app.includes(marker),marker);
});

test('response shows the four safety tiers, actions awaiting confirmation and change windows (CG-119)',()=>{
  const app=read('app.js');assert.match(app,/\/api\/safety-tiers/);assert.match(app,/\/api\/change-windows/);assert.match(app,/\/confirm/);
  for(const marker of ['Response safety tiers','Read-only','Low-impact response','Sensitive change','Destructive action','Type the target name','Add change window','CG-119']) assert.ok(app.includes(marker),marker);
});

test('response shows cross-provider playbooks with the provider choice per step and runs (CG-120)',()=>{
  const app=read('app.js');assert.match(app,/\/api\/orchestrations/);assert.match(app,/\/api\/orchestrations\/plan/);
  for(const marker of ['Cross-provider playbooks','Show provider choice','Chosen provider','Rolled back after failure','A required step has no available provider','CG-120']) assert.ok(app.includes(marker),marker);
});

test('the AI analyst shows the prompt-injection defense with refusals and a scan form (CG-121)',()=>{
  const app=read('app.js');assert.match(app,/\/api\/ai-guard/);assert.match(app,/\/api\/ai-guard\/scan/);
  for(const marker of ['Prompt-injection defense','Evidence with AI instructions','Refused proposals','Fixed system policy SHA-256','treated as untrusted data','CG-121']) assert.ok(app.includes(marker),marker);
});

test('AI explanations show dated cited snapshots, uncertainty per claim and stored answers (CG-122)',()=>{
  const app=read('app.js');assert.match(app,/\/api\/ai-answers/);assert.match(app,/groundingHtml\(a\)/);
  for(const marker of ['Dated sources and uncertainty','Cited snapshots','Stored analyst answers','values hidden','CG-122']) assert.ok(app.includes(marker),marker);
});

test('viewers can open every page: panels backed by admin or analyst APIs are skipped, not fatal',()=>{
  const app=read('app.js');assert.match(app,/const optionalApi=p=>canWrite\(\)\?api\(p\):Promise\.resolve\(null\)/);
  const restricted=/[\[,]api\('\/api\/(ot-safety|hypotheses|threat-intelligence|file-triage|detonations|reconciliation|ocsf\/export|evidence|evidence-integrity|validation-lab|hunts|control-outcomes|safety-tiers|orchestrations|ai-guard)['?]/;
  assert.doesNotMatch(app,restricted,'a view loads an admin/analyst-only API without optionalApi');
});

test('the AI analyst shows the evaluation suite, the daily cloud budget and estimated tokens (CG-123)',()=>{
  const app=read('app.js');assert.match(app,/optionalApi\('\/api\/ai-evaluation'\)/);assert.match(app,/\/api\/ai-evaluation\/run/);
  for(const marker of ['AI evaluation and guardrails','Run evaluation','Daily cloud budget','Estimated tokens today','Privilege escalation','CG-123']) assert.ok(app.includes(marker),marker);
});

test('policies show the NCA evidence mapping with applicability and an export, without a compliance claim (CG-124)',()=>{
  const app=read('app.js');assert.match(app,/\/api\/compliance\/nca/);assert.match(app,/\/api\/compliance\/nca\/export/);
  for(const marker of ['NCA controls evidence mapping','Organisational evidence required','Technical evidence available','Save entity profile','Export evidence pack','CG-124']) assert.ok(app.includes(marker),marker);
});

test('settings show managed SOC readiness with licence, residency and customer registration (CG-125)',()=>{
  const app=read('app.js');assert.match(app,/\/api\/msoc\/readiness/);assert.match(app,/\/api\/msoc\/customers/);assert.match(app,/msoc_not_ready/);
  for(const marker of ['Managed SOC service readiness','Service cannot be offered yet','Licence number','Inside the Kingdom','Register customer','CG-125']) assert.ok(app.includes(marker),marker);
});

test('settings show tenant isolation, the residency map, full export and two-person erasure (CG-126)',()=>{
  const app=read('app.js');assert.match(app,/\/api\/data-governance/);assert.match(app,/\/api\/data-governance\/export/);assert.match(app,/erasures\/\$\{/);
  for(const marker of ['Tenant isolation and data residency','Export all data','Re-enter the identifier','Legal hold','Inside tenant folder','CG-126']) assert.ok(app.includes(marker),marker);
});

test('incidents show the SOC workflow: on-call, escalations, tickets, closure policy, lessons and exercises (CG-127)',()=>{
  const app=read('app.js');assert.match(app,/optionalApi\('\/api\/soc'\)/);assert.match(app,/closure-review/);
  for(const marker of ['SOC workflow','Coverage gaps (7 days)','Case tickets','Request closure','Awaiting a second reviewer','Lessons learned','Tabletop exercises','CG-127']) assert.ok(app.includes(marker),marker);
});

test('settings show the platform self-defense posture and how to make a restore-tested backup (CG-128)',()=>{
  const app=read('app.js');assert.match(app,/\/api\/self-defense/);
  for(const marker of ['Platform self-defense','Administrator MFA','Code integrity and signature','Platform backup','platform-backup.js create','CG-128']) assert.ok(app.includes(marker),marker);
});

test('sources show the capacity and budget model from the measured profile (CG-129)',()=>{
  const app=read('app.js');assert.match(app,/optionalApi\('\/api\/capacity'/);
  for(const marker of ['Capacity and budget model','Days until storage limit','Planned rate (EPS)','Storage for retention','Enter prices to calculate','capacity-benchmark.js','CG-129']) assert.ok(app.includes(marker),marker);
});

test('reports show the research evidence register with saturation per topic (CG-130)',()=>{
  const app=read('app.js');assert.match(app,/optionalApi\('\/api\/research-register'\)/);
  for(const marker of ['Research evidence register','Review rounds','Stop research (saturated)','Verified in code','Deferred','CG-130']) assert.ok(app.includes(marker),marker);
});

test('the network map shows network change safety with required flows and before/after analysis (CG-131)',()=>{
  const app=read('app.js');assert.match(app,/optionalApi\('\/api\/change-safety'\)/);assert.match(app,/\/api\/change-safety\/analyse/);
  for(const marker of ['Network change safety','Required flows','Analyse a change before applying it','Cannot verify','Breaks','CG-131']) assert.ok(app.includes(marker),marker);
});

test('the network map shows intended versus observed state with per-difference review and a NetBox patch (CG-132)',()=>{
  const app=read('app.js');assert.match(app,/optionalApi\('\/api\/intended-state'\)/);assert.match(app,/\/api\/intended-state\/patch/);
  for(const marker of ['Intended versus observed state','Interface mismatch','VLAN mismatch','Update source of truth','Download reviewed NetBox patch','CG-132']) assert.ok(app.includes(marker),marker);
});

test('the network map shows the change impact graph with roles, declarations and per-action assessment (CG-133)',()=>{
  const app=read('app.js');assert.match(app,/optionalApi\('\/api\/impact-graph'\)/);assert.match(app,/\/api\/impact-graph\/assess/);assert.match(app,/change_impact_unknown_on_core_or_management/);
  for(const marker of ['Network change impact graph','Shared uplink','Management path','Declare role','Assess an action','Blocked: core or management impact unknown','CG-133']) assert.ok(app.includes(marker),marker);
});

test('the network map shows layer-2 security posture per device and signals with their confidence and benign causes (CG-134)',()=>{
  const app=read('app.js');assert.match(app,/optionalApi\('\/api\/l2-security'\)/);
  for(const marker of ['Layer-2 security posture','DHCP snooping','Dynamic ARP Inspection','IP Source Guard','Rogue DHCP','MAC move','ARP conflict','Single signal','Possible benign causes','CG-134']) assert.ok(app.includes(marker),marker);
});

test('the network map shows BGP routing security with ROV, prefix filters, ROA coverage, impact and the draft status of NIST SP 800-189 Rev. 1 (CG-135)',()=>{
  const app=read('app.js');assert.match(app,/optionalApi\('\/api\/routing-security'\)/);
  for(const marker of ['BGP routing security and RPKI','Route origin validation','Inbound filter','Outbound filter','Loose maxLength','Announcement changes since','status_ar','CG-135']) assert.ok(app.includes(marker),marker);
});

test('the network map shows wireless and guest network assurance with SSIDs, rogue APs and RF coverage limits (CG-136)',()=>{
  const app=read('app.js');assert.match(app,/optionalApi\('\/api\/wireless'\)/);
  for(const marker of ['Wireless and guest network assurance','Client isolation','Rogue access points','Broadcasting our SSID over the air only','Coverage limits','Sites without scanning','CG-136']) assert.ok(app.includes(marker),marker);
});

test('the network map shows the management-plane audit with the version baseline, compliance and regressions (CG-137)',()=>{
  const app=read('app.js');assert.match(app,/optionalApi\('\/api\/mgmt-plane'\)/);
  for(const marker of ['Infrastructure management-plane audit','Baseline','Compliance','Regressed since','Expected','Observed','CG-137']) assert.ok(app.includes(marker),marker);
});

test('the sources page shows the vendor adapter registry with function-level support and lab tests (CG-138)',()=>{
  const app=read('app.js');assert.match(app,/optionalApi\('\/api\/adapters'\)/);assert.match(app,/\/api\/adapters\/support/);
  for(const marker of ['Vendor adapter validation registry','Fixture-verified only','Lab-validated','Is this function supported?','Record a lab test','Undo verified','CG-138']) assert.ok(app.includes(marker),marker);
});

test('the threats page shows multi-signal attack cases with state, signals, missing visibility and response steps (CG-139)',()=>{
  const app=read('app.js');assert.match(app,/optionalApi\('\/api\/attack-cases'\)/);
  for(const marker of ['Multi-signal attack cases','Probable compromise — analyst must confirm','Missing visibility','Response steps','IIS logs','CG-139']) assert.ok(app.includes(marker),marker);
});

test('the network map shows the telecom / Salt Typhoon study with owned-device scope, findings and advisory CVEs (CG-140)',()=>{
  const app=read('app.js');assert.match(app,/optionalApi\('\/api\/telecom-hardening'\)/);
  for(const marker of ['Telecom / Salt Typhoon defensive study','Actor technique','Carrier device, authorized','CVEs exploited per AA25-239A','CG-140']) assert.ok(app.includes(marker),marker);
});

test('the remote page shows remote-access correlation with separate stages, peers and identity plus behaviour evidence (CG-141)',()=>{
  const app=read('app.js');assert.match(app,/optionalApi\('\/api\/remote-correlation'\)/);
  for(const marker of ['Remote-access session correlation','Behind a relay (peer hidden)','Suspected misuse — analyst must confirm','Identity and behaviour evidence','CG-141']) assert.ok(app.includes(marker),marker);
});

test('the identity page shows the identity-to-endpoint chain with proven and account-only links (CG-142)',()=>{
  const app=read('app.js');assert.match(app,/optionalApi\('\/api\/identity-chain'\)/);
  for(const marker of ['Identity-to-endpoint kill chain','Proven link','Account only — correlation, not cause','Steps before the sign-in (not its result)','CG-142']) assert.ok(app.includes(marker),marker);
});

test('the events page shows hypothesis-based hunting with required data, exclusions, retention and three outcomes (CG-143)',()=>{
  const app=read('app.js');assert.match(app,/optionalApi\('\/api\/hunt-hypotheses'\)/);assert.match(app,/\/api\/hunt-hypotheses\/\$\{b\.dataset\.id\}\/run/);
  for(const marker of ['Hypothesis-based threat hunting','Required data','Legitimate exclusions','Insufficient visibility','Not found with sufficient visibility','Retention too short','CG-143']) assert.ok(app.includes(marker),marker);
});

test('the events page shows post-patch investigations with per-item evidence, conclusions and closure (CG-144)',()=>{
  const app=read('app.js');assert.match(app,/optionalApi\('\/api\/post-patch'\)/);assert.match(app,/post_patch_investigation_open/);
  for(const marker of ['Past-compromise check after patching','Evidence in the window','Insufficient evidence','Closed with gaps','Close investigation','CG-144']) assert.ok(app.includes(marker),marker);
});

test('the threats page shows attack technique coverage by evidence with missing evidence and a detection test form (CG-145)',()=>{
  const app=read('app.js');assert.match(app,/optionalApi\('\/api\/coverage-evidence'\)/);assert.match(app,/\/api\/coverage-evidence\/navigator-layer/);
  for(const marker of ['Attack technique coverage by evidence','Covered by evidence','Posture rules only (not counted)','No passing detection test','Performance limits undocumented','Record a detection test','CG-145']) assert.ok(app.includes(marker),marker);
});

test('the identity page shows the Microsoft 365 baseline with deviations, policy versions, unassessed products and least privilege (CG-146)',()=>{
  const app=read('app.js');assert.ok(app.includes("optionalApi('/api/m365-baseline')"));
  for(const marker of ['Microsoft 365 baseline assessment (CISA SCuBA)','SHALL deviations','Products not assessed — no compliance is claimed','Policy version changed (reference change, not a regression)','Least privilege to run ScubaGear','No — write-capable','CG-146']) assert.ok(app.includes(marker),marker);
});

test('the identity page shows Google Workspace baselines compared with Microsoft 365 by area, with edition and log limits (CG-147)',()=>{
  const app=read('app.js');assert.ok(app.includes("optionalApi('/api/gws-baseline')"));
  for(const marker of ['Google Workspace baselines (CISA SCuBA) compared with Microsoft 365','Comparison by area','Features that depend on the licensed edition','Access needed to run ScubaGoggles','No read-only form','Feature not documented for this edition','CG-147']) assert.ok(app.includes(marker),marker);
});

test('the identity page shows AWS IAM Access Analyzer analyses with state, cost, regional scope and zone of trust (CG-148)',()=>{
  const app=read('app.js');assert.ok(app.includes("optionalApi('/api/access-analyzer')"));
  for(const marker of ['AWS IAM Access Analyzer: external, internal and unused access','Partially active','Not active','Regional scope','Unused access findings raise no alert','CG-148']) assert.ok(app.includes(marker),marker);
});

test('the identity page shows Entra workload identities with Conditional Access coverage, changes, sign-in deviations and product limits (CG-149)',()=>{
  const app=read('app.js');assert.ok(app.includes("optionalApi('/api/workload-identities')"));
  for(const marker of ['Entra workload identity security','Not coverable','Permission and credential changes','Sign-in deviations','Conditional Access limits for workload identities','CG-149']) assert.ok(app.includes(marker),marker);
});

test('the identity page shows phishing-resistant authentication posture by tier, enforcement, legacy protocols and app exceptions (CG-150)',()=>{
  const app=read('app.js');assert.ok(app.includes("optionalApi('/api/auth-strength')"));
  for(const marker of ['Phishing-resistant authentication posture','Administrators without a phishing-resistant method','Legacy protocols not blocked by an enabled policy','Successful legacy protocol sign-ins (bypass MFA)','Applications that cannot use phishing-resistant methods (declared exceptions)','CG-150']) assert.ok(app.includes(marker),marker);
});

test('the cloud page shows service-to-service zero trust with mTLS, authorization tier, credentials and certificate lifetime (CG-151)',()=>{
  const app=read('app.js');assert.ok(app.includes("optionalApi('/api/service-zero-trust')"));
  for(const marker of ['Service-to-service zero trust (NIST SP 800-207A)','Identity tier (service identities)','No service mesh observed — mesh checks not applicable','Service-to-service credentials','Workload certificates','CG-151']) assert.ok(app.includes(marker),marker);
});

test('the identity page shows permission reduction recommendations with decisions, a change workflow and a dry-run report (CG-152)',()=>{
  const app=read('app.js');assert.ok(app.includes("optionalApi('/api/permission-reduction')"));assert.ok(app.includes('/api/permission-reduction/dry-run'));
  for(const marker of ['Permission reduction recommendations','Download dry-run report','Request change','Record owner approval','Owner approved — awaiting change outside the platform','Removed and verified by a later import','CG-152']) assert.ok(app.includes(marker),marker);
});

test('the cloud page shows the attack path evidence graph separating validated external reachability from inferred paths (CG-153)',()=>{
  const app=read('app.js');assert.ok(app.includes("optionalApi('/api/cloud-attack-paths')"));
  for(const marker of ['Cloud attack path evidence graph','External reachability validated by an external observation','Inferred path (from configuration)','Comparison with Microsoft Defender for Cloud','CG-153']) assert.ok(app.includes(marker),marker);
});

test('the cloud page shows GCP attack exposure from Security Command Center without inventing scores (CG-154)',()=>{
  const app=read('app.js');assert.ok(app.includes("optionalApi('/api/gcp-attack-exposure')"));
  for(const marker of ['GCP attack exposure posture (Security Command Center)','Not available — no substitute score is computed','No score from SCC','active findings without an SCC score (left unscored, never zero)','CG-154']) assert.ok(app.includes(marker),marker);
});

test('the cloud page shows AWS account and Region completeness with Security Hub CSPM history limits (CG-155)',()=>{
  const app=read('app.js');assert.ok(app.includes("optionalApi('/api/aws-completeness')"));
  for(const marker of ['AWS multi-account and multi-Region completeness','enabled Regions with gaps','No findings before this date','Regions not enabled','CG-155']) assert.ok(app.includes(marker),marker);
});

test('the cloud page shows Azure JIT coverage, request log and least-privilege permissions (CG-156)',()=>{
  const app=read('app.js');assert.ok(app.includes("optionalApi('/api/azure-jit')"));
  for(const marker of ['Azure VM just-in-time access','VMs with a JIT policy','Access request log','No justification','Least-privilege permissions','CG-156']) assert.ok(app.includes(marker),marker);
});

test('the risk page shows AWS Backup Vault Lock mode, reversibility, cost risk and restore proof (CG-157)',()=>{
  const app=read('app.js');assert.ok(app.includes("optionalApi('/api/backup-vault-lock')"));
  for(const marker of ['Immutable backups (AWS Backup Vault Lock)','Restore proven','Restore not tested','Lock date','CG-157']) assert.ok(app.includes(marker),marker);
});

test('the cloud page shows the signed artifact integrity register and Kubernetes image admission (CG-158)',()=>{
  const app=read('app.js');assert.ok(app.includes("optionalApi('/api/artifact-integrity')"));
  for(const marker of ['Signed artifact integrity and admission','Kubernetes container image admission','Warn mode only — does not block','Referenced by tag, not digest','Unsigned (development build)','CG-158']) assert.ok(app.includes(marker),marker);
});

test('the identity page shows SaaS app-to-app access, consent policy, shadow IT and privacy-gated file sharing (CG-159)',()=>{
  const app=read('app.js');assert.ok(app.includes("optionalApi('/api/saas-app-access')"));
  for(const marker of ['SaaS app-to-app access and shadow IT','Users can consent to any app','Unreviewed app with high-risk scopes (shadow IT)','Blocked app still holds tokens','File sharing not counted: it requires an employee privacy policy reference.','file_sharing_requires_privacy_policy','CG-159']) assert.ok(app.includes(marker),marker);
});

test('the cloud page shows the collection cost and permissions preview and the no-deletion stop (CG-160)',()=>{
  const app=read('app.js');assert.ok(app.includes("optionalApi('/api/collection-preview'"));
  for(const marker of ['Cloud collection cost and permissions preview','Estimate before enabling','Not computed — no prices','Stopping collection without losing the incident record','needs the incident owner','open_incident_from_source_requires_incident_owner','CG-160']) assert.ok(app.includes(marker),marker);
});

test('the threats page shows stateful correlation rules with stages, windows, allow-lists, sample tests and replay (CG-161)',()=>{
  const app=read('app.js');assert.ok(app.includes("optionalApi('/api/correlation-rules')"));
  for(const marker of ['Stateful correlation rules','Sample test','Replay (7 days)','benign fired','correlation_samples_must_pass','correlation_rule_needs_second_approver','CG-161']) assert.ok(app.includes(marker),marker);
});

test('the sources page shows the event data contract, parse failure rate and field completeness per connector (CG-162)',()=>{
  const app=read('app.js');assert.ok(app.includes("optionalApi('/api/data-contracts')"));
  for(const marker of ['Event data contract per connector','Declared contract','Parse failure','Field completeness','No declared contract','Clock source unverified or unsynchronised','CG-162']) assert.ok(app.includes(marker),marker);
});

test('the sources page shows independent visibility-loss events with cause, assessment and affected rules, never as compromise (CG-163)',()=>{
  const app=read('app.js');assert.ok(app.includes("optionalApi('/api/visibility-loss')"));
  for(const marker of ['Independent visibility-loss events','Rules losing input','Concurrent suspicious alerts','Authorised change','never inferred from a loss','Logs cleared','Device clock changed','CG-163']) assert.ok(app.includes(marker),marker);
});

test('the threats page shows the decoy register with D3FEND techniques, isolation, approval and touches (CG-164)',()=>{
  const app=read('app.js');assert.ok(app.includes("optionalApi('/api/deception')"));
  for(const marker of ['High-signal deception (decoys)','Proposed — awaiting a second administrator','Authenticates nowhere','Object access audit (SACL)','decoy_needs_second_approver','decoy_must_not_contain_credentials','CG-164']) assert.ok(app.includes(marker),marker);
});

test('the threats page shows the detection content lifecycle with lab backtest, canary gates and automatic rollbacks (CG-165)',()=>{
  const app=read('app.js');
  for(const marker of ['Detection content lifecycle','Canary (shadow, no alerts)','Lab backtest','Publication gates','Rolled back automatically','False positives within budget','canary_hits_need_review','hypothesis_requires_lab_backtest_that_fires','CG-165']) assert.ok(app.includes(marker),marker);
});

test('the incidents page separates observed events, suspicious indicators, verified incidents and confirmed compromises (CG-166)',()=>{
  const app=read('app.js');assert.ok(app.includes("optionalApi('/api/incident-confidence')"));
  for(const marker of ['Incident confidence separation','Suspicious indicator','Verified security incident','Confirmed compromise','AI never raises the level','compromise_needs_second_person','CG-166']) assert.ok(app.includes(marker),marker);
});

test('the policies page shows minimization rules, built-in detectors and retention by source and legal obligation (CG-167)',()=>{
  const app=read('app.js');assert.ok(app.includes("optionalApi('/api/privacy')"));
  for(const marker of ['Telemetry minimization and privacy','Keyed HMAC (keeps correlation)','AES-256-GCM encryption','Retention by source and legal obligation','Held for open evidence','retention_below_legal_minimum','CG-167']) assert.ok(app.includes(marker),marker);
});

test('the sources page shows event volume, refusals, lateness, queue lag, parser errors and detection time with the rate effect (CG-168)',()=>{
  const app=read('app.js');assert.ok(app.includes("optionalApi('/api/event-reliability')"));
  for(const marker of ['Event volume and detection reliability','EPS in / processed','Detection from observation (p50 / p95)','Sender queue lag','Rate effect on detection time','Parser errors','CG-168']) assert.ok(app.includes(marker),marker);
});

test('the threats page shows staged and active feed versions with source date, licence, diff and decisions (CG-169)',()=>{
  const app=read('app.js');assert.ok(app.includes("optionalApi('/api/feeds')"));
  for(const marker of ['IOC and KEV feed change governance','Staged — awaiting approval','Diff against active','Mass change','Applying a feed creates no response action','feed_needs_second_approver','CG-169']) assert.ok(app.includes(marker),marker);
});

test('the response page shows management paths, survival tests, out-of-band recovery and isolation proven or not (CG-170)',()=>{
  const app=read('app.js');assert.ok(app.includes("optionalApi('/api/isolation-survival')"));
  for(const marker of ['Isolation connectivity survival','Full-tunnel VPN','Out-of-band recovery ready','Executed — isolation not proven yet','Isolation proven independently','oob_recovery_requires_owner_and_evidence','CG-170']) assert.ok(app.includes(marker),marker);
});

test('the response page offers the blast radius calculator for the four change types with unknown needing human review (CG-171)',()=>{
  const app=read('app.js');assert.ok(app.includes("api('/api/blast-radius'"));
  for(const marker of ['Blast radius calculator','Unknown — needs human review','Disable user','Security group change','Switch port shutdown','missing data is never reported as no impact','CG-171']) assert.ok(app.includes(marker),marker);
});

test('the response page shows rule leases with approved expiry, device timer, revocation deadline and reconciled status (CG-172)',()=>{
  const app=read('app.js');assert.ok(app.includes("optionalApi('/api/rule-leases')"));
  for(const marker of ['Just-in-time rule leases','Device timer','Revocation deadline','Installed without device-side expiry','Past revocation deadline','lease_needs_second_approver','CG-172']) assert.ok(app.includes(marker),marker);
});

test('the response page shows the evidence-backed action ledger with chain head and export (CG-173)',()=>{
  const app=read('app.js');assert.ok(app.includes("optionalApi('/api/action-ledger')"));
  for(const marker of ['Evidence-backed action ledger','Who / why','Trigger / evidence','Outcome / rollback','Chain head','Export the ledger for verification','CG-173']) assert.ok(app.includes(marker),marker);
});

test('the response page shows critical assets and composite plans with two approvals and window or out-of-band recovery (CG-174)',()=>{
  const app=read('app.js');assert.ok(app.includes("optionalApi('/api/critical-shutdown')"));
  for(const marker of ['No single-action critical shutdown','Composite plans','Awaiting two approvals','ESXi/Hyper-V host','Maintenance window','plan_needs_two_distinct_approvers','CG-174']) assert.ok(app.includes(marker),marker);
});

test('the response page shows change IDs, provider request IDs, restore methods and supersedes (CG-175)',()=>{
  const app=read('app.js');assert.ok(app.includes("optionalApi('/api/action-coordination')"));
  for(const marker of ['Idempotency and conflict detection','Change ID','Provider request ID','Restore method','Supersedes','shared_resource_requires_restore_method','CG-175']) assert.ok(app.includes(marker),marker);
});

test('the response page shows simulation coverage, what is not modelled and each simulation qualification (CG-176)',()=>{
  const app=read('app.js');assert.ok(app.includes("optionalApi('/api/simulation-coverage')"));
  for(const marker of ['Network policy simulation coverage','Not modelled','Reachability output','Not qualified','qualified_simulation_required_for_sensitive_production','CG-176']) assert.ok(app.includes(marker),marker);
});

test('the response page shows each source privilege, token rotation state and write grants (CG-177)',()=>{
  const app=read('app.js');assert.ok(app.includes("optionalApi('/api/connector-grants')"));
  for(const marker of ['Least-privilege connector grants','Read-only','Write by grant','Rotation due','connector_write_grant_required_for_target','grant_needs_second_approver','CG-177']) assert.ok(app.includes(marker),marker);
});

test('the policies page maps systems to the assessed CIS benchmark with licence and version checks (CG-178)',()=>{
  const app=read('app.js');assert.ok(app.includes("optionalApi('/api/cis-baselines')"));
  for(const marker of ['CIS Benchmark evidence mapping','Benchmark does not match the platform version','Licence may restrict commercial use','Free PDF (non-commercial)','CIS terms','CG-178']) assert.ok(app.includes(marker),marker);
});

test('the policies page shows the crypto-agility inventory with legacy findings, post-quantum readiness and FIPS references (CG-179)',()=>{
  const app=read('app.js');assert.ok(app.includes("optionalApi('/api/crypto-inventory')"));
  for(const marker of ['Crypto-agility and post-quantum readiness','Quantum-vulnerable','Ready to migrate','Do not force — not supported','Wait for vendor','CG-179']) assert.ok(app.includes(marker),marker);
});

test('Achievements dashboard displays all CG traceability states and requirement detail fields (CG-180)',()=>{
  const app=read('app.js');
  for(const marker of ['requirement-traceability','data-traceability-detail','1,440 requirements','Security question','Source and review date','Research sources','Connector / API','Verification and tests','Operating cost','Priority','Restrictions','Gaps','Deferred','Unsupported','Not reviewed','incomplete traceability records','CG-180'])assert.ok(app.includes(marker),marker);
});

test('the threats page shows the DCSync replication baseline with per-DC audit limits and second-admin replicators (CG-255)',()=>{
  const app=read('app.js');assert.ok(app.includes("optionalApi('/api/dcsync-baseline')"));
  for(const marker of ['DCSync replication baseline','RPC technique not available on every DC','Address from 4624 by logon ID','Unexpected source','Approved non-DC replicators','Log availability limits','No account name is trusted by pattern','CG-255']) assert.ok(app.includes(marker),marker);
});

test('the threats page reviews Shadow Credentials writes with their writer and second-admin approved writers (CG-256)',()=>{
  const app=read('app.js');assert.ok(app.includes("optionalApi('/api/shadow-credentials')"));
  for(const marker of ['Shadow Credentials changes','Unauthorised writer','Computer self-enrolment','Session matched from 4624','Approved key credential writers','CyberGuard never removes key credentials','CG-256']) assert.ok(app.includes(marker),marker);
});
