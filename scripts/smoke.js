// Operational smoke check: start CyberGuard in a disposable data directory, sign in with MFA, load data through every
// connector with its documented sample inputs, then call every page and read API and fail on any error.
// node scripts/smoke.js            (prints a JSON report; exit code 1 when anything does not work)
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { createApp } from '../server.js';
import { totpCode } from '../lib/auth.js';

const ROOT = fileURLToPath(new URL('../', import.meta.url)), FX = p => path.join(ROOT, 'tests', 'fixtures', p), started = Date.now();
const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-smoke-')), work = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-smoke-files-'));
const app = createApp({ dataDir, setupToken: 'smoke-setup-token-000000001', remoteAccess: {} }), report = { platform: `${process.platform}-${process.arch}`, node: process.version, checks: [], failures: [] };
const check = (name, ok, detail = null) => { report.checks.push({ name, ok }); if (!ok) report.failures.push({ name, detail }); };
try {
  const { port } = await app.listen(0), base = `http://127.0.0.1:${port}`, password = 'Smoke-Local-Check-2026!x';
  let cookie = null, csrf = null;
  const req = async (p, { method = 'GET', data } = {}) => { const r = await fetch(base + p, { method, redirect: 'manual', headers: { ...(data ? { 'Content-Type': 'application/json', Origin: base } : {}), ...(cookie ? { Cookie: cookie, 'X-CSRF-Token': csrf } : {}) }, body: data ? JSON.stringify(data) : undefined }); const text = await r.text(); let json = null; try { json = JSON.parse(text); } catch {} return { status: r.status, json, text, type: r.headers.get('content-type') || '', attachment: /attachment/i.test(r.headers.get('content-disposition') || '') }; };
  check('health', (await req('/api/health')).status === 200);
  for (const p of ['/', '/app.js', '/dashboard.js', '/styles.css', '/soc.css', '/icon.svg', '/manifest.webmanifest']) { const r = await req(p); check(`static ${p}`, r.status === 200 && r.text.length > 50, r.status); }
  check('setup', (await req('/api/auth/setup', { method: 'POST', data: { setup_token: 'smoke-setup-token-000000001', username: 'admin', password } })).status === 201);
  const login = await fetch(`${base}/api/auth/login`, { method: 'POST', headers: { 'Content-Type': 'application/json', Origin: base }, body: JSON.stringify({ username: 'admin', password }) });
  check('login', login.status === 200); cookie = login.headers.get('set-cookie').split(';')[0]; csrf = (await login.json()).csrf;
  const seed = (await req('/api/auth/mfa/enroll', { method: 'POST', data: {} })).json?.seed; check('mfa enroll', Boolean(seed));
  check('mfa confirm', (await req('/api/auth/mfa/confirm', { method: 'POST', data: { code: totpCode(seed) } })).status === 200);
  // Data through every connector, using each one's documented sample inputs.
  const admin = app.store.get("SELECT id FROM users WHERE username='admin'").id, source = app.domain.createSource(admin, { name: 'Smoke check sources', stale_seconds: 86400 });
  const run = (script, args) => { const out = path.join(work, `${script}-${report.checks.length}-${Math.random().toString(36).slice(2)}.json`); execFileSync(process.execPath, [path.join(ROOT, 'scripts', `${script}.js`), ...args, ...(script === 'firewall-policy-to-telemetry' ? [] : ['--output', out])], { stdio: 'pipe' }); return out; };
  const runs = [
    ['aws-connector', ['inventory', '--input', FX('aws/list-accounts.json'), '--services', FX('aws/services.json'), '--access', FX('aws/access.json')]], ['aws-connector', ['findings-asff', '--input', FX('aws/securityhub-findings.json')]], ['aws-connector', ['security-groups', '--input', FX('aws/security-groups.json'), '--device-ref', 'aws:444455556666:vpc']], ['aws-connector', ['cloudtrail', '--input', FX('aws/cloudtrail.json')]], ['aws-connector', ['vpc-flow', '--input', FX('aws/vpc-flow.txt')]], ['aws-connector', ['resources', '--input', FX('cloud-inventory/aws-resources.json')]],
    ['azure-connector', ['inventory', '--input', FX('azure/subscriptions.json'), '--graph', FX('azure/resource-graph.json'), '--access', FX('azure/access.json')]], ['azure-connector', ['defender-alerts', '--input', FX('azure/defender-alerts.json')]], ['azure-connector', ['nsg', '--input', FX('azure/nsg.json'), '--device-ref', 'azure:prod:web-nsg']], ['azure-connector', ['entra-signins', '--input', FX('azure/entra-signins.json'), '--directory-ref', 'entra:smoke']],
    ['gcp-connector', ['inventory', '--input', FX('gcp/projects.json'), '--subnets', FX('gcp/subnets.json'), '--access', FX('gcp/access.json'), '--scc', 'enabled']], ['gcp-connector', ['scc-findings', '--input', FX('gcp/scc-findings.json')]], ['gcp-connector', ['firewall-rules', '--input', FX('gcp/firewall-rules.json'), '--device-ref', 'gcp:example-prod-1234:default']], ['gcp-connector', ['iam', '--input', FX('gcp/iam-policy.json'), '--project', 'example-prod-1234']],
    ['cloud-access-review', ['aws-root', '--summary', FX('cloud-access/aws-account-summary.json'), '--account', '444455556666']]];
  for (const [script, args] of runs) { try { const file = run(script, args); const r = app.domain.ingest(admin, source.id, JSON.parse(fs.readFileSync(file, 'utf8'))); check(`connector ${script} ${args[0]}`, (r.accepted ?? r.events ?? 1) !== 0); } catch (e) { check(`connector ${script} ${args[0]}`, false, String(e.stderr || e.message).slice(0, 300)); } }
  // CG-192 real offline converter and sanitized ingestion. Generated synthetic data is scoped to the temporary run.
  try { const end=new Date().toISOString(), start=new Date(Date.parse(end)-86400000).toISOString(), reg=path.join(work,'cg192-reg.json'), sig=path.join(work,'cg192-signins.json'), pol=path.join(work,'cg192-policies.json');
    fs.writeFileSync(reg,JSON.stringify({value:[{id:'smoke-principal',isAdmin:true,methodsRegistered:['passKeyDeviceBound','mobilePhone']}]}));fs.writeFileSync(sig,JSON.stringify({value:[{id:'smoke-signin',userId:'smoke-principal',appId:'smoke-app',createdDateTime:end,clientAppUsed:'Browser',status:{errorCode:0},authenticationDetails:[{authenticationMethod:'FIDO2',authenticationStepResultDetail:'MFA successfully completed',succeeded:true}]}]}));fs.writeFileSync(pol,JSON.stringify({value:[]}));
    const out=run('mfa-migration-posture',['--tenant-id','00000000-0000-0000-0000-000000000192','--authorization-ref','SMOKE-CG192','--start',start,'--end',end,'--registrations',reg,'--signins',sig,'--policies',pol]);const result=app.domain.ingest(admin,source.id,JSON.parse(fs.readFileSync(out,'utf8'))),view=app.domain.mfaMigration().items[0];check('connector CG-192 sanitized MFA matrix',result.accepted===1&&view.successful_signins===1&&view.matrix.find(r=>r.method==='fido2').successful_signins_observed===1&&view.execution_allowed===false);
  }catch(e){check('connector CG-192 sanitized MFA matrix',false,String(e.code||e.message).slice(0,150));}
  // CG-193 real offline Conditional Access risk converter and SQLite ingestion.
  try { const end=new Date().toISOString(),start=new Date(Date.parse(end)-86400000).toISOString(),sig=path.join(work,'cg193-signins.json'),pol=path.join(work,'cg193-policies.json');
    fs.writeFileSync(sig,JSON.stringify({value:[{id:'smoke-risk',userId:'smoke-principal',appId:'smoke-app',createdDateTime:end,riskLevelDuringSignIn:'hidden',riskLevelAggregated:'high',riskState:'atRisk',conditionalAccessStatus:'failure',status:{errorCode:53003}}]}));
    fs.writeFileSync(pol,JSON.stringify({value:[{id:'smoke-policy',state:'enabled',conditions:{users:{includeUsers:['All']},applications:{includeApplications:['All']},clientAppTypes:['all'],signInRiskLevels:['high'],userRiskLevels:[]},grantControls:{operator:'OR',builtInControls:['block']}}]}));
    const out=run('conditional-access-risk',['--tenant-id','00000000-0000-0000-0000-000000000193','--authorization-ref','SMOKE-CG193','--start',start,'--end',end,'--signins',sig,'--policies',pol]);
    const result=app.domain.ingest(admin,source.id,JSON.parse(fs.readFileSync(out,'utf8'))),view=app.domain.conditionalAccessRisk().items[0];check('connector CG-193 risk-adaptive CA',result.accepted===1&&view.high_aggregated===1&&view.hidden_or_unknown===1&&view.recommendation==='resolve-visibility-license-or-lockout-gaps'&&view.execution_allowed===false);
  }catch(e){check('connector CG-193 risk-adaptive CA',false,String(e.code||e.message).slice(0,150));}
  // CG-194 actual offline converter and SQLite ingestion, no raw OAuth tokens.
  try { const end=new Date().toISOString(),start=new Date(Date.parse(end)-86400000).toISOString(),input=path.join(work,'cg194.json'),issuer='https://issuer.fixture.invalid',ref='a'.repeat(64);
    fs.writeFileSync(input,JSON.stringify({coverage:{issuers:'collected',bindings:'collected',signals:'collected'},issuers:[{issuer,provider:'entra',keys_coverage:'collected',evidence_sha256:ref,checks:{issuer:'reported-enforced',audience:'unknown',expiry:'unknown',signature:'unknown',algorithm_allowlist:'unknown'},keys:[]}],bindings:[{issuer,app_id:'smoke-app',surface:'api',audience_coverage:'collected',audiences:['smoke-audience'],evidence_sha256:ref,lifetimes:[],revocations:[{kind:'refresh-token',capability:'provider-revocation',outcome:'provider-ack-only',checked_at:end,evidence_sha256:ref}]}],signals:[{issuer,app_id:'smoke-app',surface:'api',event_id:'smoke-reuse',at:end,kind:'refresh-token-reuse',result:'reported-detected',evidence_sha256:ref}]}));
    const file=run('oauth-lifecycle',['--scope-ref','CG194-SMOKE','--authorization-ref','CG194-SMOKE-AUTH','--start',start,'--end',end,'--input',input]);const r=app.domain.ingest(admin,source.id,JSON.parse(fs.readFileSync(file,'utf8'))),v=app.domain.oauthLifecycle().items[0];check('connector CG-194 OAuth lifecycle',r.accepted===1&&v.replay_reported===1&&v.bindings[0].revocation_matrix.find(x=>x.kind==='refresh-token').state==='acknowledgment-only'&&v.bindings[0].all_sessions_terminated===false&&v.execution_allowed===false);
  }catch(e){check('connector CG-194 OAuth lifecycle',false,String(e.code||e.message).slice(0,150));}
  try { const end=new Date().toISOString(),input=path.join(work,'cg195.json'),ref='a'.repeat(64);
    const metadata={coverage:'collected',identities:[{provider:'entra',identity_id:'smoke-service',kind:'application',credential_coverage:'collected',role_coverage:'collected',evidence_sha256:ref,credentials:[{credential_id:'smoke-secret-id',kind:'client-secret',state:'active',created_at:end,expiry_mode:'non-expiring',expires_at:null,last_used_at:null,evidence_sha256:ref}],roles:[{assignment_id:'smoke-assignment',role_id:'smoke-role',scope_id:'smoke-scope',scope_kind:'tenant',privilege:'admin',wildcard:'reported-present',state:'active',grant_type:'direct',evidence_sha256:ref}],alternatives:{managed_identity:{support:'supported',evidence_sha256:ref},workload_federation:{support:'unknown',evidence_sha256:null}}}]};fs.writeFileSync(input,JSON.stringify(metadata));
    const file=run('service-account-secrets',['--scope-ref','CG195-SMOKE','--authorization-ref','CG195-SMOKE-AUTH','--export-at',end,'--max-lifetime-days','90','--input',input]),r=app.domain.ingest(admin,source.id,JSON.parse(fs.readFileSync(file,'utf8'))),v=app.domain.serviceAccountSecrets().items[0];check('connector CG-195 service secret metadata',r.accepted===1&&v.active_static_credentials===1&&v.identities[0].recommendation==='review-managed-identity'&&v.identities[0].roles[0].breadth==='broad-reported'&&v.execution_allowed===false);
  }catch(e){check('connector CG-195 service secret metadata',false,String(e.code||e.message).slice(0,150));}
  // Every read API and every list must answer 200 with JSON.
  const routes = [...fs.readFileSync(path.join(ROOT, 'server.js'), 'utf8').matchAll(/p==='(\/api\/[a-z0-9/-]+)'&&method==='GET'/g)].map(m => m[1]).filter(p => !p.startsWith('/api/sso/'));
  for (const p of [...new Set([...routes, '/api/assets', '/api/events', '/api/alerts', '/api/remote-sessions', '/api/cases', '/api/actions', '/api/audit', '/api/sso/status', '/api/cloud-posture?provider=azure', '/api/cloud-posture?provider=gcp'])]) { const r = await req(p), ndjsonOk = r.type.includes('ndjson') ? r.text.trim().split('\n').every(l => { try { JSON.parse(l); return true; } catch { return false; } }) : true; check(`GET ${p}`, r.status === 200 && (r.json !== null || (r.attachment && r.text.length > 0 && ndjsonOk)), r.status === 200 ? (r.attachment ? 'empty or malformed download' : 'not JSON') : `${r.status} ${r.text.slice(0, 120)}`); }
  const alerts = (await req('/api/alerts?limit=100')).json; check('alerts raised from connector data', alerts.total >= 10, alerts.total);
  const first = alerts.items[0]; check('alert detail', (await req(`/api/alerts/${first.id}`)).status === 200); check('AI analysis of an alert', (await req(`/api/ai-analysis/${first.id}`)).status === 200);
  check('analyst disposition of an alert', (await req(`/api/alerts/${first.id}/disposition`, { method: 'POST', data: { disposition: 'true-positive' } })).status === 200); check('quality metrics measured after triage', (await req('/api/quality-metrics')).json?.detection_quality?.precision === 1);
  check('audit chain intact', (await req('/api/audit/verify')).json?.valid === true);
  report.counts = { alerts: alerts.total, assets: (await req('/api/assets')).json.total, events: (await req('/api/events')).json.total };
} catch (e) { check('smoke run', false, e.stack?.slice(0, 500)); }
finally {
  // Windows can hold the database files briefly after close: retry, and never let cleanup fail a passing run.
  try { await app.close(); } catch (e) { report.cleanup_error = String(e.message).slice(0, 200); }
  for (const dir of [dataDir, work]) { try { fs.rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 }); } catch (e) { report.cleanup_error = String(e.message).slice(0, 200); } }
}
report.passed = report.failures.length === 0; report.total = report.checks.length; report.seconds = Math.round((Date.now() - started) / 100) / 10; delete report.checks;
console.log(JSON.stringify(report, null, 2)); process.exit(report.passed ? 0 : 1);
