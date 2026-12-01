import { createRequire } from 'node:module'; const { chromium }=createRequire(import.meta.url)('playwright');
import { createApp } from '../server.js';
import { totpCode } from '../lib/auth.js';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { randomBytes } from 'node:crypto';
import assert from 'node:assert/strict';
const dataDir=fs.mkdtempSync(path.join(os.tmpdir(),'cg180-browser-'));
const setupToken=randomBytes(32).toString('hex'), password=randomBytes(20).toString('hex');
const app=createApp({dataDir,setupToken});
const addr=await app.listen(0),base=`http://127.0.0.1:${addr.port}`;
let browser;
try{
 browser=await chromium.launch({executablePath:process.env.CHROME_PATH||undefined,headless:true,args:['--no-sandbox']});
 const ctx=await browser.newContext({viewport:{width:1450,height:900}});
 const page=await ctx.newPage();
 const errors=[];page.on('pageerror',e=>errors.push(e.message));
 const post=async(p,data,csrf)=>{const r=await ctx.request.post(base+p,{data,headers:{Origin:base,...(csrf?{'X-CSRF-Token':csrf}:{})}});assert.ok(r.ok(),p+' '+r.status());return r.json();};
 await post('/api/auth/setup',{setup_token:setupToken,username:'admin',password});
 let logged=await post('/api/auth/login',{username:'admin',password});
 const enrollment=await post('/api/auth/mfa/enroll',{},logged.csrf);
 await post('/api/auth/mfa/confirm',{code:totpCode(enrollment.seed,Date.now())},logged.csrf);
 await page.goto(base);
 await page.locator('.sidebar [data-action="nav"][data-id="achievements"]').click();
 await page.locator('[data-requirement-traceability]').waitFor();
 assert.ok((await page.locator('[data-requirement-traceability]').innerText()).includes('1440'));
 assert.ok(await page.locator('[data-development-prompt]').isVisible());
 assert.equal(await page.locator('html').getAttribute('dir'),'rtl');
 await page.locator('#search-input').fill('CG-180');await page.locator('#search-input').press('Enter');
 await page.locator('[data-action="requirement"][data-id="CG-180"]').click();
 await page.locator('[data-traceability-detail]').waitFor();const ar=await page.locator('[data-traceability-detail]').innerText();
 for(const phrase of ['السؤال الأمني','تكلفة التشغيل','الأولوية','القيود','Connector / API'])assert.ok(ar.includes(phrase),phrase);

 await page.locator('#dialog-content [data-action="close"]').click();
 await page.locator('.sidebar [data-action="language"]').click();
 await page.locator('[data-requirement-traceability]').waitFor();assert.equal(await page.locator('html').getAttribute('dir'),'ltr');
 await page.locator('#search-input').fill('CG-1440');await page.locator('#search-input').press('Enter');
 await page.locator('[data-action="requirement"][data-id="CG-1440"]').click();
 const en=await page.locator('[data-traceability-detail]').innerText();
 for(const phrase of ['Security question','Source and review date','Operating cost','Not documented','Gaps'])assert.ok(en.includes(phrase),phrase);

 await page.locator('#dialog-content [data-action="close"]').click();
 // CG-181 UI verification uses explicitly synthetic telemetry; real collector validation is a separate Windows CI step.
 const actor=app.store.get('SELECT id FROM users WHERE username=?','admin').id;
 const source=app.domain.createSource(actor,{name:'CG-181 synthetic UI fixture',stale_seconds:3600});
 const report={agent_id:'CG-181-TEST',agent_version:'1',platform:'windows',enrollment:{mode:'optional',enrolled_by_ref:'test',report_interval_minutes:60},channels:[{channel:'windows-system',status:'collected',events_last_hour:0,last_event_at:null,reason:null}],services:{total:0,running:0,items:[]},processes:{total:0,items:[]},protection:[],windows_protection:{av_service:true,av_enabled:true,av_mode:'Normal',realtime:true,signatures_age_days:1,maps_reporting:2,edr_sense_service:'running',edr_onboarding_state:1,firewall_profiles:{Domain:true,Private:false,Public:null},exploit_mitigations:{DEP:'on',CFG:'off',BottomUpASLR:'default',HighEntropyASLR:null,SEHOP:'on',HeapIntegrity:'on'}}};
 app.domain.ingest(actor,source.id,{schema_version:'cg.telemetry/1',events:[{event_id:'CG-181-UI',kind:'agent.inventory_report',observed_at:new Date().toISOString(),asset:{external_id:'CG-181-SYNTHETIC',hostname:'CG-181-SYNTHETIC',os_family:'windows',device_type:'workstation',addresses:[]},details:report}]});
 // Second synthetic row tests explicit imported portal-reported evidence and identity binding.
 const imported=structuredClone(report);
 const stamp=new Date().toISOString(), hash='a'.repeat(64);
 imported.agent_id='CG-181-PORTAL-SYNTHETIC';imported.windows_protection.entra_device_sha256=hash;
 imported.windows_protection.edr_portal_evidence={source:'mde-machines-export',entra_device_sha256:hash,mde_machine_sha256:'b'.repeat(64),export_sha256:'c'.repeat(64),health_status:'Active',onboarding_status:'onboarded',last_seen:stamp,exported_at:stamp};
 app.domain.ingest(actor,source.id,{schema_version:'cg.telemetry/1',events:[{event_id:'CG-181-PORTAL-UI',kind:'agent.inventory_report',observed_at:stamp,asset:{external_id:'CG-181-PORTAL-SYNTHETIC',hostname:'CG-181-PORTAL-SYNTHETIC',os_family:'windows',device_type:'workstation',addresses:[]},details:imported}]});
 await page.locator('.sidebar [data-action="nav"][data-id="sources"]').click();
 const win=page.locator('[data-windows-protection]');await win.waitFor();
 for(const phrase of ['CG-181-SYNTHETIC','Reported on','Configured, connection unverified','Portal health unverified','Default unverified','Portal report: active','Source export; not independently authenticated'])assert.ok((await win.innerText()).includes(phrase),phrase);
 await win.locator('tr').filter({hasText:'CG-181-PORTAL-SYNTHETIC'}).locator('[data-action="event"]').click();await page.locator('#dialog-content').waitFor();assert.ok((await page.locator('#dialog-content').innerText()).includes('windows_protection'));
 await page.locator('#dialog-content [data-action="close"]').click();
 await page.locator('.sidebar [data-action="language"]').click();await win.waitFor();
 assert.ok((await win.innerText()).includes('سلامة البوابة غير مثبتة'));assert.ok((await win.innerText()).includes('تقرير البوابة: نشط'));
 await page.locator('.sidebar [data-action="nav"][data-id="achievements"]').click();
 await page.setViewportSize({width:390,height:844});
 await page.locator('[data-requirement-traceability]').waitFor();
 const widths=await page.evaluate(()=>({client:document.documentElement.clientWidth,scroll:document.documentElement.scrollWidth}));
 assert.equal(widths.client,widths.scroll,'mobile shell must not overflow');assert.deepEqual(errors,[]);
 console.log(JSON.stringify({at:new Date().toISOString(),level:'Actual local Chromium inspection',checks:{arabic_rtl:'pass',english_ltr:'pass',all_1440:'pass',verified_unverified_details:'pass',prompt_blocked:'pass',mobile_390:'pass',cg181_windows_coverage_ui:'pass',page_errors:errors},scope:'Isolated local app, repository evidence and synthetic credentials only'}));
}finally{if(browser)await browser.close();await app.close();fs.rmSync(dataDir,{recursive:true,force:true});}
