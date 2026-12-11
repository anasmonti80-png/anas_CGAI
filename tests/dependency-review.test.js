import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {reviewDependencies} from '../lib/dependency-review.js';

const now=Date.parse('2026-12-11T00:00:00Z');
const purl='pkg:npm/synthetic-package@4.0.0';
const sbom={bomFormat:'CycloneDX',components:[{name:'synthetic-package',version:'4.0.0',purl,licenses:[{license:{id:'MIT'}}]}]};
const evidence={purl,observed_at:new Date(now-86400000).toISOString(),source_sha256:'a'.repeat(64),security_policy:'published',
  maintenance:'active',release_cadence_days:31,advisory_coverage:'collected',open_advisories:[],redistribution:'approved-for-scope'};
const review=rows=>reviewDependencies(sbom,rows,{now});

test('CG-221 exact version, fresh evidence and redistribution scope are distinct gates',()=>{
  const ready=review([evidence]);
  assert.equal(ready.decision,'documented-for-owner-review');
  assert.equal(ready.redistribution_authorized,false);
  assert.equal(ready.items[0].release_cadence_days,31);
  assert.deepEqual(review([{...evidence,purl:purl.replace('4.0.0','3.0.0')}]).items[0].blockers,['evidence-missing']);
  assert.deepEqual(review([{...evidence,observed_at:'2026-01-01T00:00:00Z'}]).items[0].blockers,['evidence-stale']);
  assert.deepEqual(review([{...evidence,open_advisories:['CVE-2026-12345'],redistribution:'unknown'}]).items[0].blockers,
    ['open-advisories-review','redistribution-review']);
  assert.throws(()=>review([evidence,evidence]),/duplicate_dependency_evidence/);
});

test('CG-221 CLI holds a dependency with missing evidence and preserves the review file',t=>{
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'cg221-'));
  t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
  const inventory=path.join(dir,'sbom.json'),records=path.join(dir,'records.json'),output=path.join(dir,'review.json');
  fs.writeFileSync(inventory,JSON.stringify(sbom));fs.writeFileSync(records,'[]');
  const script=fileURLToPath(new URL('../scripts/dependency-review.js',import.meta.url));
  const run=()=>spawnSync(process.execPath,[script,inventory,records,output],{encoding:'utf8'});
  assert.equal(run().status,3);
  const stored=fs.readFileSync(output,'utf8');
  assert.deepEqual(JSON.parse(stored).items[0].blockers,['evidence-missing']);
  assert.equal(run().status,2);
  assert.equal(fs.readFileSync(output,'utf8'),stored);
});
