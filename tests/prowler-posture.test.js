import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {importProwlerPosture,normalizeProwlerPosture} from '../lib/prowler-posture.js';
import {prowlerReport,prowlerScope} from './helpers/prowler-fixture.js';

test('CG-211 validates the pinned Prowler profile, scope and report totals',()=>{
  const details=importProwlerPosture(prowlerReport,prowlerScope);
  assert.deepEqual(details.counts,{PASS:0,FAIL:1,MANUAL:0});
  assert.notEqual(details.run_sha256,importProwlerPosture(prowlerReport,{...prowlerScope,run_ref:'rerun'}).run_sha256);
  for (const update of [
    row=>{row.cloud.account.uid='000000000013';},
    row=>{row.cloud.provider='azure';},
    row=>{row.metadata.product.version='5.4.0';},
    row=>{row.metadata.version='1.4.0';},
  ]) {
    const alternate=structuredClone(prowlerReport[0]);
    update(alternate);
    assert.throws(()=>importProwlerPosture([...prowlerReport,alternate],prowlerScope),/prowler/);
  }
  assert.throws(()=>importProwlerPosture([...prowlerReport,...prowlerReport],prowlerScope),/duplicates/);
  assert.throws(()=>normalizeProwlerPosture({...details,counts:{PASS:0,FAIL:0,MANUAL:0}}),/totals/);
});

test('CG-211 offline CLI writes only minimized telemetry and preserves existing outputs',()=>{
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'cg211-'));
  try {
    const input=path.join(dir,'report.json'), scope=path.join(dir,'scope.json'), output=path.join(dir,'telemetry.json');
    fs.writeFileSync(input,JSON.stringify(prowlerReport));
    fs.writeFileSync(scope,JSON.stringify(prowlerScope));
    const run=()=>spawnSync(process.execPath,[fileURLToPath(new URL('../scripts/prowler-posture.js',import.meta.url)),input,scope,output],{encoding:'utf8'});
    assert.equal(run().status,0);
    const outputText=fs.readFileSync(output,'utf8'), envelope=JSON.parse(outputText);
    assert.equal(envelope.schema_version,'cg.telemetry/1');
    assert.equal(envelope.events[0].kind,'cloud.prowler_posture');
    assert.deepEqual(envelope.events[0].details,importProwlerPosture(prowlerReport,prowlerScope));
    for (const privateValue of [prowlerScope.account,'PRIVATE-FIXTURE','synthetic-finding','synthetic-run','synthetic-region'])
      assert.ok(!outputText.includes(privateValue));
    assert.equal(run().status,2);
    assert.equal(fs.readFileSync(output,'utf8'),outputText);
  } finally {
    fs.rmSync(dir,{recursive:true,force:true});
  }
});
