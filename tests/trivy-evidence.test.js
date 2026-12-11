import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {summarizeTrivyEvidence} from '../lib/trivy-evidence.js';

const original=JSON.parse(fs.readFileSync(new URL('./fixtures/k8s/trivy.json',import.meta.url),'utf8'));

test('CG-218 separates image and repository coverage from findings and refuses other schemas',()=>{
  const image=summarizeTrivyEvidence(original);
  assert.equal(image.artifact_type,'container_image');
  assert.deepEqual(image.vulnerabilities.by_severity,{CRITICAL:2,HIGH:1,MEDIUM:1,LOW:0,UNKNOWN:0});
  const repository=summarizeTrivyEvidence({SchemaVersion:2,ArtifactType:'repository'});
  assert.equal(repository.results,0);
  assert.equal(repository.vulnerabilities.targets_with_results,0);
  assert.equal(repository.secrets.scan_coverage,'unverified');
  assert.equal(repository.database_freshness_verified,false);
  assert.throws(()=>summarizeTrivyEvidence({...original,SchemaVersion:1}),/unsupported_trivy_schema/);
});

test('CG-218 CLI writes minimized report and SBOM references without secret matches or repository metadata',t=>{
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'cg218-'));
  t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
  const report=path.join(dir,'report.json'),output=path.join(dir,'output.json'),sbom=path.join(dir,'sbom.json');
  fs.writeFileSync(report,JSON.stringify({SchemaVersion:2,ArtifactType:'filesystem',
    Metadata:{RepoURL:'private-fixture-url'},Results:[{Target:'private-fixture-path',Secrets:[{Match:'private-fixture-match'}]}]}));
  fs.writeFileSync(sbom,JSON.stringify({bomFormat:'CycloneDX',specVersion:'1.6',components:[{name:'private-fixture-component'}]}));
  const cli=fileURLToPath(new URL('../scripts/trivy-evidence.js',import.meta.url));
  const run=spawnSync(process.execPath,[cli,report,output,sbom],{encoding:'utf8'});
  assert.equal(run.status,0,run.stderr);
  const serialized=fs.readFileSync(output,'utf8'),summary=JSON.parse(serialized);
  assert.doesNotMatch(serialized,/private-fixture/);
  assert.equal(summary.secrets.reported_matches,1);
  assert.equal(summary.secrets.confirmed_secrets,false);
  assert.equal(summary.sbom.component_count,1);
  assert.equal(summary.sbom.artifact_binding_verified,false);
});
