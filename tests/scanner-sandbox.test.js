import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import {checkovContainerArgs} from '../lib/scanner-sandbox.js';

const options={image:'docker.io/bridgecrew/checkov@sha256:'+'a'.repeat(64),framework:'terraform',
  input:path.resolve('fixture.tf'),name:'cg222-00000000-0000-0000-0000-000000000001'};
test('CG-222 sandbox isolates local templates and bounds container resources',()=>{
  const args=checkovContainerArgs(options);
  for (const flag of ['--network=none','--read-only','--pull=never','--user=65534:65534','--memory=512m',
    '--memory-swap=512m','--pids-limit=128','--cpus=1','--cap-drop=ALL','--security-opt=no-new-privileges:true'])
    assert.ok(args.includes(flag),flag);
  assert.equal(args[args.indexOf('--mount')+1],`type=bind,source=${options.input},target=/input.tf,readonly`);
  assert.ok(!args.includes('--privileged'));
  assert.ok(!args.join(' ').includes('docker.sock'));
  assert.throws(()=>checkovContainerArgs({...options,image:'docker.io/bridgecrew/checkov:latest'}),/checkov_digest_pin_required/);
  assert.throws(()=>checkovContainerArgs({...options,input:options.input+',target=/escape'}),/invalid_sandbox_input_path/);
  assert.throws(()=>checkovContainerArgs({...options,framework:'shell'}),/invalid_checkov_framework/);
});
