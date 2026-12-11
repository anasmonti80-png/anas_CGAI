import path from 'node:path';
import {choice,fail} from './common.js';

export function checkovContainerArgs({image,framework,input,name}) {
  fail(typeof image==='string'&&/^docker\.io\/bridgecrew\/checkov@sha256:[a-f0-9]{64}$/.test(image),400,'checkov_digest_pin_required');
  choice(framework,['terraform','cloudformation','kubernetes'],'checkov_framework');
  fail(path.isAbsolute(input)&&!/[,"\r\n]/.test(input),400,'invalid_sandbox_input_path');
  fail(/^cg222-[a-f0-9-]{36}$/.test(name),400,'invalid_sandbox_container_name');
  const target=framework==='terraform'?'/input.tf':'/input.yaml';
  return ['run','--rm','--pull=never','--name',name,'--network=none','--ipc=none','--read-only',
    '--cap-drop=ALL','--security-opt=no-new-privileges:true','--user=65534:65534',
    '--pids-limit=128','--memory=512m','--memory-swap=512m','--cpus=1','--log-driver=none',
    '--tmpfs','/tmp:rw,nosuid,nodev,noexec,size=64m,mode=1777',
    '--env','HOME=/tmp','--workdir','/tmp',
    '--mount',`type=bind,source=${input},target=${target},readonly`,
    '--entrypoint','checkov',image,'--framework',framework,'--file',target,'--output','json',
    '--skip-download','--skip-results-upload','--download-external-modules','false'];
}
