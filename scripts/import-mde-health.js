// Read-only operator workflow. No credentials, requests, uploads, or automatic device changes.
import fs from 'node:fs';
import { importMdeHealth } from '../lib/mde-health-evidence.js';
const [agentPath,exportPath,exportedAt,outputPath,...extra]=process.argv.slice(2);
if(!agentPath||!exportPath||!exportedAt||!outputPath||extra.length){console.error('Usage: node scripts/import-mde-health.js <agent-report.json> <mde-machines-export.json> <exported-at-UTC> <new-private-output.json>');process.exit(2);}
try{
 const agent=JSON.parse(fs.readFileSync(agentPath,'utf8').replace(/^\uFEFF/,''));
 if(fs.statSync(exportPath).size>40*1024*1024)throw Error('mde_export_size');
 const enriched=importMdeHealth(agent,fs.readFileSync(exportPath,'utf8'),exportedAt);
 fs.writeFileSync(outputPath,JSON.stringify(enriched),{flag:'wx',mode:0o600});
 console.log('CG-181: bound one minimized source-reported MDE health record. No live authentication, no upload.');
}catch(error){console.error('CG-181 import rejected:',error.code||(/^[a-z0-9_]+$/.test(error.message)?error.message:'invalid_input_or_output'));process.exitCode=1;}
