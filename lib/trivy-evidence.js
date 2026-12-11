import {choice,digest,fail} from './common.js';
import {parseSbom} from './supply-chain.js';

const artifactTypes=['container_image','filesystem','repository'];
const severities=['CRITICAL','HIGH','MEDIUM','LOW','UNKNOWN'];

function summarizeSbom(sbom) {
  if (sbom===null) return null;
  fail(sbom&&typeof sbom==='object'&&!Array.isArray(sbom),400,'invalid_trivy_sbom');
  const format=sbom.bomFormat==='CycloneDX'?'cyclonedx':typeof sbom.spdxVersion==='string'?'spdx':null;
  const components=format==='cyclonedx'?sbom.components:sbom.packages;
  fail(format&&Array.isArray(components)&&components.length<=50000,400,'invalid_trivy_sbom');
  const parsed=parseSbom(sbom);
  return {format,component_count:parsed.components.length,sha256:digest(sbom),artifact_binding_verified:false};
}

export function summarizeTrivyEvidence(report,sbom=null) {
  fail(report?.SchemaVersion===2,400,'unsupported_trivy_schema');
  const artifact_type=choice(report.ArtifactType,artifactTypes,'trivy_artifact_type');
  const rows=report.Results??[];
  fail(Array.isArray(rows)&&rows.length<=10000,400,'invalid_trivy_results');
  const by_severity=Object.fromEntries(severities.map(s=>[s,0]));
  let vulnerability_targets=0, secret_matches=0, secret_targets=0;
  for (const row of rows) {
    fail(row&&typeof row==='object'&&!Array.isArray(row),400,'invalid_trivy_result');
    if (Object.hasOwn(row,'Vulnerabilities')) {
      fail(Array.isArray(row.Vulnerabilities)&&row.Vulnerabilities.length<=50000,400,'invalid_trivy_vulnerabilities');
      vulnerability_targets++;
      for(const finding of row.Vulnerabilities){
        const severity=severities.includes(finding?.Severity)?finding.Severity:'UNKNOWN';
        by_severity[severity]++;
      }
    }
    if (Object.hasOwn(row,'Secrets')) {
      fail(Array.isArray(row.Secrets)&&row.Secrets.length<=50000,400,'invalid_trivy_secrets');
      secret_matches+=row.Secrets.length;
      if(row.Secrets.length)secret_targets++;
    }
  }
  return {schema:2,artifact_type,report_sha256:digest(report),results:rows.length,
    vulnerabilities:{targets_with_results:vulnerability_targets,by_severity},
    secrets:{targets_with_matches:secret_targets,reported_matches:secret_matches,
      scan_coverage:'unverified',confirmed_secrets:false},
    sbom:summarizeSbom(sbom),database_freshness_verified:false,raw_match_material_exported:false};
}
