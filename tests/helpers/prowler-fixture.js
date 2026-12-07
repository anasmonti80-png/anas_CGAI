// Synthetic Prowler 5 JSON-OCSF findings and scan declaration (CG-211). Not from a real account.
export function prowlerDeclaration(at, provider = 'aws', account_id = '123456789012') {
  const t = Date.parse(at), iso = ms => new Date(t + ms).toISOString();
  return { provider, account_id, prowler_version: '5.3.0', scan_started_at: iso(-1_200_000), scan_finished_at: iso(-600_000),
    credential: { kind: 'temporary', read_only_policies: ['SecurityAudit', 'ViewOnlyAccess'], issued_at: iso(-1_800_000), expires_at: iso(1_800_000) } };
}
export function prowlerReport(account = '123456789012', provider = 'aws') {
  const finding = (check, status, severity, resource) => ({
    class_uid: 2004, class_name: 'Detection Finding', status_code: status, severity, severity_id: 4,
    metadata: { event_code: check, product: { name: 'Prowler', uid: 'prowler', vendor_name: 'Prowler', version: '5.3.0' }, version: '1.3.0' },
    finding_info: { uid: `prowler-${provider}-${check}-${account}-eu-central-1-${resource}`, title: `Synthetic ${check}` },
    resources: [{ uid: `arn:aws:s3:::${resource}`, type: 'AwsS3Bucket', region: 'eu-central-1' }],
    cloud: { provider, region: 'eu-central-1', account: { uid: account, type: 'AWS Account' } } });
  return [finding('s3_bucket_public_access', 'FAIL', 'Critical', 'synthetic-bucket'),
    finding('s3_bucket_default_encryption', 'PASS', 'Medium', 'synthetic-bucket'),
    finding('iam_root_hardware_mfa_enabled', 'MANUAL', 'Informational', 'root')];
}
