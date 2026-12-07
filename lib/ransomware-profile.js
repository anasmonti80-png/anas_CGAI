// CG-223 Ransomware defense-in-depth profile. Each device's ransomware-relevant layers are mapped to NIST CSF 2.0
// Functions and Subcategories, following the approach of NIST IR 8374 Rev. 1 "Ransomware Risk Management: A Cybersecurity
// Framework 2.0 Community Profile" (final, June 2026). The subcategory choice is CyberGuard's mapping, not a copy of the
// profile's tables. Layer states come from an offline, source-reported import per device: enforced, partial, absent or
// unknown, each with the source and evidence reference. The profile documents exactly where a device lacks a layer;
// unknown is never counted as present, and no single layer is treated as sufficient.
import { fail, object, choice, text } from './common.js';

export const REFERENCE = { id: 'NIST IR 8374 Rev. 1', title: 'Ransomware Risk Management: A Cybersecurity Framework 2.0 Community Profile', published: '2026-06-11', url: 'https://csrc.nist.gov/pubs/ir/8374/r1/final' };
export const LAYERS = [
  { id: 'least-privilege', fn: 'PROTECT', csf: ['PR.AA-05'], en: 'Least privilege: no standing local administrator, separate admin accounts', ar: 'أقل صلاحية: لا مدير محلي دائم، وحسابات إدارة منفصلة' },
  { id: 'attack-surface-reduction', fn: 'PROTECT', csf: ['PR.PS-05'], en: 'Attack surface reduction: ASR rules or application control in block mode', ar: 'تقليل سطح الهجوم: قواعد ASR أو التحكم بالتطبيقات في وضع الحظر' },
  { id: 'patching', fn: 'IDENTIFY', csf: ['ID.RA-01', 'PR.PS-02'], en: 'Vulnerabilities identified and software kept up to date', ar: 'تحديد الثغرات وتحديث البرمجيات' },
  { id: 'monitoring', fn: 'DETECT', csf: ['DE.CM-09'], en: 'Endpoint monitoring: EDR or equivalent telemetry arriving', ar: 'مراقبة الجهاز: EDR أو قياسات مكافئة تصل فعلًا' },
  { id: 'response', fn: 'RESPOND', csf: ['RS.MI-01'], en: 'Containment: tested isolation capability for this device', ar: 'الاحتواء: قدرة عزل مجربة لهذا الجهاز' },
  { id: 'backup', fn: 'PROTECT', csf: ['PR.DS-11'], en: 'Backups: an immutable or offline copy of this device\'s data', ar: 'النسخ الاحتياطي: نسخة ثابتة أو غير متصلة لبيانات الجهاز' },
  { id: 'recovery', fn: 'RECOVER', csf: ['RC.RP-03'], en: 'Recovery: restore tested and backup integrity verified', ar: 'التعافي: استعادة مجربة والتحقق من سلامة النسخة' }];
const STATES = ['enforced', 'partial', 'absent', 'unknown'];

export function normalizeRansomwareProfile(d) {
  object(d, ['profile_ref', 'devices'], 'details');
  fail(Array.isArray(d.devices) && d.devices.length >= 1 && d.devices.length <= 20000, 400, 'invalid_ransomware_profile_devices');
  const seen = new Set();
  return { profile_ref: text(d.profile_ref, 'ransomware_profile_ref', 200), devices: d.devices.map((x, i) => {
    object(x, ['device_ref', 'platform', 'criticality', 'layers'], `ransomware_device_${i}`);
    const device_ref = text(x.device_ref, 'ransomware_device_ref', 200); fail(!seen.has(device_ref), 400, 'duplicate_ransomware_device'); seen.add(device_ref);
    object(x.layers, LAYERS.map(l => l.id), 'ransomware_layers');
    const layers = Object.fromEntries(LAYERS.map(l => { const v = x.layers[l.id];
      if (v === undefined || v === null) return [l.id, { state: 'unknown', source: null, evidence_ref: null }];
      object(v, ['state', 'source', 'evidence_ref'], `ransomware_layer_${l.id}`); const state = choice(v.state, STATES, 'ransomware_layer_state');
      fail(state === 'unknown' || (v.source && v.evidence_ref), 400, 'ransomware_layer_needs_source_and_evidence');
      return [l.id, { state, source: text(v.source, 'ransomware_layer_source', 100, true), evidence_ref: text(v.evidence_ref, 'ransomware_layer_evidence', 300, true) }]; }));
    return { device_ref, platform: choice(x.platform, ['windows', 'macos', 'linux', 'other'], 'ransomware_platform'), criticality: choice(x.criticality, ['critical', 'high', 'standard'], 'ransomware_criticality'), layers };
  }) };
}

export function assessDevice(dev) {
  const missing = LAYERS.filter(l => dev.layers[l.id].state === 'absent').map(l => l.id), unknown = LAYERS.filter(l => dev.layers[l.id].state === 'unknown').map(l => l.id);
  const partial = LAYERS.filter(l => dev.layers[l.id].state === 'partial').map(l => l.id), enforced = LAYERS.filter(l => dev.layers[l.id].state === 'enforced').map(l => l.id);
  const functions = [...new Set(LAYERS.map(l => l.fn))].map(fn => { const ls = LAYERS.filter(l => l.fn === fn); return { function: fn, layers: ls.map(l => l.id),
    state: ls.every(l => dev.layers[l.id].state === 'enforced') ? 'covered' : ls.some(l => ['absent', 'unknown'].includes(dev.layers[l.id].state)) ? 'gap' : 'partial' }; });
  const recoverable = ['enforced', 'partial'].includes(dev.layers.backup.state) && dev.layers.recovery.state === 'enforced';
  const posture = missing.length + unknown.length === 0 && !partial.length ? 'defense-in-depth' : !recoverable ? 'not-recoverable' : enforced.length <= 2 ? 'thin' : 'gaps';
  return { ...dev, enforced, partial, missing, unknown, functions, recoverable, posture,
    gap_statement: [...missing.map(l => ({ layer: l, why: 'absent' })), ...unknown.map(l => ({ layer: l, why: 'no-evidence' }))],
    severity: posture === 'not-recoverable' ? (dev.criticality === 'standard' ? 'high' : 'critical') : posture === 'thin' ? 'high' : posture === 'gaps' ? 'medium' : 'info' };
}

export function summarizeProfile(devices) {
  const layers = LAYERS.map(l => ({ id: l.id, function: l.fn, csf: l.csf, en: l.en, ar: l.ar, ...Object.fromEntries(STATES.map(s => [s, devices.filter(d => d.layers[l.id].state === s).length])) }));
  return { reference: REFERENCE, layers, devices: devices.length, defense_in_depth: devices.filter(d => d.posture === 'defense-in-depth').length, not_recoverable: devices.filter(d => d.posture === 'not-recoverable').length };
}
