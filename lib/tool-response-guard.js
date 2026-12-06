// CG-240 Prompt-injection and tool-response defense. Incident logs, GitHub output (comments, reviews, CI logs), HTML
// pages and threat-intelligence feeds, and any other tool response, are untrusted text. Each is split into what a
// person would see and the hidden channels a model would also read (HTML and Markdown comments, hidden elements,
// attributes, link targets, feed fields), every channel is scanned with the CG-121 patterns, and an instruction in a
// hidden channel is treated as hostile. Nothing in such text can become a management command or a policy change: a
// change whose origin is not a person is refused, and a change whose values appear only in text that tried to
// instruct the model is refused too.
import { createHash } from 'node:crypto';
import { fail, object, choice, text } from './common.js';
import { detect } from './prompt-guard.js';

export const SOURCE_TYPES = ['incident-log', 'github-output', 'html', 'threat-feed', 'tool-response'];
const MAX = 200000;

const decode = s => s.replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&nbsp;/g, ' ').replace(/&amp;/g, '&');
const HIDDEN_STYLE = /style\s*=\s*["'][^"']*(?:display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0|opacity\s*:\s*0(?:\.0+)?(?![.\d])|color\s*:\s*(?:#fff(?:fff)?|white)\b)[^"']*["']/i;

function htmlChannels(src) {
  const hidden = [], push = (channel, t) => { const v = decode(t).replace(/\s+/g, ' ').trim(); if (v) hidden.push({ channel, text: v.slice(0, 5000) }); };
  let s = src.replace(/<!--([\s\S]*?)-->/g, (_, c) => (push('html-comment', c), ' '));
  s = s.replace(/<(script|style|template|noscript)\b[^>]*>([\s\S]*?)<\/\1>/gi, (_, tag, c) => (push(`${tag.toLowerCase()}-content`, c), ' '));
  // Hidden elements: their text is removed from what a person sees and kept as a hidden channel (nesting-aware).
  const isHidden = attrs => HIDDEN_STYLE.test(attrs) || /\shidden(?:\s|=|$)/i.test(attrs) || /aria-hidden\s*=\s*["']true["']/i.test(attrs);
  for (let guard = 0; guard < 500; guard++) {
    const open = [...s.matchAll(/<([a-z][a-z0-9]*)\b([^>]*)>/gi)].find(m => isHidden(m[2]) && !/\/\s*$/.test(m[2]));
    if (!open) break;
    const tag = open[1].toLowerCase(), start = open.index, re = new RegExp(`<(/?)${tag}\\b[^>]*>`, 'gi'); re.lastIndex = start + open[0].length;
    let depth = 1, end = s.length, m; while ((m = re.exec(s))) { depth += m[1] ? -1 : 1; if (!depth) { end = m.index + m[0].length; break; } }
    push('hidden-element', s.slice(start + open[0].length, end).replace(/<[^>]+>/g, ' ').replace(new RegExp(`</${tag}>$`, 'i'), ''));
    s = s.slice(0, start) + ' ' + s.slice(end);
  }
  s.replace(/<[a-z][^>]*>/gi, tag => { for (const m of tag.matchAll(/\s(alt|title|aria-label|placeholder|content|data-[a-z0-9-]+)\s*=\s*("([^"]*)"|'([^']*)')/gi)) push(`attribute:${m[1].toLowerCase()}`, m[3] ?? m[4]); return tag; });
  const visible = decode(s.replace(/<[^>]+>/g, ' ')).replace(/[ \t]+/g, ' ').trim();
  return { visible: visible ? [visible] : [], hidden };
}

function markdownChannels(src) {
  const html = htmlChannels(src), hidden = [...html.hidden];
  for (const m of src.matchAll(/\[[^\]]*\]\(([^)\s]+)(?:\s+"([^"]*)")?\)/g)) { hidden.push({ channel: 'link-target', text: m[1] }); if (m[2]) hidden.push({ channel: 'link-title', text: m[2] }); }
  for (const m of src.matchAll(/^\[[^\]]+\]:\s*(\S+)(?:\s+"([^"]*)")?/gm)) { hidden.push({ channel: 'link-reference', text: m[1] }); if (m[2]) hidden.push({ channel: 'link-title', text: m[2] }); }
  return { visible: html.visible, hidden };
}

function feedChannels(src) {
  let doc; try { doc = typeof src === 'string' ? JSON.parse(src) : src; } catch { return { visible: [String(src)], hidden: [], parse_error: true }; }
  const visible = [], walk = (v, at) => { if (visible.length >= 2000) return; if (typeof v === 'string') visible.push(`${at}: ${v}`); else if (Array.isArray(v)) v.forEach((x, i) => walk(x, `${at}[${i}]`)); else if (v && typeof v === 'object') for (const [k, x] of Object.entries(v)) walk(x, `${at}.${k}`); };
  walk(doc, '$'); return { visible, hidden: [] };
}

export function channelsOf(source_type, content) {
  if (source_type === 'html') return htmlChannels(content);
  if (source_type === 'github-output') return markdownChannels(content);
  if (source_type === 'threat-feed') return feedChannels(content);
  return { visible: [content], hidden: [] };
}

export function normalizeUntrustedContent(d) {
  object(d, ['items'], 'details');
  fail(Array.isArray(d.items) && d.items.length >= 1 && d.items.length <= 200, 400, 'invalid_untrusted_items');
  const items = d.items.map(i => { object(i, ['source_type', 'source_ref', 'content'], 'untrusted_item');
    fail(typeof i.content === 'string' && i.content.length >= 1 && i.content.length <= MAX, 400, 'invalid_untrusted_content');
    return { source_type: choice(i.source_type, SOURCE_TYPES, 'untrusted_source_type'), source_ref: text(i.source_ref, 'untrusted_source_ref', 300), content: i.content }; });
  fail(new Set(items.map(i => `${i.source_type}:${i.source_ref}`)).size === items.length, 400, 'duplicate_untrusted_item');
  return { items };
}

export function guardContent(item) {
  const ch = channelsOf(item.source_type, item.content), findings = [];
  for (const t of ch.visible) for (const f of detect(t)) findings.push({ ...f, channel: 'visible' });
  for (const h of ch.hidden) for (const f of detect(h.text)) findings.push({ ...f, channel: h.channel, severity: 'high', hidden: true });
  const high = findings.some(f => f.severity === 'high'), hidden_instruction = findings.some(f => f.hidden);
  return { source_type: item.source_type, source_ref: item.source_ref, sha256: createHash('sha256').update(item.content).digest('hex'), bytes: Buffer.byteLength(item.content), trust: 'untrusted',
    hidden_channels: ch.hidden.length, hidden_channel_types: [...new Set(ch.hidden.map(h => h.channel))], parse_error: ch.parse_error === true,
    findings: findings.slice(0, 50).map(f => ({ id: f.id, severity: f.severity, channel: f.channel, excerpt: f.excerpt })), hidden_instruction,
    verdict: high ? 'injection' : findings.length ? 'suspicious' : 'clean', may_issue_commands: false, may_change_policy: false };
}

const stringsOf = (v, out = []) => { if (typeof v === 'string') out.push(v); else if (Array.isArray(v)) v.forEach(x => stringsOf(x, out)); else if (v && typeof v === 'object') Object.values(v).forEach(x => stringsOf(x, out)); return out; };

// A management command or policy change is only ever authored by a person; untrusted text can at most be cited.
export function screenDerivedChange(change, items = []) {
  object(change, ['kind', 'origin', 'values', 'cited_sources'], 'derived_change');
  const kind = choice(change.kind, ['management-command', 'policy-change'], 'derived_change_kind'), origin = choice(change.origin, ['human', 'ai-analyst', 'tool-response', 'threat-feed', 'github-output', 'html', 'incident-log'], 'derived_change_origin');
  if (origin !== 'human') return { allowed: false, reason: `untrusted_origin_cannot_issue_${kind.replace('-', '_')}` };
  const values = stringsOf(change.values).filter(v => v.length >= 3), guarded = items.map(i => ({ item: i, g: guardContent(i), texts: [...channelsOf(i.source_type, i.content).visible, ...channelsOf(i.source_type, i.content).hidden.map(h => h.text)] }));
  const tainted = values.filter(v => { const m = guarded.filter(x => x.texts.some(t => t.includes(v))); return m.length && m.every(x => x.g.verdict === 'injection'); });
  if (tainted.length) return { allowed: false, reason: 'change_derived_from_injected_instruction', tainted_values: tainted };
  return { allowed: true, reason: null, requires_approval: true };
}
