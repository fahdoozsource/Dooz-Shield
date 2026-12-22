import { boundedText } from '../contract.js';
import { addRules, getRules, getThreats, saveResearchReport, saveThreats } from './store.js';
import { selfAudit } from './guardian.js';
import { withKvFallback } from './kv.js';

const MAX_SOURCE_BYTES = 2 * 1024 * 1024;
const MAX_SOURCE_ITEMS = 200;
const SOURCES = [
  { id: 'cisa-kev', kind: 'cisa', url: 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json' },
  { id: 'urlhaus', kind: 'url-list', url: 'https://urlhaus-api.abuse.ch/v1/urls/recent/' },
  { id: 'openphish', kind: 'url-list', url: 'https://openphish.com/feed.txt' },
  { id: 'nvd', kind: 'nvd', url: 'https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=12&keywordSearch=android' },
];

async function fetchText(url, fetchImpl) {
  if (typeof fetchImpl !== 'function') throw new Error('fetch unavailable');
  const response = await fetchImpl(url, {
    method: 'GET',
    redirect: 'error',
    signal: AbortSignal.timeout(8000),
    headers: { Accept: 'application/json,text/plain', 'User-Agent': 'DoozShield-Researcher/2.0' },
  });
  if (!response.ok) throw new Error(`HTTP ${response.status}`);
  const declared = Number(response.headers.get('content-length') || 0);
  if (declared > MAX_SOURCE_BYTES) throw new Error('source too large');
  if (!response.body?.getReader) {
    const buffer = await response.arrayBuffer();
    if (buffer.byteLength > MAX_SOURCE_BYTES) throw new Error('source too large');
    return new TextDecoder().decode(buffer);
  }
  const reader = response.body.getReader();
  const chunks = [];
  let size = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > MAX_SOURCE_BYTES) throw new Error('source too large');
      chunks.push(value);
    }
  } finally {
    await reader.cancel().catch(() => {});
  }
  const bytes = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder().decode(bytes);
}

function localizedThreat(input) {
  const title = boundedText(input.title || input.id || 'Security threat', 200);
  const what = boundedText(input.what || input.description || '', 600);
  const defense = boundedText(input.defense || 'راجع المصدر الرسمي وطبّق التحديث الأمني.', 600);
  const type = boundedText(input.type || 'other', 40);
  return {
    title,
    type,
    severity: ['low', 'medium', 'high', 'critical'].includes(input.severity) ? input.severity : 'medium',
    what,
    defense,
    title_ar: boundedText(input.title_ar || title, 200),
    title_en: boundedText(input.title_en || title, 200),
    what_ar: boundedText(input.what_ar || what, 600),
    what_en: boundedText(input.what_en || what, 600),
    defense_ar: boundedText(input.defense_ar || defense, 600),
    defense_en: boundedText(input.defense_en || defense, 600),
    source: boundedText(input.source || 'Dooz Shield', 160),
    added: Number(input.added) || Date.now(),
    translation_status: input.translation_status || 'unavailable',
  };
}

function threat(input) {
  return localizedThreat(input);
}

export function parseKevText(text) {
  let data;
  try { data = JSON.parse(text); } catch (_) { return []; }
  const items = Array.isArray(data.vulnerabilities) ? data.vulnerabilities.slice(0, 25) : [];
  return items.map((item) => threat({
    id: item.cveID,
    title: `${item.cveID || 'CVE'}: ${item.vendorProject || ''} ${item.product || ''}`.trim(),
    type: 'vulnerability',
    severity: 'critical',
    what: item.shortDescription || item.vulnerabilityName || '',
    defense: `حدّث ${item.vendorProject || ''} ${item.product || ''} فورًا — الثغرة دي مستغلّة فعليًا في هجمات حقيقية.`,
    defense_en: `Update ${item.vendorProject || ''} ${item.product || ''} immediately; this vulnerability is known to be exploited.`,
    source: 'CISA KEV',
    added: Date.parse(item.dateAdded) || Date.now(),
    translation_status: 'partial',
  }));
}

function urlsFromText(text) {
  const urls = new Set();
  for (const line of String(text || '').split(/\r?\n/).slice(0, MAX_SOURCE_ITEMS * 4)) {
    const match = line.match(/https?:\/\/[^\s]+/i);
    if (!match) continue;
    try {
      const url = new URL(match[0].replace(/[),;]+$/, ''));
      if (['http:', 'https:'].includes(url.protocol) && url.hostname) urls.add(url.toString());
    } catch (_) {
      // Never visit a URL from a feed.
    }
  }
  return [...urls].slice(0, MAX_SOURCE_ITEMS);
}

export function parseUrlList(text, sourceId = 'urlhaus') {
  const threats = [];
  const rules = [];
  const tldCounts = new Map();
  for (const value of urlsFromText(text).slice(0, sourceId === 'openphish' ? 300 : 400)) {
    const url = new URL(value);
    const host = url.hostname.toLowerCase();
    if (!host) continue;
    const tld = host.split('.').pop();
    if (tld) tldCounts.set(tld, (tldCounts.get(tld) || 0) + 1);
    threats.push(threat({
      id: `${sourceId}-${host}${url.pathname}`,
      title: `${sourceId === 'openphish' ? 'Phishing' : 'Malware'} URL (${host})`,
      type: sourceId === 'openphish' ? 'phishing' : 'malware',
      severity: 'high',
      what: `Entry published in the ${sourceId === 'openphish' ? 'OpenPhish' : 'URLhaus'} feed.`,
      defense: 'احجب الروابط المشابهة وانتبه للرسائل اللي بتوصلك بالروابط دي.',
      defense_en: 'Block similar links and be cautious with messages containing them.',
      source: sourceId === 'openphish' ? 'OpenPhish' : 'URLhaus',
      translation_status: 'partial',
    }));
    rules.push({ kind: 'host', value: host, note: `${sourceId} feed host`, severity: 'high', source: sourceId });
  }
  for (const [tld, count] of [...tldCounts.entries()].sort((a, b) => b[1] - a[1]).slice(0, 6)) {
    if (count >= 8) rules.push({ kind: 'tld', value: tld, note: 'Repeated feed TLD', severity: 'high', source: sourceId });
  }
  return { threats: threats.slice(0, 20), rules: rules.slice(0, 25) };
}

export function parseNvd(text) {
  let data;
  try { data = JSON.parse(text); } catch (_) { return []; }
  const items = Array.isArray(data.vulnerabilities) ? data.vulnerabilities.slice(0, 12) : [];
  return items.map((wrapper) => {
    const item = wrapper.cve || {};
    const description = Array.isArray(item.descriptions)
      ? item.descriptions.find((entry) => entry.lang === 'en')?.value || ''
      : '';
    return threat({
      id: item.id,
      title: item.id || 'NVD vulnerability',
      type: 'vulnerability',
      severity: 'medium',
      what: description,
      defense: 'راجع التحديث الأمني للمنتج المصاب وطبّقه.',
      defense_en: 'Review and apply the security update for the affected product.',
      source: 'NVD',
      translation_status: 'partial',
    });
  });
}

export function distillRules(threats) {
  const rules = [];
  for (const item of threats || []) {
    if (!['phishing', 'scam'].includes(item.type)) continue;
    const words = String(item.title || '').toLowerCase().match(/[a-z\u0600-\u06FF]{5,18}/g) || [];
    for (const word of [...new Set(words)].slice(0, 2)) {
      rules.push({ kind: 'keyword', value: word, note: item.title, severity: 'medium', source: item.source });
    }
  }
  return rules.slice(0, 20);
}

export function mergeTranslations(items, translations) {
  for (const translation of translations || []) {
    const item = items[Number(translation?.i)];
    if (!item) continue;
    for (const field of ['title_ar', 'title_en', 'what_ar', 'what_en', 'defense_ar', 'defense_en']) {
      if (typeof translation[field] === 'string' && translation[field].trim()) {
        item[field] = boundedText(translation[field], 600);
      }
    }
    item.translation_status = 'translated';
  }
  return items;
}

export async function shieldDailyResearch(env, { fetchImpl = globalThis.fetch, sources = SOURCES } = {}) {
  env = withKvFallback(env);
  const report = { ok: true, at: Date.now(), sources: {}, threatsAdded: 0, rulesAdded: 0, errors: [] };
  const allThreats = [];
  const allRules = [];
  for (const source of sources) {
    try {
      const text = await fetchText(source.url, fetchImpl);
      let threats = [];
      let rules = [];
      if (source.kind === 'cisa') threats = parseKevText(text);
      else if (source.kind === 'nvd') threats = parseNvd(text);
      else if (source.kind === 'url-list') {
        const parsed = parseUrlList(text, source.id);
        threats = parsed.threats;
        rules = parsed.rules;
      } else throw new Error('unsupported source');
      allThreats.push(...threats);
      allRules.push(...rules);
      report.sources[source.id] = threats.length;
    } catch (error) {
      report.sources[source.id] = 'error';
      report.errors.push(`${source.id}: ${String(error?.message || 'error').slice(0, 80)}`);
    }
  }
  try {
    const old = (await getThreats(env).catch(() => [])).filter((item) => !item.title_ar).slice(0, 12);
    const pool = allThreats.concat(old);
    await saveThreats(env, pool);
    report.threatsNew = allThreats.length;
    const result = await addRules(env, allRules.concat(distillRules(allThreats)));
    report.rulesAdded = result.added;
    report.rulesTotal = result.total;
  } catch (error) {
    report.errors.push(`store: ${String(error?.message || 'error').slice(0, 80)}`);
  }
  try { report.audit = selfAudit(env); } catch (error) {
    report.errors.push(`audit: ${String(error?.message || 'error').slice(0, 80)}`);
  }
  report.ok = report.errors.length === 0;
  await saveResearchReport(env, report);
  return report;
}

export { SOURCES as DEFAULT_RESEARCH_SOURCES };
