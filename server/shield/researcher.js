import { boundedText } from './contract.js';

const MAX_SOURCE_BYTES = 2 * 1024 * 1024;
const MAX_SOURCE_ITEMS = 200;

export const DEFAULT_RESEARCH_SOURCES = [
  {
    id: 'cisa-kev',
    kind: 'cisa',
    url: 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
  },
  {
    id: 'urlhaus',
    kind: 'url-list',
    url: 'https://urlhaus.abuse.ch/downloads/text/',
  },
  {
    id: 'openphish',
    kind: 'url-list',
    url: 'https://openphish.com/feed.txt',
  },
  {
    id: 'nvd',
    kind: 'nvd',
    url: 'https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=20',
  },
];

async function fetchText(url, fetchImpl, timeoutMs = 8000) {
  if (typeof fetchImpl !== 'function') throw new Error('fetch unavailable');
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetchImpl(url, {
      method: 'GET',
      redirect: 'error',
      signal: controller.signal,
      headers: { Accept: 'application/json,text/plain', 'User-Agent': 'DoozShield-Researcher/1.0' },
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
  } finally {
    clearTimeout(timer);
  }
}

function threat({ id, source, sourceUrl, type, severity, title, evidence = {} }) {
  return {
    id: boundedText(id, 160),
    source: boundedText(source, 80),
    sourceUrl: boundedText(sourceUrl, 300),
    type: boundedText(type, 60),
    severity: boundedText(severity, 20).toUpperCase(),
    title: boundedText(title, 240),
    evidence,
    at: new Date().toISOString(),
  };
}

function parseCisa(text, source) {
  const data = JSON.parse(text);
  const items = Array.isArray(data.vulnerabilities) ? data.vulnerabilities.slice(0, MAX_SOURCE_ITEMS) : [];
  return items.map((item) => threat({
    id: `cisa-${item.cveID || 'unknown'}`,
    source: 'CISA KEV',
    sourceUrl: source.url,
    type: 'vulnerability',
    severity: String(item.knownRansomwareCampaignUse).toLowerCase() === 'known' ? 'HIGH' : 'MEDIUM',
    title: item.vulnerabilityName || item.cveID || 'Known exploited vulnerability',
    evidence: {
      cve: boundedText(item.cveID, 40),
      vendor: boundedText(item.vendorProject, 100),
      product: boundedText(item.product, 100),
      dateAdded: boundedText(item.dateAdded, 30),
    },
  }));
}

function parseNvd(text, source) {
  const data = JSON.parse(text);
  const items = Array.isArray(data.vulnerabilities) ? data.vulnerabilities.slice(0, MAX_SOURCE_ITEMS) : [];
  return items.map((wrapper) => {
    const item = wrapper.cve || {};
    const description = Array.isArray(item.descriptions)
      ? item.descriptions.find((entry) => entry.lang === 'en')?.value || ''
      : '';
    return threat({
      id: `nvd-${item.id || 'unknown'}`,
      source: 'NVD',
      sourceUrl: source.url,
      type: 'vulnerability',
      severity: 'MEDIUM',
      title: item.id || 'NVD vulnerability',
      evidence: { cve: boundedText(item.id, 40), description: boundedText(description, 500) },
    });
  });
}

function urlsFromText(text) {
  const urls = new Set();
  for (const line of text.split(/\r?\n/).slice(0, MAX_SOURCE_ITEMS * 4)) {
    const match = line.match(/https?:\/\/[^\s]+/i);
    if (!match) continue;
    try {
      const url = new URL(match[0].replace(/[),;]+$/, ''));
      if (['http:', 'https:'].includes(url.protocol) && url.hostname) urls.add(url.toString());
    } catch {
      // Ignore malformed feed rows; never execute or fetch the listed URL.
    }
  }
  return [...urls].slice(0, MAX_SOURCE_ITEMS);
}

function parseUrlList(text, source) {
  return urlsFromText(text).map((value) => {
    const url = new URL(value);
    const sourceName = source.id === 'urlhaus' ? 'URLhaus' : 'OpenPhish';
    return {
      item: threat({
        id: `${source.id}-${url.hostname}-${url.pathname}`,
        source: sourceName,
        sourceUrl: source.url,
        type: 'phishing-url',
        severity: 'HIGH',
        title: `${sourceName} feed entry`,
        evidence: { hostname: url.hostname },
      }),
      rule: {
        type: 'domain',
        value: url.hostname.toLowerCase(),
        verdict: 'SUSPICIOUS',
        source: sourceName,
        active: true,
        reviewRequired: true,
      },
    };
  });
}

/**
 * Fetches only hard-coded public feeds and stores normalized, bounded metadata.
 * No listed URL is visited and no feed text is executed. Exact domain rules from
 * URL reputation feeds are marked SUSPICIOUS and reviewRequired, never automatic
 * proof of malware.
 */
export async function runResearch({
  store,
  fetchImpl = globalThis.fetch,
  sources = DEFAULT_RESEARCH_SOURCES,
} = {}) {
  if (!store) throw new TypeError('A shield store is required.');
  const report = {
    lastResearchAt: new Date().toISOString(),
    sources: [],
    threatsAdded: 0,
    rulesAdded: 0,
  };
  for (const source of sources) {
    try {
      const text = await fetchText(source.url, fetchImpl);
      let threats = [];
      let rules = [];
      if (source.kind === 'cisa') threats = parseCisa(text, source);
      else if (source.kind === 'nvd') threats = parseNvd(text, source);
      else if (source.kind === 'url-list') {
        const parsed = parseUrlList(text, source);
        threats = parsed.map((entry) => entry.item);
        rules = parsed.map((entry) => entry.rule);
      } else throw new Error('unsupported source');
      for (const item of threats) {
        if (await store.saveThreat(item)) report.threatsAdded += 1;
      }
      for (const rule of rules) {
        if (await store.saveRule(rule)) report.rulesAdded += 1;
      }
      report.sources.push({ id: source.id, status: 'ok', items: threats.length, rules: rules.length });
    } catch {
      report.sources.push({ id: source.id, status: 'error', code: 'UPSTREAM_ERROR' });
    }
  }
  await store.setResearchStatus(report);
  return report;
}
