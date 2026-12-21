import { inspectApkBytes, sha256Hex } from './artifact.js';
import {
  MAX_FILE_BYTES,
  MAX_URL_LENGTH,
  ShieldError,
  boundedText,
  sanitizeFileName,
  sanitizeUrl,
} from './contract.js';

const LURE_TERMS = /(?:login|signin|verify|password|reset|account|wallet|airdrop|reward|bonus|claim|support)/i;
const REDIRECT_KEYS = new Set(['url', 'uri', 'redirect', 'next', 'return', 'returnurl', 'continue']);
const RAW_MARKERS = [
  'runtime.exec',
  'dexclassloader',
  'process.env',
  'cmd.exe',
  'powershell',
  'base64.decode',
  'child_process',
];
const BRANDS = [
  { token: 'google', official: ['google.com', 'accounts.google.com'] },
  { token: 'microsoft', official: ['microsoft.com', 'login.microsoftonline.com'] },
  { token: 'apple', official: ['apple.com', 'idmsa.apple.com'] },
  { token: 'facebook', official: ['facebook.com'] },
  { token: 'instagram', official: ['instagram.com'] },
  { token: 'whatsapp', official: ['whatsapp.com'] },
  { token: 'paypal', official: ['paypal.com'] },
  { token: 'binance', official: ['binance.com'] },
];

const RECOMMENDATIONS = {
  malicious: [
    { ar: 'لا تفتح الرابط أو لا تثبّت الملف. تحقق من المصدر الرسمي.', en: 'Do not open the link or install the file. Verify the official source.' },
    { ar: 'إذا أدخلت بيانات أو ثبّتت الملف، غيّر كلمات السر وافحص الجهاز من مصدر موثوق.', en: 'If you entered data or installed the file, change passwords and scan the device from a trusted source.' },
  ],
  suspicious: [
    { ar: 'اتعامل بحذر وتأكد من النطاق والمصدر قبل أي خطوة.', en: 'Be cautious and verify the domain and source before any step.' },
    { ar: 'لا تُدخل كلمات مرور أو بيانات دفع في هذه الصفحة.', en: 'Do not enter passwords or payment details on this page.' },
  ],
  deferred: [
    { ar: 'النتيجة محدودة: لم يتم فحص سمعة النطاق أو تشغيل الملف.', en: 'This result is limited: domain reputation was not checked and the file was not executed.' },
    { ar: 'تحقق من المصدر الرسمي قبل التحميل أو إدخال بيانات.', en: 'Verify the official source before downloading or entering data.' },
  ],
  error: [
    { ar: 'المدخل غير صالح أو الفحص غير مكتمل.', en: 'The input is invalid or the inspection is incomplete.' },
  ],
};

function finding(key, verdict, detail, source = 'local-heuristic') {
  return { key, verdict, detail: boundedText(detail), source: boundedText(source, 100) };
}

function recommendationsFor(verdict) {
  return RECOMMENDATIONS[verdict.toLowerCase()] || RECOMMENDATIONS.deferred;
}

function result({ subject, kind, findings, meta = {}, sha256 = null, size = null }) {
  const unique = [...new Map(findings.map((item) => [`${item.key}:${item.detail}`, item])).values()].slice(0, 20);
  const malicious = unique.some((item) => item.verdict === 'MALICIOUS');
  const suspicious = unique.some((item) => item.verdict === 'SUSPICIOUS');
  const verdict = malicious ? 'MALICIOUS' : suspicious ? 'SUSPICIOUS' : unique.some((item) => item.verdict === 'ERROR') ? 'ERROR' : 'DEFERRED';
  const severity = malicious ? 'CRITICAL' : suspicious ? 'HIGH' : verdict === 'ERROR' ? 'MEDIUM' : 'INFO';
  return {
    subject: boundedText(subject, 400),
    kind,
    verdict,
    severity,
    findings: unique,
    evidence: unique,
    recommendations: recommendationsFor(verdict),
    meta: {
      scope: 'server-local-heuristic',
      network: 'not_requested',
      execution: 'not_performed',
      ...meta,
    },
    ...(sha256 ? { sha256 } : {}),
    ...(size === null ? {} : { size }),
    at: new Date().toISOString(),
  };
}

function domainRuleMatches(rule, hostname) {
  if (rule.type !== 'domain' || rule.active === false) return false;
  const value = String(rule.value || rule.domain || '').toLowerCase().replace(/^\./, '').replace(/\.$/, '');
  if (!value) return false;
  return hostname === value || hostname.endsWith(`.${value}`);
}

function isPrivateIpv4(hostname) {
  const parts = hostname.split('.').map(Number);
  if (parts.length !== 4 || parts.some((part) => !Number.isInteger(part) || part < 0 || part > 255)) return false;
  const [a, b] = parts;
  return a === 0 || a === 10 || a === 127 || a === 169 && b === 254 ||
    a === 172 && b >= 16 && b <= 31 || a === 192 && b === 168 ||
    a === 100 && b >= 64 && b <= 127 || a === 198 && (b === 18 || b === 19);
}

export function assertPublicProbeUrl(input) {
  let url;
  try {
    url = input instanceof URL ? input : new URL(String(input));
  } catch {
    throw new ShieldError('INVALID_URL', 400);
  }
  const hostname = url.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  const privateName = hostname === 'localhost' || hostname.endsWith('.localhost') ||
    hostname.endsWith('.local') || hostname.endsWith('.internal') ||
    hostname === 'metadata.google.internal';
  const privateIpv6 = hostname.includes(':') && (hostname === '::1' || hostname.startsWith('fc') || hostname.startsWith('fd') || hostname.startsWith('fe8') || hostname.startsWith('fe9') || hostname.startsWith('fea') || hostname.startsWith('feb'));
  if (url.protocol !== 'https:' || url.username || url.password || privateName || privateIpv6 || isPrivateIpv4(hostname)) {
    throw new ShieldError('SSRF_BLOCKED', 403);
  }
  return url;
}

export function analyzeUrl(input, { rules = [] } = {}) {
  const raw = String(input ?? '').trim();
  if (!raw || raw.length > MAX_URL_LENGTH) throw new ShieldError('INVALID_URL', 400);
  let url;
  try {
    url = new URL(raw);
  } catch {
    return result({
      subject: sanitizeUrl(raw),
      kind: 'url',
      findings: [finding('INVALID_URL', 'ERROR', 'The URL is not valid.')],
    });
  }
  if (!['http:', 'https:'].includes(url.protocol) || !url.hostname) {
    return result({
      subject: sanitizeUrl(raw),
      kind: 'url',
      findings: [finding('UNSUPPORTED_URL_SCHEME', 'ERROR', 'Only HTTP and HTTPS URLs are supported.')],
    });
  }

  const hostname = url.hostname.toLowerCase().replace(/\.$/, '');
  const findings = [];
  if (url.protocol === 'http:') findings.push(finding('UNENCRYPTED_HTTP', 'SUSPICIOUS', 'The URL uses unencrypted HTTP.'));
  if (url.username || url.password) findings.push(finding('EMBEDDED_CREDENTIALS', 'SUSPICIOUS', 'The URL contains embedded credentials.'));
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(hostname) || hostname.includes(':')) {
    findings.push(finding('RAW_IP_HOST', 'SUSPICIOUS', 'The URL uses a raw IP address instead of a domain name.'));
  }
  if (hostname.includes('xn--')) findings.push(finding('PUNYCODE_HOST', 'SUSPICIOUS', 'The URL contains a punycode/IDN hostname that needs review.'));

  for (const rule of rules) {
    if (!domainRuleMatches(rule, hostname)) continue;
    const verdict = String(rule.verdict || 'SUSPICIOUS').toUpperCase() === 'MALICIOUS' ? 'MALICIOUS' : 'SUSPICIOUS';
    findings.push(finding(`RULE_${boundedText(rule.source || 'feed', 40)}`, verdict, `Matched ${hostname} in the ${boundedText(rule.source || 'rule feed', 60)} feed.`, rule.source));
  }

  const pathAndQuery = `${url.pathname}${url.search}`;
  if (LURE_TERMS.test(pathAndQuery)) {
    findings.push(finding('PHISHING_LURE_TERMS', 'SUSPICIOUS', 'The URL contains login, verification, wallet, or reward-related terms.'));
  }
  for (const [key, value] of url.searchParams.entries()) {
    if (!REDIRECT_KEYS.has(key.toLowerCase())) continue;
    try {
      const destination = new URL(value, url);
      if (['http:', 'https:'].includes(destination.protocol) && destination.hostname !== hostname) {
        findings.push(finding('EXTERNAL_REDIRECT_PARAMETER', 'SUSPICIOUS', `The ${key} parameter points to a different host.`));
      }
    } catch {
      findings.push(finding('INVALID_REDIRECT_PARAMETER', 'SUSPICIOUS', `The ${key} parameter is not a valid URL.`));
    }
  }
  for (const brand of BRANDS) {
    const official = brand.official.some((domain) => hostname === domain || hostname.endsWith(`.${domain}`));
    if (!official && hostname.includes(brand.token) && /(?:login|signin|verify|account|wallet)/i.test(url.pathname)) {
      findings.push(finding('BRAND_LOOKALIKE_REVIEW', 'SUSPICIOUS', `The hostname contains the ${brand.token} brand but is not an official domain.`));
    }
  }

  return result({
    subject: sanitizeUrl(url),
    kind: 'url',
    findings,
    meta: {
      hostname,
      protocol: url.protocol,
      rulesVersion: rules.length,
    },
  });
}

async function readProbeBody(response, maxBytes) {
  if (!response.body?.getReader) {
    const buffer = await response.arrayBuffer();
    return { bytesRead: buffer.byteLength, truncated: buffer.byteLength > maxBytes };
  }
  const reader = response.body.getReader();
  let bytesRead = 0;
  let truncated = false;
  try {
    while (bytesRead < maxBytes) {
      const { done, value } = await reader.read();
      if (done) break;
      const remaining = maxBytes - bytesRead;
      bytesRead += Math.min(value.byteLength, remaining);
      if (value.byteLength > remaining) {
        truncated = true;
        break;
      }
    }
    if (bytesRead === maxBytes) {
      const next = await reader.read();
      if (!next.done) truncated = true;
    }
  } finally {
    await reader.cancel().catch(() => {});
  }
  return { bytesRead, truncated };
}

/** Optional, consented probe. It returns metadata only and never returns page content. */
export async function probeUrl(input, {
  fetchImpl = globalThis.fetch,
  enabled = false,
  consent = false,
  timeoutMs = 5000,
  maxBytes = 16 * 1024,
} = {}) {
  if (!enabled) return { status: 'NETWORK_DISABLED' };
  if (!consent) return { status: 'CONSENT_REQUIRED' };
  const url = assertPublicProbeUrl(input);
  if (typeof fetchImpl !== 'function') throw new ShieldError('NETWORK_UNAVAILABLE', 503);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetchImpl(url.toString(), {
      method: 'GET',
      redirect: 'manual',
      signal: controller.signal,
      headers: { Accept: 'text/html,application/xhtml+xml', 'User-Agent': 'DoozShield-Probe/1.0' },
    });
    const location = response.headers.get('location');
    let redirectLocation = null;
    if (location) {
      try {
        redirectLocation = sanitizeUrl(new URL(location, url), { preservePath: true });
      } catch {
        redirectLocation = null;
      }
    }
    const body = await readProbeBody(response, maxBytes);
    return {
      status: 'INSPECTED',
      httpStatus: response.status,
      contentType: boundedText(response.headers.get('content-type'), 100),
      redirectLocation,
      ...body,
    };
  } catch (error) {
    if (error instanceof ShieldError) throw error;
    throw new ShieldError('UPSTREAM_ERROR', 502);
  } finally {
    clearTimeout(timer);
  }
}

function rawMarkers(bytes) {
  const sample = new TextDecoder('utf-8').decode(bytes.subarray(0, Math.min(bytes.length, 1024 * 1024))).toLowerCase();
  return RAW_MARKERS.filter((marker) => sample.includes(marker)).slice(0, 5);
}

export async function analyzeFile(input, fileName, { rules = [] } = {}) {
  const bytes = input instanceof Uint8Array ? input : new Uint8Array(input || []);
  const name = sanitizeFileName(fileName);
  if (bytes.byteLength === 0) {
    return result({ subject: name, kind: 'file', findings: [finding('EMPTY_FILE', 'ERROR', 'The selected file is empty.')], size: 0 });
  }
  if (bytes.byteLength > MAX_FILE_BYTES) throw new ShieldError('FILE_TOO_LARGE', 413);
  const sha256 = await sha256Hex(bytes);
  const findings = [];
  for (const rule of rules) {
    if (rule.type !== 'sha256' || rule.active === false) continue;
    if (String(rule.value || '').toLowerCase() !== sha256) continue;
    const verdict = String(rule.verdict || 'SUSPICIOUS').toUpperCase() === 'MALICIOUS' ? 'MALICIOUS' : 'SUSPICIOUS';
    findings.push(finding('RULE_SHA256', verdict, `Matched the SHA-256 rule from ${boundedText(rule.source || 'rule feed', 60)}.`, rule.source));
  }

  let structure = { valid: false, entries: 0, hasManifest: false };
  try {
    structure = inspectApkBytes(bytes);
  } catch {
    structure = { valid: false, entries: 0, hasManifest: false };
  }
  const looksLikeArchive = /\.(?:apk|zip)$/i.test(name) || bytes[0] === 0x50 && bytes[1] === 0x4b;
  if (looksLikeArchive && !structure.valid) {
    findings.push(finding('ARCHIVE_STRUCTURE_REVIEW', 'SUSPICIOUS', 'The ZIP/APK central directory or Android manifest could not be verified.'));
  }
  for (const marker of rawMarkers(bytes)) {
    findings.push(finding('RAW_MARKER_REVIEW', 'SUSPICIOUS', `A raw byte sample contains the marker ${marker}; compressed content was not decoded.`, 'local-byte-sample'));
  }

  return result({
    subject: name,
    kind: 'file',
    findings,
    sha256,
    size: bytes.byteLength,
    meta: {
      archive: structure,
      dex: 'unavailable',
      permissions: 'unavailable',
      rawSampleBytes: Math.min(bytes.byteLength, 1024 * 1024),
      rulesVersion: rules.length,
    },
  });
}
