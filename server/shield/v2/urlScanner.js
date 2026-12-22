// فحص الروابط: تحليل منهجي كامل (تصيّد، انتحال دومين، تحويلات، سكريبتات) + فحص مباشر اختياري آمن ضد SSRF.
import { buildVerdict } from './verdict.js';

// أشهر الدومينات المعتدى عليها في التصيّد (الموقع الرسمي مقابل الانتحال)
const BRAND_HOSTS = {
  'google': ['google.com', 'youtube.com', 'gmail.com'],
  'apple': ['apple.com', 'icloud.com'],
  'microsoft': ['microsoft.com', 'outlook.com', 'live.com', 'office.com'],
  'paypal': ['paypal.com'],
  'facebook': ['facebook.com', 'instagram.com', 'whatsapp.com', 'meta.com'],
  'samsung': ['samsung.com'],
  'whatsapp': ['whatsapp.com'],
  'binance': ['binance.com'],
  'amazon': ['amazon.com'],
  'netflix': ['netflix.com'],
  'bank': ['cibeg.com', 'nbe.com.eg', 'qnb.com', 'hsbc.com', 'anz.com', 'chase.com', 'bankofamerica.com']
};

// امتدادات بتتستخدم كتير في الهجمات (ليست خطيرة بذاتها — مؤشر بس)
const ABUSED_TLDS = ['xyz', 'top', 'club', 'work', 'click', 'link', 'live', 'online', 'site', 'buzz', 'rest', 'gq', 'tk', 'ml', 'cf', 'icu', 'cam', 'cfd', 'sbs', 'monster', 'lol', 'hair', 'beauty', 'quest', 'mom', 'bond', 'cyou', 'uno', 'beauty'];

const LURE_WORDS = [
  'login', 'verify', 'verification', 'update', 'secure', 'account', 'wallet', 'suspend', 'confirm', 'password',
  'otp', 'bonus', 'prize', 'winner', 'gift', 'free', 'unlock', 'recovery', 'billing', 'invoice', 'wallet',
  'تفعيل', 'تحقق', 'الحساب', 'الباسورد', 'كلمة السر', 'جايزه', 'جائزة', 'ربحت', 'الرصيد', 'محفظة', 'عرض', 'خصم'
];

const LURE_TLDS_AR = /\.(eg|sa|ae|kw|qa)$/i;

// حماية SSRF: منع الوصول لعناوين داخلية/بيانات سحابية من أي فحص مباشر
export function isBlockedHost(hostname) {
  const h = String(hostname || '').toLowerCase().replace(/\.$/, '');
  if (!h) return true;
  if (h === 'localhost' || h.endsWith('.localhost') || h.endsWith('.local') || h.endsWith('.internal')) return true;
  const m = h.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (m) {
    const [a, b] = [+m[1], +m[2]];
    if (a === 0 || a === 10 || a === 127 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127)) return true;
    if (a >= 224) return true;
  }
  if (h.includes(':') || h.startsWith('[')) return true; // IPv6 literal
  return false;
}

// التحليل المنهجي للرابط نفسه (بدون أي وصل بره)
export function urlFindings(raw) {
  const findings = [];
  const attackTypes = new Set();
  const add = (key, weight, detail, ar, en) => findings.push({ key, weight, detail, ar, en });

  let u = null;
  try { u = new URL(String(raw || '').trim()); } catch (_) {}
  if (!u) {
    add('bad-url', 40, String(raw || '').slice(0, 120), 'الرابط غير صالح أو مش مكتمل', 'Invalid or incomplete URL');
    attackTypes.add('other');
    return { ok: false, normalized: null, findings, attackTypes: [...attackTypes] };
  }
  const host = u.hostname.toLowerCase();
  const full = u.href;
  const path = u.pathname + u.search;

  if (u.protocol !== 'https:' && u.protocol !== 'http:') {
    add('bad-scheme', 50, u.protocol, 'بروتوكول غير آمن أو غير معتاد', 'Unsafe or unusual protocol scheme');
    attackTypes.add('malicious-script');
    return { ok: true, normalized: u.href, findings, attackTypes: [...attackTypes] };
  }

  // انتحال دومين: الكلمة التجارية في الهوست بس الدومين الرسمي مختلف
  for (const [brand, offs] of Object.entries(BRAND_HOSTS)) {
    if (!host.includes(brand)) continue;
    const official = offs.some((o) => host === o || host.endsWith('.' + o));
    if (!official) {
      add('brand-impersonation', 30, host, `الهوست بيستخدم اسم «${brand}» من غير الدومين الرسمي`, `Host uses the «${brand}» name without the official domain`);
      attackTypes.add('phishing');
    }
  }

  // نسخ مقلّدة (homoglyph / punycode)
  if (/^xn--/.test(host) || /[\u0400-\u04FF\u0600-\u06FF\u3000-\u303F\uFF00-\uFFEF]/.test(host)) {
    add('homoglyph', 25, host, 'الهوست فيه حروف مقلّدة أو غير لاتينية (انتحال دومين)', 'Host contains lookalike/non-Latin characters (homoglyph attack)');
    attackTypes.add('homoglyph');
  }

  // IP literal
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(':')) {
    add('ip-host', 25, host, 'الرابط بيستخدم رقم IP بدل اسم دومين', 'URL uses an IP address instead of a domain name');
    attackTypes.add('phishing');
  }

  // بيانات مستخدم في الرابط (خدعة @)
  if (u.username || u.password) {
    add('userinfo', 35, u.username + '@', 'الرابط فيه بيانات مستخدم مخفية (خدعة @ الشائعة)', 'URL hides user-info before @ (classic trick)');
    attackTypes.add('phishing');
  }

  // فرع فرعي كتير
  const subs = host.split('.').length;
  if (subs > 5) {
    add('many-subdomains', 12, host, 'عدد الفروع الفرعية كبير (أسلوب إخفاء الدومين الحقيقي)', 'Excessive subdomains (real domain hiding technique)');
    attackTypes.add('phishing');
  }

  // امتداد دومين مستخدم في الهجمات
  const tld = host.split('.').pop();
  if (ABUSED_TLDS.includes(tld)) {
    add('abused-tld', 10, '.' + tld, 'امتداد دومين من أشهر الامتدادات المستخدمة في الهجمات', 'TLD commonly abused in attacks');
    attackTypes.add('phishing');
  }

  // http بدون تشفير
  if (u.protocol === 'http:') {
    add('no-tls', 8, 'http://', 'الرابط بدون تشفير (http)', 'Unencrypted link (http)');
  }

  // كلمات إغراء
  const lowAll = decodeURIComponent(full.toLowerCase().replace(/\+/g, ' ')).slice(0, 2000);
  const hits = LURE_WORDS.filter((w) => lowAll.includes(w));
  if (hits.length >= 2) {
    add('lure-words', 15, hits.slice(0, 5).join(', '), 'الرابط فيه كلمات إغراء شائعة في التصيّد', 'URL contains common phishing lure words');
    attackTypes.add('scam');
  } else if (hits.length === 1) {
    add('lure-words', 6, hits[0], 'الرابط فيه كلمة إغراء شائعة في التصيّد', 'URL contains a common phishing lure word');
    attackTypes.add('scam');
  }

  // تشفير مبالغ فيه أو إخفاء
  const enc = (full.match(/%/g) || []).length;
  if (enc > 8) {
    add('over-encoding', 12, enc + ' encodings', 'تشفير مبالغ فيه في الرابط (محاولة إخفاء)', 'Excessive URL encoding (hiding attempt)');
  }
  if (full.length > 220) {
    add('long-url', 6, full.length + ' chars', 'الرابط طويل بشكل غير معتاد', 'Unusually long URL');
  }
  if (/%40|%2f%2f/i.test(u.search)) {
    add('nested-trick', 10, decodeURIComponent(u.search.slice(0, 100)), 'خلال الرابط فيه محاولة تضليل (تحويلات مخفية)', 'URL contains redirect/obfuscation tricks');
    attackTypes.add('open-redirect');
  }

  // باراميتر تحويل مفتوح
  const redirectParams = ['url', 'u', 'r', 'redirect', 'next', 'return', 'continue', 'goto', 'link', 'target', 'dest'];
  for (const p of redirectParams) {
    const v = u.searchParams.get(p);
    if (v && /^https?:\/\//i.test(v)) {
      try {
        const t = new URL(v);
        if (t.hostname !== host) {
          add('open-redirect', 18, p + '=' + t.hostname, 'فيه تحويل مفتوح لدومين تاني', 'Open redirect parameter pointing to another domain');
          attackTypes.add('open-redirect');
        }
      } catch (_) {}
    }
  }

  // المنفذ
  if (u.port && u.port !== '80' && u.port !== '443') {
    add('odd-port', 8, u.port, 'منفذ غير معتاد في الرابط', 'Unusual port in URL');
  }

  return { ok: true, normalized: u.href, findings, attackTypes: [...attackTypes] };
}

// الفحص المباشر (اختياري): يجيب الصفحة بإشارات SSRF وحدود صارمة
export async function probeUrl(raw, fetchFn) {
  const findings = [];
  const attackTypes = new Set();
  let u = null;
  try { u = new URL(String(raw || '').trim()); } catch (_) { return { findings, attackTypes: [] }; }
  if (!/^https?:$/.test(u.protocol)) return { findings, attackTypes: [] };
  if (isBlockedHost(u.hostname)) {
    findings.push({ key: 'ssrf-blocked', weight: 40, detail: u.hostname, ar: 'الرابط لعنوان داخلي محظور (محاولة استكشاف)', en: 'URL targets a blocked internal address (probe attempt)' });
    return { findings, attackTypes: ['ssrf-probe'] };
  }

  const doFetch = fetchFn || fetch;
  let current = u;
  const chain = [];
  try {
    for (let hop = 0; hop < 3; hop++) {
      if (isBlockedHost(current.hostname)) {
        findings.push({ key: 'ssrf-redirect', weight: 40, detail: current.hostname, ar: 'التحويل بيودي لعنوان داخلي محظور', en: 'Redirect leads to a blocked internal address' });
        attackTypes.add('ssrf-probe');
        break;
      }
      const res = await doFetch(current.href, {
        method: 'GET', redirect: 'manual',
        headers: { 'User-Agent': 'DoozShield/1.0 (+https://doozfixphone.fahdooz.workers.dev)', 'Accept': 'text/html,application/xhtml+xml' },
        signal: AbortSignal.timeout(5000)
      });
      chain.push(current.hostname + ' → ' + res.status);
      if ([301, 302, 303, 307, 308].includes(res.status)) {
        const loc = res.headers.get('Location');
        if (!loc) break;
        try { current = new URL(loc, current.href); } catch (_) { break; }
        continue;
      }
      const ct = res.headers.get('Content-Type') || '';
      if (ct.includes('text/html') && res.body) {
        const html = await res.text().catch(() => '');
        const page = html.slice(0, 200000);
        if (/<input[^>]+type=["']?password/i.test(page)) {
          findings.push({ key: 'password-form', weight: 14, detail: current.hostname, ar: 'الصفحة فيها حقل كلمة سر (تأكد إنها الصفحة الرسمية)', en: 'Page has a password field (verify it is the official site)' });
          attackTypes.add('phishing');
        }
        const obf = (page.match(/eval\s*\(|document\.write\s*\(\s*unescape|fromCharCode/gi) || []).length;
        if (obf >= 3) {
          findings.push({ key: 'obfuscated-js', weight: 18, detail: obf + ' hits', ar: 'سكريبتات مخفّاة أو مشفّرة بشكل مشبوه', en: 'Obfuscated or heavily encoded scripts' });
          attackTypes.add('malicious-script');
        }
        if (/<iframe[^>]+src=["']https?:\/\//i.test(page) || /display\s*:\s*none[^>]*iframe/i.test(page)) {
          findings.push({ key: 'hidden-iframe', weight: 12, detail: current.hostname, ar: 'إطارات مخفية بتحمل محتوى بره', en: 'Hidden iframes loading external content' });
          attackTypes.add('malicious-script');
        }
      }
      break;
    }
  } catch (e) {
    findings.push({ key: 'probe-failed', weight: 4, detail: String(e && e.message || 'timeout').slice(0, 80), ar: 'الرابط ما استجابش للفحص المباشر (ممكن يكون محجوب أو بطيء)', en: 'URL did not respond to direct probe (may be down or slow)' });
  }

  if (chain.length > 1) {
    findings.push({ key: 'redirect-chain', weight: 8, detail: chain.join(' | ').slice(0, 200), ar: 'الرابط بيحوّل أكتر من مرة', en: 'URL redirects multiple times' });
    attackTypes.add('open-redirect');
  }
  return { findings, attackTypes: [...attackTypes], chain };
}

// القواعد الخارجية (من الباحث): tld / keyword / host
function rulesFindings(rules, url) {
  const findings = [];
  const attackTypes = new Set();
  const host = (() => { try { return new URL(url).hostname.toLowerCase(); } catch (_) { return ''; } })();
  const low = String(url).toLowerCase();
  for (const r of rules || []) {
    if (r.kind === 'tld' && host.endsWith('.' + String(r.value).toLowerCase())) {
      findings.push({ key: 'rule-tld', weight: 15, detail: r.value, ar: 'الدومين من نوع مُضاف حديثًا لقاعدة التهديدات (' + (r.note || 'باحث الشيلد') + ')', en: 'TLD recently added to the threat database (' + (r.note || 'shield researcher') + ')' });
      attackTypes.add('phishing');
    } else if (r.kind === 'keyword' && low.includes(String(r.value).toLowerCase())) {
      findings.push({ key: 'rule-keyword', weight: 12, detail: r.value, ar: 'الرابط فيه نمط مُضاف حديثًا لقاعدة التهديدات', en: 'URL matches a pattern recently added to the threat database' });
      attackTypes.add('scam');
    } else if (r.kind === 'host' && host.includes(String(r.value).toLowerCase())) {
      findings.push({ key: 'rule-host', weight: 35, detail: r.value, ar: 'الهوست مطابق لنمط هجوم مُضاف لقاعدة التهديدات', en: 'Host matches an attack pattern in the threat database' });
      attackTypes.add('malware');
    }
  }
  return { findings, attackTypes: [...attackTypes] };
}

// المسار الكامل: منهجي + قواعد + (فحص مباشر اختياري بعد موافقة صريحة).
// probeFn هو بوابة الأمان في الـroute؛ لا يتصل العميل أو هذا المودول بعنوان مباشرة.
export async function scanUrl(raw, { probe = false, rules = [], probeFn } = {}) {
  const base = urlFindings(raw);
  const rf = rulesFindings(rules, base.normalized || String(raw || ''));
  let pf = { findings: [], attackTypes: [] };
  if (probe && base.ok && base.normalized) {
    if (typeof probeFn !== 'function') throw new TypeError('A consented probe adapter is required.');
    pf = await probeFn(base.normalized);
  }
  const findings = [...base.findings, ...rf.findings, ...pf.findings];
  const attackTypes = [...base.attackTypes, ...rf.attackTypes, ...pf.attackTypes];
  return buildVerdict({
    subject: base.normalized || String(raw || '').slice(0, 200),
    kind: 'url',
    findings,
    attackTypes,
    meta: { probed: !!probe, chain: pf.chain || [] }
  });
}
