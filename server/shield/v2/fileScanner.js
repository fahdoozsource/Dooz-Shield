// Static file and APK-part analysis. No file is executed and no raw bytes are returned.
import { buildVerdict } from './verdict.js';

export const MAX_FILE = 5 * 1024 * 1024;
export const MAX_MANIFEST_SAMPLE = 2 * 1024 * 1024;
export const MAX_DEX_SAMPLE = 1536 * 1024; // 1.5 MiB per DEX sample
export const MAX_CERT_SAMPLE = 128 * 1024;
export const MAX_DEX_SAMPLES = 2;
export const MAX_CERT_SAMPLES = 2;
export const MAX_ZIP_ENTRIES = 1500;

const HIGH_PERMS = {
  SEND_SMS: 'إرسال رسائل SMS',
  READ_SMS: 'قراءة رسائل SMS',
  RECEIVE_SMS: 'استقبال رسائل SMS (سرقة OTP)',
  RECEIVE_MMS: 'استقبال MMS',
  READ_CALL_LOG: 'قراءة سجل المكالمات',
  WRITE_CALL_LOG: 'تعديل سجل المكالمات',
  PROCESS_OUTGOING_CALLS: 'اعتراض المكالمات الصادرة',
  BIND_ACCESSIBILITY_SERVICE: 'خدمة إمكانية الوصول (تحكّم كامل بالشاشة)',
  BIND_DEVICE_ADMIN: 'مدير الجهاز',
  SYSTEM_ALERT_WINDOW: 'نوافذ منبثقة فوق التطبيقات',
  REQUEST_INSTALL_PACKAGES: 'تثبيت تطبيقات أخرى',
  MANAGE_EXTERNAL_STORAGE: 'تحكم كامل في التخزين',
  READ_CONTACTS: 'قراءة جهات الاتصال',
  WRITE_CONTACTS: 'تعديل جهات الاتصال',
  RECORD_AUDIO: 'تسجيل الصوت',
  READ_PHONE_STATE: 'قراءة حالة الهاتف (IMEI)',
  ANSWER_PHONE_CALLS: 'الرد على المكالمات',
};
const MED_PERMS = {
  INTERNET: 'الإنترنت',
  RECEIVE_BOOT_COMPLETED: 'التشغيل عند الإقلاع',
  WAKE_LOCK: 'إبقاء الجهاز مستيقظًا',
  FOREGROUND_SERVICE: 'خدمة أمامية دائمة',
  WRITE_SETTINGS: 'تعديل إعدادات النظام',
  READ_EXTERNAL_STORAGE: 'قراءة التخزين',
  REQUEST_IGNORE_BATTERY_OPTIMIZATIONS: 'تجاوز توفير البطارية',
  QUERY_ALL_PACKAGES: 'الاستعلام عن كل التطبيقات المثبتة',
};
const DEX_DANGER = [
  { re: /\/system\/bin\/su|\/system\/xbin\/su|Superuser\.apk|magisk|kernelsu/gi, key: 'root-tool', weight: 12, ar: 'أدوات صلاحيات الجذر (root) داخل التشفير', en: 'Root-tool strings inside the binary', attack: 'riskware' },
  { re: /Runtime\.getRuntime\(\)\.exec|pm install|am start|sms send/gi, key: 'shell-exec', weight: 20, ar: 'أوامر تشغيل نظام / تثبيت / إرسال SMS', en: 'System-exec / install / SMS-send commands', attack: 'trojan' },
  { re: /frida|xposed|substrate|cydia/gi, key: 'hook-tool', weight: 8, ar: 'أدوات تعديل/حقن معروفة', en: 'Known hooking/tampering tools', attack: 'riskware' },
  { re: /https?:\/\/(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?/g, key: 'raw-ip-url', weight: 12, ar: 'روابط بأرقام IP مباشرة (قيادة تحكم محتملة)', en: 'Raw-IP URLs (possible command & control)', attack: 'trojan' },
  { re: /airpush|leadbolt|applovin|startapp|inmobi/gi, key: 'ad-sdk', weight: 8, ar: 'شبكات إعلانات متطفلة معروفة', en: 'Known aggressive ad networks', attack: 'adware' },
  { re: /accessibility_service|performGlobalAction|dispatchGesture/gi, key: 'a11y-abuse', weight: 15, ar: 'استخدام خدمة إمكانية الوصول للتحكم بالشاشة', en: 'Accessibility-service screen control', attack: 'spyware' },
  { re: /getDeviceId|getImei|getSubscriberId|getLine1Number/gi, key: 'id-harvest', weight: 10, ar: 'جمع معرّفات الجهاز (IMEI/رقم الهاتف)', en: 'Device-ID harvesting (IMEI/phone number)', attack: 'spyware' },
];

export async function sha256Hex(bytes) {
  const input = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const digest = await crypto.subtle.digest('SHA-256', input);
  return [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, '0')).join('');
}

function u16(bytes, offset) { return bytes[offset] | (bytes[offset + 1] << 8); }
function u32(bytes, offset) { return (bytes[offset] | (bytes[offset + 1] << 8) | (bytes[offset + 2] << 16) | (bytes[offset + 3] << 24)) >>> 0; }
function concat(chunks, length) {
  const output = new Uint8Array(length);
  let offset = 0;
  for (const chunk of chunks) { output.set(chunk, offset); offset += chunk.byteLength; }
  return output;
}

async function inflateRawBounded(bytes, cap) {
  if (typeof DecompressionStream !== 'function') return { data: null, truncated: false };
  try {
    const stream = new Blob([bytes]).stream().pipeThrough(new DecompressionStream('deflate-raw'));
    const reader = stream.getReader();
    const chunks = [];
    let length = 0;
    let truncated = false;
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (length + value.byteLength > cap) {
        const remaining = Math.max(0, cap - length);
        if (remaining > 0) chunks.push(value.subarray(0, remaining));
        length = cap;
        truncated = true;
        break;
      }
      chunks.push(value);
      length += value.byteLength;
    }
    await reader.cancel().catch(() => {});
    return { data: concat(chunks, length), truncated };
  } catch (_) {
    return { data: null, truncated: false };
  }
}

/** Parse a bounded ZIP snapshot. Decompression is capped per extracted part. */
export async function parseZip(bytes) {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const out = {
    isZip: false, entries: [], entryCount: 0, manifest: null, dex: [], certs: [],
    hasLib: false, partial: false, manifestTruncated: false,
  };
  const start = Math.max(0, b.length - 65_557);
  let eocd = -1;
  for (let offset = b.length - 22; offset >= start; offset -= 1) {
    if (b[offset] === 0x50 && b[offset + 1] === 0x4b && b[offset + 2] === 0x05 && b[offset + 3] === 0x06) {
      eocd = offset;
      break;
    }
  }
  if (eocd < 0) return out;
  out.isZip = true;
  const count = u16(b, eocd + 10);
  out.entryCount = count;
  if (count > MAX_ZIP_ENTRIES) out.partial = true;
  let offset = u32(b, eocd + 16);
  for (let index = 0; index < count && offset + 46 <= b.length; index += 1) {
    if (u32(b, offset) !== 0x02014b50) { out.partial = true; break; }
    const method = u16(b, offset + 10);
    const compressedSize = u32(b, offset + 20);
    const uncompressedSize = u32(b, offset + 24);
    const nameLength = u16(b, offset + 28);
    const extraLength = u16(b, offset + 30);
    const commentLength = u16(b, offset + 32);
    const localOffset = u32(b, offset + 42);
    const nameStart = offset + 46;
    const next = nameStart + nameLength + extraLength + commentLength;
    if (next > b.length) { out.partial = true; break; }
    const name = new TextDecoder('utf-8').decode(b.subarray(nameStart, nameStart + nameLength));
    if (index < MAX_ZIP_ENTRIES) out.entries.push({ name, size: uncompressedSize, compressed: compressedSize, method });

    const isManifest = name === 'AndroidManifest.xml' && !out.manifest;
    const isDex = /^classes\d*\.dex$/.test(name) && out.dex.length < MAX_DEX_SAMPLES;
    const isCert = /^META-INF\/.+\.(RSA|DSA|EC)$/i.test(name) && out.certs.length < MAX_CERT_SAMPLES;
    if (isManifest || isDex || isCert) {
      const cap = isManifest ? MAX_MANIFEST_SAMPLE : isDex ? MAX_DEX_SAMPLE : MAX_CERT_SAMPLE;
      let extracted = { data: null, truncated: false };
      if (localOffset + 30 <= b.length && u32(b, localOffset) === 0x04034b50) {
        const localNameLength = u16(b, localOffset + 26);
        const localExtraLength = u16(b, localOffset + 28);
        const dataStart = localOffset + 30 + localNameLength + localExtraLength;
        const dataEnd = dataStart + compressedSize;
        if (dataEnd <= b.length) {
          const raw = b.subarray(dataStart, dataEnd);
          if (method === 0) {
            extracted = {
              data: raw.subarray(0, Math.min(raw.length, cap)),
              truncated: raw.length > cap || uncompressedSize > cap,
            };
          } else if (method === 8) {
            extracted = await inflateRawBounded(raw, cap);
            if (uncompressedSize > cap) extracted.truncated = true;
          }
        } else out.partial = true;
      } else out.partial = true;
      if (isManifest) {
        out.manifest = extracted.data;
        out.manifestTruncated = extracted.truncated;
      } else if (isDex) {
        out.dex.push({ name, data: extracted.data, truncated: extracted.truncated });
      } else {
        out.certs.push({ name, data: extracted.data, truncated: extracted.truncated });
      }
      if (extracted.truncated) out.partial = true;
    } else if (/^lib\/.+\.so$/i.test(name)) out.hasLib = true;
    offset = next;
  }
  return out;
}

export function extractPermissionStrings(data) {
  if (!data?.length) return [];
  const found = new Set();
  const expression = /[a-z][a-z0-9_]*(?:\.[a-z0-9_]+)+\.permission\.[A-Z_0-9]+|android\.permission\.[A-Z_0-9]+/g;
  const utf16 = [];
  for (let index = 0; index + 1 < data.length; index += 2) {
    const value = data[index] | (data[index + 1] << 8);
    utf16.push(value >= 0x20 && value < 0x7f ? String.fromCharCode(value) : '\u0000');
  }
  for (const match of utf16.join('').matchAll(expression)) found.add(match[0].toUpperCase());
  const utf8 = new TextDecoder('latin1').decode(data);
  for (const match of utf8.matchAll(expression)) found.add(match[0].toUpperCase());
  return [...found];
}

export function dexStrings(data) {
  if (!data?.length) return { urls: [], danger: [], sampleText: '' };
  const sampleText = new TextDecoder('latin1').decode(data.subarray(0, Math.min(data.length, MAX_DEX_SAMPLE)));
  const urls = [...new Set([...sampleText.matchAll(/https?:\/\/[^\s"'<>\\]{4,120}/g)].map((match) => match[0]))].slice(0, 40);
  const danger = [];
  for (const rule of DEX_DANGER) {
    const hits = sampleText.match(rule.re);
    if (hits?.length) danger.push({ ...rule, count: hits.length, sample: String(hits[0]).slice(0, 60) });
  }
  return { urls, danger, sampleText };
}

function permissionFindings(permissions) {
  const findings = [];
  const attackTypes = new Set();
  const high = permissions.filter((permission) => HIGH_PERMS[permission.split('.').pop()]);
  const medium = permissions.filter((permission) => MED_PERMS[permission.split('.').pop()]);
  if (high.length) {
    findings.push({
      key: 'high-perms', weight: Math.min(45, high.length * 15), detail: high.slice(0, 8).join(', '),
      ar: `صلاحيات عالية الخطورة: ${high.slice(0, 4).map((permission) => HIGH_PERMS[permission.split('.').pop()] || permission).join('، ')}`,
      en: `High-risk permissions: ${high.slice(0, 4).map((permission) => permission.split('.').pop()).join(', ')}`,
    });
    if (high.some((permission) => /SMS/.test(permission))) attackTypes.add('trojan');
    if (high.some((permission) => /ACCESSIBILITY|CALL_LOG|CONTACTS|PHONE_STATE/.test(permission))) attackTypes.add('spyware');
    if (!attackTypes.size) attackTypes.add('riskware');
  }
  if (medium.length) {
    findings.push({
      key: 'med-perms', weight: Math.min(12, medium.length * 3), detail: medium.slice(0, 8).join(', '),
      ar: `صلاحيات متوسطة الخطورة (${medium.length})`, en: `Medium-risk permissions (${medium.length})`,
    });
    if (!attackTypes.size && medium.length >= 6) attackTypes.add('riskware');
  }
  return { findings, attackTypes: [...attackTypes] };
}

function rulesFindings(rules, permissions, dexText) {
  const findings = [];
  const attackTypes = new Set();
  for (const rule of rules || []) {
    if (!rule || typeof rule.value !== 'string') continue;
    if (rule.kind === 'perm' && permissions.some((permission) => permission.endsWith(rule.value.toUpperCase()))) {
      findings.push({ key: 'rule-perm', weight: 12, detail: rule.value, ar: 'صلاحية مضافة لقاعدة التهديدات', en: 'Permission added to the threat database' });
      attackTypes.add('riskware');
    } else if (rule.kind === 'string' && dexText.includes(rule.value)) {
      findings.push({ key: 'rule-string', weight: 25, detail: rule.value, ar: 'نمط برمجي خبيث مضاف لقاعدة التهديدات', en: 'Malware pattern added to the threat database' });
      attackTypes.add('malware');
    }
  }
  return { findings, attackTypes: [...attackTypes] };
}

function hashFindings(rules, sha) {
  if (!sha) return { findings: [], attackTypes: [] };
  const findings = [];
  const attackTypes = new Set();
  for (const rule of rules || []) {
    const type = rule?.type || rule?.kind;
    if (!['sha256', 'hash'].includes(type) || String(rule.value || '').toLowerCase() !== sha.toLowerCase()) continue;
    findings.push({
      key: 'rule-sha256', weight: 100, detail: `SHA-256 matched ${rule.source || 'local rule'}`,
      ar: 'بصمة SHA-256 مطابقة لقاعدة تهديد محلية', en: 'SHA-256 matched a local threat rule',
    });
    attackTypes.add('malware');
  }
  return { findings, attackTypes: [...attackTypes] };
}

async function apkVerdict({
  name, size, sha, permissions, dexInfo, certs, entryCount, rules, sampled, partial,
  hasManifest = false, hasDex = false, manifestTruncated = false, entriesTruncated = false,
}) {
  const findings = [];
  const attackTypes = new Set();
  const add = (key, weight, detail, ar, en) => findings.push({ key, weight, detail, ar, en });
  const hash = hashFindings(rules, sha);
  findings.push(...hash.findings);
  hash.attackTypes.forEach((type) => attackTypes.add(type));
  const permissionResult = permissionFindings(permissions);
  findings.push(...permissionResult.findings);
  permissionResult.attackTypes.forEach((type) => attackTypes.add(type));

  if (!certs.length) {
    add('unsigned', 10, 'no META-INF signature', 'التطبيق من غير توقيع ظاهر (أقل موثوقية)', 'App has no visible signature (less trustworthy)');
  }
  for (const cert of certs.slice(0, MAX_CERT_SAMPLES)) {
    if (!cert.data?.length) continue;
    const fingerprint = await sha256Hex(cert.data);
    const suffix = cert.truncated ? ' (sample)' : '';
    add(
      cert.truncated ? 'signature-sample' : 'signature', 0,
      `${cert.name} sha256:${fingerprint.slice(0, 16)}${suffix}`,
      `بصمة توقيع التطبيق${suffix}: ${fingerprint.slice(0, 24)}`,
      `Signing-certificate fingerprint${suffix}: ${fingerprint.slice(0, 24)}`,
    );
  }
  for (const danger of dexInfo.danger) {
    add(danger.key, danger.weight, `${danger.count || 1} hits`, danger.ar, danger.en);
    attackTypes.add(danger.attack);
  }
  const sms = permissions.some((permission) => /\.SEND_SMS$|\.READ_SMS$|\.RECEIVE_SMS$/.test(permission));
  const exec = dexInfo.danger.some((danger) => danger.key === 'shell-exec');
  if (sms && exec) {
    add('behavior-chain', 18, 'SMS perms + exec commands', 'سلسلة سلوك خبيثة: صلاحيات رسائل + أوامر تنفيذ (تروجان)', 'Malicious behavior chain: SMS permissions + exec commands (trojan)');
    attackTypes.add('trojan');
  }
  const externalRules = rulesFindings(rules, permissions, dexInfo.sampleText || '');
  findings.push(...externalRules.findings);
  externalRules.attackTypes.forEach((type) => attackTypes.add(type));

  const isPartial = sampled || !!(partial || manifestTruncated || entriesTruncated || certs.some((cert) => cert.truncated));
  if (sampled && !hasManifest && !hasDex) {
    add('insufficient-samples', 30, 'no manifest or DEX sample', 'ما وصلش Manifest أو عيّنة DEX؛ النتيجة غير كافية', 'No manifest or DEX sample was supplied; the result is insufficient');
    attackTypes.add('other');
  }
  if (sampled) {
    add('sampled-scan', 0, 'client-extracted parts', 'التحليل: عيّنات محلية فقط — الملف الكامل ما اتبعتش وما اتخزنش', 'Analysis: local samples only — the full file was never uploaded or stored');
  }
  if (isPartial) {
    add('partial-scan', 0, 'bounded samples', 'النتيجة جزئية بسبب حدود العيّنات', 'Partial result because of bounded samples');
  }
  return buildVerdict({
    subject: String(name || 'file').slice(0, 200),
    kind: 'file',
    findings,
    attackTypes: [...attackTypes],
    meta: {
      sha256: sha || 'غير متاح',
      sha256_source: sha ? (sampled ? 'client-local' : 'server') : 'unavailable',
      size: size || 0,
      apk: true,
      entries: entryCount,
      entryCount,
      sampled: !!sampled,
      partial: isPartial,
      permissions: permissions.slice(0, 30),
      urls: dexInfo.urls.slice(0, 10),
    },
  });
}

export async function scanFile(bytes, name, { rules = [] } = {}) {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  if (b.length > MAX_FILE) {
    return buildVerdict({
      subject: String(name || 'file'), kind: 'file',
      findings: [{ key: 'too-big', weight: 0, detail: `${b.length} bytes`, ar: 'الملف أكبر من حد 5MB', en: 'File exceeds the 5MB limit' }],
      attackTypes: [], meta: { sampled: false, partial: false },
    });
  }
  const sha = await sha256Hex(b);
  const findings = [];
  const attackTypes = new Set();
  const add = (key, weight, detail, ar, en) => findings.push({ key, weight, detail, ar, en });
  const hash = hashFindings(rules, sha);
  findings.push(...hash.findings);
  hash.attackTypes.forEach((type) => attackTypes.add(type));
  const isZip = b[0] === 0x50 && b[1] === 0x4b;
  const isDex = b[0] === 0x64 && b[1] === 0x65 && b[2] === 0x78;
  const isElf = b[0] === 0x7f && b[1] === 0x45 && b[2] === 0x4c && b[3] === 0x46;
  const isPdf = b[0] === 0x25 && b[1] === 0x50 && b[2] === 0x44 && b[3] === 0x46;

  if (isZip) {
    const zip = await parseZip(b);
    if (zip.manifest && zip.dex.length) {
      const permissions = extractPermissionStrings(zip.manifest);
      const dexInfo = { urls: [], danger: [], sampleText: '' };
      for (const dex of zip.dex.slice(0, MAX_DEX_SAMPLES)) {
        const info = dexStrings(dex.data);
        dexInfo.urls.push(...info.urls);
        dexInfo.danger.push(...info.danger);
        if (!dexInfo.sampleText) dexInfo.sampleText = info.sampleText;
      }
      return apkVerdict({
        name, size: b.length, sha, permissions, dexInfo, certs: zip.certs,
        entryCount: zip.entryCount || zip.entries.length, rules, sampled: false,
        partial: zip.partial, manifestTruncated: zip.manifestTruncated, entriesTruncated: zip.partial,
      });
    }
    if (zip.entries.length) add('zip-plain', 4, `${zip.entries.length} entries`, `ملف ZIP عادي (${zip.entries.length} عنصر)`, `Plain ZIP archive (${zip.entries.length} entries)`);
  } else if (isDex) {
    const info = dexStrings(b);
    add('standalone-dex', 25, 'DEX file', 'ملف DEX مستقل من مصدر غير معروف', 'Standalone DEX file from an unknown source');
    attackTypes.add('riskware');
    for (const danger of info.danger) {
      add(danger.key, danger.weight, `${danger.count || 1} hits`, danger.ar, danger.en);
      attackTypes.add(danger.attack);
    }
  } else if (isElf) {
    add('native-binary', 15, 'ELF binary', 'ملف تنفيذي أصلي — لا تشغّله من مصدر غير رسمي', 'Native executable — do not run from an unofficial source');
    attackTypes.add('riskware');
  } else if (isPdf) {
    add('pdf', 2, 'PDF', 'ملف PDF — انتبه للروابط جواه', 'PDF file — beware of links inside');
  } else {
    add('unknown-type', 3, String(name || '').slice(0, 60), 'نوع ملف غير معروف — تأكد من المصدر', 'Unknown file type — verify the source');
  }
  const externalRules = rulesFindings(rules, [], new TextDecoder('latin1').decode(b.subarray(0, Math.min(b.length, 512 * 1024))));
  findings.push(...externalRules.findings);
  externalRules.attackTypes.forEach((type) => attackTypes.add(type));
  return buildVerdict({
    subject: String(name || 'file').slice(0, 200), kind: 'file', findings, attackTypes: [...attackTypes],
    meta: { sha256: sha, sha256_source: 'server', size: b.length, apk: false, entries: 0, sampled: false, partial: false, permissions: [], urls: [] },
  });
}

export async function scanApkParts(parts, name, { rules = [] } = {}) {
  const input = parts || {};
  const sha = /^[a-f0-9]{64}$/i.test(String(input.sha256 || '')) ? String(input.sha256).toLowerCase() : '';
  const entryCount = Number(input.entryCount ?? (input.entries || []).length) || 0;
  // Hash matching is deliberately first; a known malicious hash does not need
  // to inspect or trust any executable sample.
  const hashMatch = hashFindings(rules, sha);
  if (hashMatch.findings.length) {
    return buildVerdict({
      subject: String(name || 'file').slice(0, 200),
      kind: 'file',
      findings: [
        ...hashMatch.findings,
        { key: 'sampled-scan', weight: 0, detail: 'client-local SHA-256 match', ar: 'مطابقة محلية لبصمة SHA-256', en: 'Local SHA-256 match' },
        { key: 'partial-scan', weight: 0, detail: 'hash matched before sampling', ar: 'النتيجة جزئية: طابقت البصمة قبل تحليل العيّنات', en: 'Partial result: hash matched before sample analysis' },
      ],
      attackTypes: hashMatch.attackTypes,
      meta: {
        sha256: sha, sha256_source: 'client-local', size: Number(input.size) || 0,
        apk: true, entries: entryCount, entryCount, sampled: true, partial: true,
        hashMatched: true, permissions: [], urls: [],
      },
    });
  }
  const permissions = extractPermissionStrings(input.manifest);
  const dexInfo = { urls: [], danger: [], sampleText: '' };
  for (const dex of (input.dex || []).slice(0, MAX_DEX_SAMPLES)) {
    const info = dexStrings(dex.data);
    dexInfo.urls.push(...info.urls);
    dexInfo.danger.push(...info.danger);
    if (!dexInfo.sampleText) dexInfo.sampleText = info.sampleText;
  }
  return apkVerdict({
    name,
    size: Number(input.size) || 0,
    sha,
    permissions,
    dexInfo,
    certs: (input.certs || []).slice(0, MAX_CERT_SAMPLES),
    entryCount,
    rules,
    sampled: true,
    hasManifest: !!input.manifest,
    hasDex: (input.dex || []).length > 0,
    partial: input.partial === true,
    manifestTruncated: input.manifestTruncated === true || input.manifest?.truncated === true,
    entriesTruncated: input.entriesTruncated === true,
  });
}

export { HIGH_PERMS, MED_PERMS };
