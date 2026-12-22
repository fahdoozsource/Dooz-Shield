import { withKvFallback } from './kv.js';

const DEFAULT_VERSION_URL = 'https://doozfixphone.fahdooz.workers.dev/api/version';
const CACHE_TTL = 30 * 60;
const MAX_UPDATES = 4;

function parseVersion(value) {
  const match = String(value || '').match(/^v?(\d+)\.(\d+)\.(\d+)(?:[-+].*)?$/i);
  return match ? [Number(match[1]), Number(match[2]), Number(match[3])] : null;
}

function compareVersions(left, right) {
  const a = parseVersion(left);
  const b = parseVersion(right);
  if (!a || !b) return 0;
  for (let index = 0; index < 3; index += 1) {
    if (a[index] !== b[index]) return a[index] - b[index];
  }
  return 0;
}

function normalizeApp(raw, base) {
  if (!raw || typeof raw !== 'object') return null;
  const publishedAt = typeof raw.publishedAt === 'string' ? raw.publishedAt : '';
  const version = typeof raw.version === 'string' ? raw.version : '';
  const apkUrl = typeof raw.apkUrl === 'string' ? raw.apkUrl : '';
  let validUrl = false;
  try {
    const parsed = new URL(apkUrl);
    validUrl = parsed.protocol === 'https:' && parsed.hostname === 'github.com';
  } catch (_) { /* unavailable */ }
  return {
    publishedAt: publishedAt || 'غير متاح',
    version: version || 'غير متاح',
    apkUrl: validUrl ? apkUrl : 'غير متاح',
    notes: typeof raw.notes === 'string' ? raw.notes.slice(0, 2000) : '',
    notes_ar: typeof raw.notes_ar === 'string' ? raw.notes_ar.slice(0, 2000) : '',
    notes_en: typeof raw.notes_en === 'string' ? raw.notes_en.slice(0, 2000) : '',
    source: base || DEFAULT_VERSION_URL,
  };
}

function publicApp(raw, base) {
  const app = normalizeApp(raw, base);
  if (!app) return null;
  return {
    publishedAt: app.publishedAt,
    version: app.version,
    apkUrl: app.apkUrl,
    notes: app.notes || app.notes_ar || app.notes_en,
    notes_ar: app.notes_ar,
    notes_en: app.notes_en,
  };
}

async function readBoundedText(response) {
  const cap = 1024 * 1024;
  if (!response.body?.getReader) {
    const buffer = await response.arrayBuffer();
    if (buffer.byteLength > cap) throw new Error('version response too large');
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
      if (size > cap) throw new Error('version response too large');
      chunks.push(value);
    }
  } finally {
    await reader.cancel().catch(() => {});
  }
  const bytes = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength; }
  return new TextDecoder().decode(bytes);
}

async function fetchVersion(env, options) {
  const fetchImpl = options.fetchImpl || globalThis.fetch;
  const source = options.versionUrl || env.VERSION_URL || DEFAULT_VERSION_URL;
  if (typeof fetchImpl !== 'function') throw new Error('offline');
  const response = await fetchImpl(source, {
    method: 'GET',
    redirect: 'error',
    signal: AbortSignal.timeout(8000),
    headers: { Accept: 'application/json' },
  });
  if (!response.ok) throw new Error(`version HTTP ${response.status}`);
  const length = Number(response.headers.get('content-length') || 0);
  if (length > 1024 * 1024) throw new Error('version response too large');
  const text = await readBoundedText(response);
  const data = JSON.parse(text);
  const app = normalizeApp(data.app, source);
  if (!app) throw new Error('version app unavailable');
  return {
    brain: {
      version: typeof data.brain?.version === 'string' ? data.brain.version.slice(0, 40) : 'غير متاح',
      updated_at: typeof data.brain?.updated_at === 'string' ? data.brain.updated_at.slice(0, 40) : 'غير متاح',
      notes_ar: Array.isArray(data.brain?.notes_ar)
        ? data.brain.notes_ar.slice(0, 20).map((note) => String(note).slice(0, 1000))
        : typeof data.brain?.notes_ar === 'string' ? [data.brain.notes_ar.slice(0, 1000)] : [],
      notes_en: Array.isArray(data.brain?.notes_en)
        ? data.brain.notes_en.slice(0, 20).map((note) => String(note).slice(0, 1000))
        : typeof data.brain?.notes_en === 'string' ? [data.brain.notes_en.slice(0, 1000)] : [],
    },
    app,
  };
}

export async function versionPayload(env, options = {}) {
  const { fetchImpl, force = false, allowNetwork = true } = options;
  env = withKvFallback(env);
  const now = Date.now();
  const cached = await env.FEEDBACK.get('shield:version', 'json').catch(() => null);
  if (!force && cached && now - Number(cached.cachedAt || 0) < CACHE_TTL * 1000) {
    return { ...cached.payload, cached: true };
  }
  if (allowNetwork === false) {
    return cached?.payload ? { ...cached.payload, cached: true } : { ok: false, reason: 'offline' };
  }
  try {
    const payload = await fetchVersion(env, { ...options, fetchImpl });
    const app = payload.app;
    const previous = cached?.payload?.app;
    const updates = [];
    if (previous) {
      if ((app.publishedAt && previous.publishedAt && app.publishedAt !== previous.publishedAt) ||
          compareVersions(app.version, previous.version) > 0) {
        updates.push({
          ar: `نسخة تطبيق جديدة: ${app.version}`,
          en: `New app version: ${app.version}`,
          publishedAt: app.publishedAt,
        });
      }
      if (app.notes_ar !== previous.notes_ar || app.notes_en !== previous.notes_en) {
        updates.push({ ar: 'ملاحظات الشيلد اتحدثت', en: 'Shield notes were updated' });
      }
    }
    const result = {
      brain: payload.brain,
      app: publicApp(app, payload.app.source),
      updates: updates.slice(0, MAX_UPDATES),
      checkedAt: now,
      cachedAt: now,
    };
    await env.FEEDBACK.put('shield:version', JSON.stringify({ cachedAt: now, payload: result }), { expirationTtl: CACHE_TTL });
    return result;
  } catch (_) {
    // Offline failures are intentionally silent to the user.
    return cached?.payload ? { ...cached.payload, cached: true } : { ok: false, reason: 'offline' };
  }
}

export { compareVersions, fetchVersion, normalizeApp, CACHE_TTL };
