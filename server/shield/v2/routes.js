import {
  MAX_JSON_BYTES,
  MAX_URL_LENGTH,
  ShieldError,
  constantTimeEqual,
  decodeBase64,
  jsonResponse,
  readJson,
  sanitizeFileName,
  shieldError,
} from '../contract.js';
import { isOwnerRequest } from '../owner.js';
import { probeUrl } from '../scanners.js';
import { scanUrl } from './urlScanner.js';
import {
  MAX_CERT_SAMPLE,
  MAX_DEX_SAMPLE,
  MAX_DEX_SAMPLES,
  MAX_MANIFEST_SAMPLE,
  scanApkParts,
  scanFile,
} from './fileScanner.js';
import {
  getAudit,
  getReport,
  getRules,
  getStatus,
  getThreats,
  listReports,
  saveReport,
} from './store.js';
import { shieldDailyResearch } from './researcher.js';
import { auditRequest, screenRequest } from './guardian.js';
import { rateLimited, tooMany } from './rateLimit.js';
import { withKvFallback } from './kv.js';
import { versionPayload } from './version.js';

function background(ctx, promise) {
  const safe = promise.catch(() => {});
  if (typeof ctx?.waitUntil === 'function') ctx.waitUntil(safe);
}

async function readBody(request) {
  try {
    return { data: await readJson(request) };
  } catch (error) {
    return { response: shieldError(error) };
  }
}

function blockedResponse(request, env, ctx, screening) {
  if (!screening.blocked) return null;
  background(ctx, auditRequest(request, env, {
    blocked: true,
    findings: screening.findings.map((finding) => finding.key),
  }));
  return jsonResponse({ error: 'forbidden', code: 'blocked' }, 403);
}

async function rulesFor(env) {
  return getRules(env).catch(() => []);
}

function configuredAppKey(env) {
  return String(env.APP_API_KEY || env.VITE_APP_KEY || env.DOOZ_SHIELD_APP_KEY || '');
}

function appAuthResponse(request, env) {
  const expected = configuredAppKey(env);
  if (!expected) return null;
  const supplied = request.headers.get('X-App-Key') || '';
  if (constantTimeEqual(supplied, expected)) return null;
  return jsonResponse({ error: 'unauthorized', code: 'app' }, 403);
}

async function saveScan(env, out, kind) {
  await saveReport(env, {
    subject: out.subject,
    kind,
    verdict: out.verdict,
    score: out.score,
    attack_types: out.attack_types,
    evidence: out.evidence,
    recommendations: out.recommendations,
    meta: out.meta,
  }).catch(() => {});
}

function decodePart(value, cap, field) {
  if (value == null || value === '') return null;
  if (typeof value !== 'string') throw new ShieldError('BAD_FILE', 400);
  let bytes;
  try { bytes = decodeBase64(value); } catch (_) { throw new ShieldError('BAD_FILE', 400); }
  if (bytes.byteLength > cap) throw new ShieldError('PART_TOO_LARGE', 413, field);
  return bytes;
}

export function parseApkParts(data) {
  const rawEntries = Array.isArray(data.entries) ? data.entries : [];
  const rawDex = Array.isArray(data.dex) ? data.dex : [];
  const rawCerts = Array.isArray(data.certs) ? data.certs : [];
  if (rawDex.length > MAX_DEX_SAMPLES || rawCerts.length > 2) {
    throw new ShieldError('PART_TOO_LARGE', 413);
  }
  const entries = rawEntries.slice(0, 1500).map((entry) => String(entry).slice(0, 200));
  const entryCount = data.entryCount == null ? entries.length : Number(data.entryCount);
  const size = data.size == null ? 0 : Number(data.size);
  if (!Number.isSafeInteger(size) || size < 0 || !Number.isSafeInteger(entryCount) || entryCount < 0) {
    throw new ShieldError('BAD_FILE', 400);
  }
  const dex = rawDex.slice(0, MAX_DEX_SAMPLES).map((part) => ({
    name: String(part?.name || 'classes.dex').slice(0, 60),
    data: decodePart(part?.data, MAX_DEX_SAMPLE, 'dex'),
    truncated: part?.truncated === true,
  })).filter((part) => part.data);
  const certs = rawCerts.slice(0, 2).map((part) => ({
    name: String(part?.name || 'cert').slice(0, 80),
    data: decodePart(part?.data, MAX_CERT_SAMPLE, 'cert'),
    truncated: part?.truncated === true,
  })).filter((part) => part.data);
  const parts = {
    size,
    sha256: String(data.sha256 || '').toLowerCase(),
    entries,
    entryCount,
    hasLib: data.hasLib === true,
    manifest: decodePart(data.manifest, MAX_MANIFEST_SAMPLE, 'manifest'),
    dex,
    certs,
    partial: true,
    manifestTruncated: data.manifestTruncated === true,
    entriesTruncated: data.entriesTruncated === true || rawEntries.length > 1500,
  };
  if (!parts.manifest && !parts.dex.length && !parts.entries.length) throw new ShieldError('BAD_FILE', 400);
  if (parts.sha256 && !/^[a-f0-9]{64}$/.test(parts.sha256)) throw new ShieldError('BAD_FILE', 400);
  return parts;
}

async function consentedProbe(raw, options) {
  const result = await probeUrl(raw, {
    enabled: options.allowLiveProbe === true,
    consent: true,
    fetchImpl: options.fetchImpl,
  });
  if (result.status !== 'INSPECTED') {
    return {
      findings: [{ key: 'probe-failed', weight: 4, detail: result.status, ar: 'الفحص المباشر غير مكتمل', en: 'Direct probe incomplete' }],
      attackTypes: [],
      chain: [],
    };
  }
  const chain = result.redirectLocation ? [result.redirectLocation] : [];
  return {
    findings: chain.length ? [{
      key: 'redirect-chain', weight: 8, detail: chain.join(' | ').slice(0, 200),
      ar: 'الرابط بيحوّل أكتر من مرة', en: 'URL redirects multiple times',
    }] : [],
    attackTypes: chain.length ? ['open-redirect'] : [],
    chain,
  };
}

export async function handleV2Shield(request, inputEnv, ctx, url, options = {}) {
  const env = withKvFallback(inputEnv);
  const path = url.pathname;
  const ownerOnly = path === '/api/shield/audit' || path === '/api/shield/research';
  if (ownerOnly && !isOwnerRequest(request, env)) {
    return jsonResponse({ error: 'unauthorized', code: 'owner' }, 401);
  }
  const appOnly = (
    (['/api/shield/reports', '/api/shield/report', '/api/shield/rules'].includes(path) && request.method === 'GET') ||
    (['/api/shield/scan-url', '/api/shield/scan-file', '/api/shield/scan-apk'].includes(path) && request.method === 'POST')
  );
  if (appOnly) {
    const authResponse = appAuthResponse(request, env);
    if (authResponse) return authResponse;
  }

  if (path === '/api/version' && request.method === 'GET') {
    const result = await versionPayload(env, options);
    return result?.ok === false ? jsonResponse({ ok: false, reason: 'unavailable' }, 503) : jsonResponse(result);
  }
  if (path === '/api/shield/threats' && request.method === 'GET') {
    return jsonResponse({ items: await getThreats(env) });
  }
  if (path === '/api/shield/status' && request.method === 'GET') {
    const status = await getStatus(env);
    const lastResearch = Number(status.lastResearchAt) || 0;
    if (!lastResearch || Date.now() - lastResearch > 24 * 60 * 60 * 1000) {
      background(ctx, (async () => {
        const lock = await env.FEEDBACK.get('shield:research_lock');
        if (lock && Date.now() - Number(lock) < 30 * 60 * 1000) return;
        await env.FEEDBACK.put('shield:research_lock', String(Date.now()), { expirationTtl: 3600 });
        await shieldDailyResearch(env, options);
      })());
    }
    return jsonResponse(status);
  }
  if (path === '/api/shield/reports' && request.method === 'GET') {
    return jsonResponse({ items: await listReports(env) });
  }
  if (path === '/api/shield/report' && request.method === 'GET') {
    const report = await getReport(env, url.searchParams.get('id'));
    return report ? jsonResponse(report) : jsonResponse({ error: 'not found', code: 'no_report' }, 404);
  }
  if (path === '/api/shield/audit' && request.method === 'GET') {
    return jsonResponse({ items: await getAudit(env) });
  }
  if (path === '/api/shield/rules' && request.method === 'GET') {
    return jsonResponse({ items: await getRules(env) });
  }
  if (path === '/api/shield/research' && request.method === 'POST') {
    try { return jsonResponse(await shieldDailyResearch(env, options)); } catch (_) {
      return jsonResponse({ ok: false, reason: 'research_failed' }, 503);
    }
  }

  if (['/api/shield/scan-url', '/api/shield/scan-file', '/api/shield/scan-apk'].includes(path) && request.method === 'POST') {
    if (rateLimited(request, 'shieldScan')) return tooMany();
    const { data, response } = await readBody(request);
    if (response) return response;
    const name = sanitizeFileName(data.name || 'file');
    const screening = screenRequest(request, path === '/api/shield/scan-url' ? String(data.url || '') : name);
    const blocked = blockedResponse(request, env, ctx, screening);
    if (blocked) return blocked;

    try {
      if (path === '/api/shield/scan-url') {
        const subject = String(data.url || '').slice(0, MAX_URL_LENGTH);
        const wantsProbe = data.probe === true;
        if (wantsProbe && data.consent !== true) {
          return jsonResponse({ error: 'NETWORK_CONSENT_REQUIRED', code: 'NETWORK_CONSENT_REQUIRED' }, 403);
        }
        const probe = wantsProbe && data.consent === true;
        if (probe && options.allowLiveProbe !== true) {
          return jsonResponse({ error: 'NETWORK_DISABLED', code: 'NETWORK_DISABLED' }, 503);
        }
        if (probe && rateLimited(request, 'shieldProbe')) return tooMany();
        const verdict = await scanUrl(subject, {
          probe,
          rules: await rulesFor(env),
          probeFn: probe ? (raw) => consentedProbe(raw, options) : undefined,
        });
        await saveScan(env, verdict, 'url');
        return jsonResponse(verdict);
      }
      if (path === '/api/shield/scan-file') {
        let bytes;
        try {
          if (typeof data.content !== 'string') throw new ShieldError('BAD_FILE', 400);
          bytes = decodeBase64(data.content);
        } catch (_) {
          return jsonResponse({ error: 'ملف غير صالح', code: 'bad_file', retry: false }, 400);
        }
        const verdict = await scanFile(bytes, name, { rules: await rulesFor(env) });
        await saveScan(env, verdict, 'file');
        return jsonResponse(verdict);
      }
      const parts = parseApkParts(data);
      const verdict = await scanApkParts(parts, name, { rules: await rulesFor(env) });
      await saveScan(env, verdict, 'file');
      return jsonResponse(verdict);
    } catch (error) {
      return shieldError(error);
    }
  }

  return jsonResponse({ error: 'Method not allowed' }, 405);
}

export { MAX_JSON_BYTES };
