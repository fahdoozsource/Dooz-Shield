import {
  MAX_FILE_BYTES,
  MAX_JSON_BYTES,
  ShieldError,
  boundedText,
  constantTimeEqual,
  decodeBase64,
  jsonResponse,
  readJson,
  sanitizeFileName,
  shieldError,
} from './contract.js';
import { MemoryShieldStore } from './store.js';
import { analyzeFile, analyzeUrl, probeUrl } from './scanners.js';
import { runResearch } from './researcher.js';
import { parseApkParts } from './v2/routes.js';
import { scanApkParts } from './v2/fileScanner.js';
import { versionPayload } from './v2/version.js';

function requestKey(request) {
  return request.headers.get('cf-connecting-ip') || request.headers.get('x-forwarded-for')?.split(',')[0]?.trim() || 'local';
}

class RateLimiter {
  constructor(limit = 30, windowMs = 60_000) {
    this.limit = limit;
    this.windowMs = windowMs;
    this.entries = new Map();
  }

  check(key) {
    const now = Date.now();
    const current = this.entries.get(key);
    if (!current || now - current.startedAt >= this.windowMs) {
      this.entries.set(key, { startedAt: now, count: 1 });
      return true;
    }
    if (current.count >= this.limit) return false;
    current.count += 1;
    return true;
  }
}

function cleanAuditEntry(entry) {
  return {
    at: new Date().toISOString(),
    path: boundedText(entry.path, 200),
    method: boundedText(entry.method, 20),
    outcome: boundedText(entry.outcome, 40),
    code: boundedText(entry.code, 80),
    // Deliberately do not persist URLs, file names, IP addresses, keys, or bodies.
  };
}

export class ShieldService {
  constructor({
    store = new MemoryShieldStore(),
    appKey = '',
    ownerKey = '',
    allowLiveProbe = false,
    fetchImpl = globalThis.fetch,
    researchSources = undefined,
    rateLimiter = new RateLimiter(20, 60 * 60 * 1000),
    probeRateLimiter = new RateLimiter(10, 60 * 60 * 1000),
    versionOptions = {},
    env = {},
  } = {}) {
    this.store = store;
    this.appKey = appKey;
    this.ownerKey = ownerKey;
    this.allowLiveProbe = allowLiveProbe;
    this.fetchImpl = fetchImpl;
    this.researchSources = researchSources;
    this.rateLimiter = rateLimiter;
    this.probeRateLimiter = probeRateLimiter;
    this.versionOptions = versionOptions;
    this.env = env;
  }

  async init() {
    await this.store.init();
  }

  authorized(request, owner = false) {
    const expected = owner ? this.ownerKey : this.appKey;
    if (!expected) return !owner;
    // Owner credentials and app credentials are deliberately separate.
    const header = owner ? 'x-owner-key' : 'x-app-key';
    const supplied = request.headers.get(header) || '';
    return constantTimeEqual(supplied, expected);
  }

  requireAuth(request, owner = false) {
    if (!this.authorized(request, owner)) {
      throw new ShieldError(owner ? 'OWNER_AUTH_REQUIRED' : 'AUTH_REQUIRED', 403);
    }
  }

  requireScanRate(request) {
    if (!this.rateLimiter.check(requestKey(request))) {
      throw new ShieldError('RATE_LIMITED', 429);
    }
  }

  requireProbeRate(request) {
    if (!this.probeRateLimiter.check(requestKey(request))) {
      throw new ShieldError('RATE_LIMITED', 429);
    }
  }

  async handle(request) {
    const url = new URL(request.url);
    const path = url.pathname;
    try {
      if (path === '/api/version' && request.method === 'GET') {
        const payload = await versionPayload(this.env, this.versionOptions);
        if (payload?.ok === false) return jsonResponse({ ok: false, reason: 'unavailable' }, 503);
        return jsonResponse(payload);
      }
      if (path === '/api/shield/status' && request.method === 'GET') {
        const status = await this.store.getStatus();
        return jsonResponse({
          guardian: { enabled: true, auditEntries: status.audit },
          researcher: status.research,
          rulesCount: status.rules,
          threatsCount: status.threats,
          reportsCount: status.reports,
          lastResearchAt: status.research?.lastResearchAt || null,
          auth: this.appKey ? 'required' : 'not_configured',
          liveProbe: this.allowLiveProbe ? 'enabled' : 'disabled',
          limits: { maxFileBytes: MAX_FILE_BYTES, maxJsonBytes: MAX_JSON_BYTES },
        });
      }
      if (path === '/api/shield/threats' && request.method === 'GET') {
        return jsonResponse({ items: await this.store.listThreats(url.searchParams.get('limit')) });
      }
      if (path === '/api/shield/reports' && request.method === 'GET') {
        this.requireAuth(request);
        return jsonResponse({ items: await this.store.listReports(url.searchParams.get('limit')) });
      }
      if (path === '/api/shield/report' && request.method === 'GET') {
        this.requireAuth(request);
        const report = await this.store.getReport(url.searchParams.get('id'));
        if (!report) throw new ShieldError('NOT_FOUND', 404);
        return jsonResponse(report);
      }
      if (path === '/api/shield/rules' && request.method === 'GET') {
        this.requireAuth(request);
        return jsonResponse({ items: await this.store.listRules() });
      }
      if (path === '/api/shield/audit' && request.method === 'GET') {
        this.requireAuth(request, true);
        return jsonResponse({ items: await this.store.listAudit(url.searchParams.get('limit')) });
      }
      if (path === '/api/shield/scan-url' && request.method === 'POST') {
        this.requireAuth(request);
        this.requireScanRate(request);
        const data = await readJson(request);
        if (typeof data.url !== 'string') throw new ShieldError('INVALID_URL', 400);
        const rules = await this.store.listRules();
        const result = analyzeUrl(data.url, { rules });
        if (data.probe === true) {
          this.requireProbeRate(request);
          if (data.consent !== true) throw new ShieldError('NETWORK_CONSENT_REQUIRED', 403);
          const probe = await probeUrl(data.url, {
            fetchImpl: this.fetchImpl,
            enabled: this.allowLiveProbe,
            consent: data.consent === true,
          });
          if (probe.status === 'NETWORK_DISABLED') throw new ShieldError('NETWORK_DISABLED', 503);
          if (probe.status === 'CONSENT_REQUIRED') throw new ShieldError('NETWORK_CONSENT_REQUIRED', 403);
          result.meta.network = probe;
          if (probe.redirectLocation) {
            result.findings.push({
              key: 'REDIRECT_OBSERVED',
              verdict: 'SUSPICIOUS',
              detail: 'The server returned a redirect; the destination was not followed.',
              source: 'consented-probe',
            });
            result.evidence = result.findings;
            result.verdict = result.verdict === 'MALICIOUS' ? 'MALICIOUS' : 'SUSPICIOUS';
            result.severity = result.verdict === 'MALICIOUS' ? 'CRITICAL' : 'HIGH';
          }
        }
        const saved = await this.store.saveReport(result);
        return jsonResponse(saved, 201);
      }
      if (path === '/api/shield/scan-file' && request.method === 'POST') {
        this.requireAuth(request);
        this.requireScanRate(request);
        const data = await readJson(request);
        const encoded = data.contentBase64 ?? data.content;
        const bytes = decodeBase64(encoded);
        const result = await analyzeFile(bytes, data.name, { rules: await this.store.listRules() });
        const saved = await this.store.saveReport(result);
        return jsonResponse(saved, 201);
      }
      if (path === '/api/shield/scan-apk' && request.method === 'POST') {
        this.requireAuth(request);
        this.requireScanRate(request);
        const data = await readJson(request);
        const parts = parseApkParts(data);
        const name = sanitizeFileName(data.name || 'file');
        const result = await scanApkParts(parts, name, { rules: await this.store.listRules() });
        const saved = await this.store.saveReport(result);
        return jsonResponse(saved);
      }
      if (path === '/api/shield/research' && request.method === 'POST') {
        this.requireAuth(request, true);
        const report = await runResearch({
          store: this.store,
          fetchImpl: this.fetchImpl,
          ...(this.researchSources ? { sources: this.researchSources } : {}),
        });
        return jsonResponse(report);
      }
      if (path.startsWith('/api/shield/')) throw new ShieldError('NOT_FOUND', 404);
      return jsonResponse({ error: 'NOT_FOUND', code: 'NOT_FOUND' }, 404);
    } catch (error) {
      if (error instanceof ShieldError && ['AUTH_REQUIRED', 'OWNER_AUTH_REQUIRED', 'RATE_LIMITED'].includes(error.code)) {
        await this.store.appendAudit(cleanAuditEntry({ path, method: request.method, outcome: 'blocked', code: error.code }));
      }
      return shieldError(error);
    }
  }

  async scheduled() {
    return runResearch({
      store: this.store,
      fetchImpl: this.fetchImpl,
      ...(this.researchSources ? { sources: this.researchSources } : {}),
    });
  }
}

export async function handleShieldRequest(request, options) {
  const service = new ShieldService(options);
  await service.init();
  return service.handle(request);
}
