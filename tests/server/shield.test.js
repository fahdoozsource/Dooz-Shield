import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { MemoryShieldStore } from '../../server/shield/store.js';
import { ShieldService } from '../../server/shield/routes.js';
import { analyzeFile, analyzeUrl, assertPublicProbeUrl, probeUrl } from '../../server/shield/scanners.js';
import { runResearch } from '../../server/shield/researcher.js';
import { createShieldWorker } from '../../server/shield/worker.js';
import { decodeBase64, MAX_FILE_BYTES } from '../../server/shield/contract.js';
import { sha256Hex } from '../../core/storage/hash.js';
import { isPrivateStaticFile } from '../../platform/shared/static-paths.js';
import path from 'node:path';

function request(path, { method = 'GET', body, headers = {} } = {}) {
  return new Request(`https://shield.test${path}`, {
    method,
    headers: { Accept: 'application/json', ...(body ? { 'Content-Type': 'application/json' } : {}), ...headers },
    body: body ? JSON.stringify(body) : undefined,
  });
}

function makeApk() {
  const name = new TextEncoder().encode('AndroidManifest.xml');
  const local = new Uint8Array(30 + name.length + 1);
  const localView = new DataView(local.buffer);
  localView.setUint32(0, 0x04034b50, true);
  localView.setUint16(4, 20, true);
  localView.setUint32(18, 1, true);
  localView.setUint32(22, 1, true);
  localView.setUint16(26, name.length, true);
  local.set(name, 30);
  local[30 + name.length] = 1;
  const central = new Uint8Array(46 + name.length);
  const centralView = new DataView(central.buffer);
  centralView.setUint32(0, 0x02014b50, true);
  centralView.setUint16(4, 20, true);
  centralView.setUint16(6, 20, true);
  centralView.setUint32(20, 1, true);
  centralView.setUint32(24, 1, true);
  centralView.setUint16(28, name.length, true);
  central.set(name, 46);
  const end = new Uint8Array(22);
  const endView = new DataView(end.buffer);
  endView.setUint32(0, 0x06054b50, true);
  endView.setUint16(8, 1, true);
  endView.setUint16(10, 1, true);
  endView.setUint32(12, central.length, true);
  endView.setUint32(16, local.length, true);
  const bytes = new Uint8Array(local.length + central.length + end.length);
  bytes.set(local);
  bytes.set(central, local.length);
  bytes.set(end, local.length + central.length);
  return bytes;
}

test('URL review is conservative and sanitizes stored subjects', async () => {
  const plain = analyzeUrl('https://example.com/');
  assert.equal(plain.verdict, 'DEFERRED');
  assert.equal(plain.meta.network, 'not_requested');
  const risky = analyzeUrl('http://user:pass@127.0.0.1/login?token=secret');
  assert.equal(risky.verdict, 'SUSPICIOUS');
  assert.equal(risky.subject.includes('secret'), false);
  assert.equal(risky.subject.includes('user:pass'), false);
  const malicious = analyzeUrl('https://phish.example/', {
    rules: [{ type: 'domain', value: 'phish.example', verdict: 'MALICIOUS', source: 'test-feed' }],
  });
  assert.equal(malicious.verdict, 'MALICIOUS');
  assert.equal(malicious.findings[0].source, 'test-feed');
});

test('file review hashes bytes and never returns or stores raw content', async () => {
  const bytes = makeApk();
  const hash = await sha256Hex(bytes);
  const result = await analyzeFile(bytes, 'demo.apk', {
    rules: [{ type: 'sha256', value: hash, verdict: 'MALICIOUS', source: 'test-hash' }],
  });
  assert.equal(result.verdict, 'MALICIOUS');
  assert.equal(result.sha256, hash);
  assert.equal(result.meta.archive.hasManifest, true);
  assert.equal(JSON.stringify(result).includes('AndroidManifest.xml'), false);
  assert.equal(result.meta.dex, 'unavailable');
});

test('API enforces app key and saves only sanitized report metadata', async () => {
  const store = new MemoryShieldStore();
  const service = new ShieldService({ store, appKey: 'secret-key' });
  await service.init();
  const body = { url: 'https://example.com/login?token=do-not-store' };
  const denied = await service.handle(request('/api/shield/scan-url', { method: 'POST', body }));
  assert.equal(denied.status, 403);
  const response = await service.handle(request('/api/shield/scan-url', {
    method: 'POST', body, headers: { 'X-App-Key': 'secret-key' },
  }));
  assert.equal(response.status, 201);
  const report = await response.json();
  assert.equal(report.subject.includes('do-not-store'), false);
  assert.equal(report.subject.includes('token'), false);
  const reports = await service.handle(request('/api/shield/reports', { headers: { 'X-App-Key': 'secret-key' } }));
  assert.equal(reports.status, 200);
  assert.equal((await reports.json()).items.length, 1);
  const audit = await service.handle(request('/api/shield/audit'));
  assert.equal(audit.status, 403);
});

test('file API rejects malformed and oversized payloads without saving', async () => {
  const store = new MemoryShieldStore();
  const service = new ShieldService({ store });
  await service.init();
  const malformed = await service.handle(request('/api/shield/scan-file', {
    method: 'POST', body: { name: 'bad.apk', contentBase64: 'not base64!' },
  }));
  assert.equal(malformed.status, 400);
  assert.equal((await store.getStatus()).reports, 0);
  const tooLarge = await service.handle(request('/api/shield/scan-file', {
    method: 'POST', body: { name: 'large.apk', contentBase64: Buffer.alloc(MAX_FILE_BYTES + 1).toString('base64') },
  }));
  assert.equal(tooLarge.status, 413);
  assert.equal((await store.getStatus()).reports, 0);
  assert.throws(() => decodeBase64('AAAA=AAA'), /INVALID_FILE_ENCODING/);
});

test('live probe requires consent and blocks private targets', async () => {
  assert.throws(() => assertPublicProbeUrl('https://127.0.0.1/'), /SSRF_BLOCKED/);
  assert.throws(() => assertPublicProbeUrl('https://localhost/'), /SSRF_BLOCKED/);
  assert.throws(() => assertPublicProbeUrl('http://example.com/'), /SSRF_BLOCKED/);
  const disabled = await probeUrl('https://example.com/', { enabled: false, consent: true });
  assert.equal(disabled.status, 'NETWORK_DISABLED');
  const noConsent = await probeUrl('https://example.com/', { enabled: true, consent: false });
  assert.equal(noConsent.status, 'CONSENT_REQUIRED');
  const disabledService = new ShieldService({ store: new MemoryShieldStore(), allowLiveProbe: false });
  await disabledService.init();
  const disabledResponse = await disabledService.handle(request('/api/shield/scan-url', {
    method: 'POST', body: { url: 'https://example.com/', probe: true, consent: true },
  }));
  assert.equal(disabledResponse.status, 503);
  let called = false;
  const inspected = await probeUrl('https://example.com/', {
    enabled: true,
    consent: true,
    fetchImpl: async (url, init) => {
      called = true;
      assert.equal(init.redirect, 'manual');
      return new Response(null, { status: 302, headers: { Location: 'https://example.net/next' } });
    },
  });
  assert.equal(called, true);
  assert.equal(inspected.httpStatus, 302);
  assert.equal(inspected.redirectLocation, 'https://example.net/next');
});

test('researcher normalizes public feeds without visiting listed URLs', async () => {
  const store = new MemoryShieldStore();
  const requested = [];
  const fetchImpl = async (url) => {
    requested.push(url);
    if (url.includes('cisa.gov')) {
      return new Response(JSON.stringify({ vulnerabilities: [{ cveID: 'CVE-2026-0001', vulnerabilityName: 'Test CVE', knownRansomwareCampaignUse: 'Unknown' }] }), { status: 200 });
    }
    if (url.includes('urlhaus')) return new Response('2026-01-01 00:00:00 https://phish.example/login host phish.example\n', { status: 200 });
    if (url.includes('openphish')) return new Response('https://phish.example/other\n', { status: 200 });
    if (url.includes('nvd.nist.gov')) return new Response(JSON.stringify({ vulnerabilities: [{ cve: { id: 'CVE-2026-0002', descriptions: [{ lang: 'en', value: 'Test description' }] } }] }), { status: 200 });
    throw new Error('unexpected URL');
  };
  const report = await runResearch({ store, fetchImpl });
  assert.equal(report.sources.every((source) => source.status === 'ok'), true);
  assert.equal(requested.some((url) => url.includes('phish.example')), false);
  assert.equal((await store.listThreats()).length >= 4, true);
  const rules = await store.listRules();
  assert.equal(rules.some((rule) => rule.value === 'phish.example' && rule.reviewRequired), true);
});

test('worker adapter reads app authentication from the invocation environment', async () => {
  const worker = createShieldWorker();
  const env = { DOOZ_SHIELD_APP_KEY: 'worker-secret' };
  const status = await worker.fetch(request('/api/shield/status'), env);
  assert.equal(status.status, 200);
  assert.equal((await status.json()).auth, 'required');
  const body = { url: 'https://example.com/' };
  const denied = await worker.fetch(request('/api/shield/scan-url', { method: 'POST', body }), env);
  assert.equal(denied.status, 403);
  const allowed = await worker.fetch(request('/api/shield/scan-url', {
    method: 'POST', body, headers: { 'X-App-Key': 'worker-secret' },
  }), env);
  assert.equal(allowed.status, 201);
});

test('static file policy keeps temporary shield metadata private', () => {
  const root = path.resolve('/repo');
  const data = path.join(root, 'tmp', 'shield');
  assert.equal(isPrivateStaticFile(root, path.join(data, 'shield-store.json'), data), true);
  assert.equal(isPrivateStaticFile(root, path.join(root, 'tmp', 'other.txt'), data), true);
  assert.equal(isPrivateStaticFile(root, path.join(root, 'platform', 'shared', 'ui', 'index.html'), data), false);
  assert.equal(isPrivateStaticFile(root, path.join(root, 'tmp-public', 'index.html'), data), false);
});

test('existing service exposes sampled APK and version routes without changing old routes', async () => {
  const store = new MemoryShieldStore();
  const service = new ShieldService({
    store,
    versionOptions: {
      fetchImpl: async () => new Response(JSON.stringify({
        brain: { version: '2.1.0', updated_at: '2026-12-21', notes_ar: ['تحديث'], notes_en: ['Update'] },
        app: {
          version: 'v2.0.0', publishedAt: '2026-12-20T00:00:00Z', notes: 'Release',
          apkUrl: 'https://github.com/fahdoozsource/app-fix-phone/releases/download/apk-latest/app-debug.apk',
        },
      }), { status: 200 }),
    },
  });
  await service.init();
  const version = await service.handle(request('/api/version'));
  assert.equal(version.status, 200);
  assert.equal((await version.json()).app.version, 'v2.0.0');
  const scanned = await service.handle(request('/api/shield/scan-apk', {
    method: 'POST',
    body: {
      name: 'large.apk', size: 20 * 1024 * 1024, sha256: 'a'.repeat(64),
      entries: ['AndroidManifest.xml'], entryCount: 1,
    },
  }));
  assert.equal(scanned.status, 200);
  const result = await scanned.json();
  assert.equal(result.verdict, 'suspicious');
  assert.equal(result.meta.sampled, true);
  assert.equal(result.meta.partial, true);
});

test('worker guards owner routes with X-Owner-Key before route handling', async () => {
  const worker = createShieldWorker();
  const env = { OWNERCUSTOM_KEY: 'owner-secret', APP_API_KEY: 'app-secret' };
  const denied = await worker.fetch(request('/api/shield/audit'), env);
  assert.equal(denied.status, 401);
  const wrongHeader = await worker.fetch(request('/api/shield/audit', {
    headers: { 'X-App-Key': 'owner-secret' },
  }), env);
  assert.equal(wrongHeader.status, 401);
  const allowed = await worker.fetch(request('/api/shield/audit', {
    headers: { 'X-Owner-Key': 'owner-secret' },
  }), env);
  assert.equal(allowed.status, 200);
  const researchDenied = await worker.fetch(request('/api/shield/research', { method: 'POST' }), env);
  assert.equal(researchDenied.status, 401);
});

test('shield page and main-page gateway are present', async () => {
  const page = await readFile(new URL('../../platform/shared/ui/shield/index.html', import.meta.url), 'utf8');
  const script = await readFile(new URL('../../platform/shared/ui/shield/shield.js', import.meta.url), 'utf8');
  const home = await readFile(new URL('../../platform/shared/ui/index.html', import.meta.url), 'utf8');
  assert.match(script, /api\/shield\/scan-url/);
  assert.match(script, /X-App-Key/);
  assert.match(script, /#app-key.*addEventListener\('input'/);
  assert.match(page, /id="app-key"/);
  assert.match(page, /data-i18n="title"/);
  assert.match(home, /href="\/shield"/);
});
