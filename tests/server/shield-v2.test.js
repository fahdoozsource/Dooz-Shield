import assert from 'node:assert/strict';
import test from 'node:test';
import { handleV2Shield } from '../../server/shield/v2/routes.js';
import { MAX_DEX_SAMPLE, MAX_FILE, scanApkParts, scanFile } from '../../server/shield/v2/fileScanner.js';
import { MemoryKv } from '../../server/shield/v2/kv.js';
import { versionPayload } from '../../server/shield/v2/version.js';
import { ownerKeyMatches } from '../../server/shield/owner.js';

function envWithKey(key = 'owner-key') {
  return { FEEDBACK: new MemoryKv(), OWNERCUSTOM_KEY: key };
}

function request(path, init = {}) {
  return new Request(`https://shield.test${path}`, init);
}

function jsonRequest(path, body, headers = {}) {
  return request(path, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...headers },
    body: JSON.stringify(body),
  });
}

function b64(bytes) {
  return Buffer.from(bytes).toString('base64');
}

test('v2 scan-file reads content and rejects contentBase64-only payloads', async () => {
  const response = await handleV2Shield(
    jsonRequest('/api/shield/scan-file', { name: 'test.txt', content: b64(new TextEncoder().encode('hello')) }),
    envWithKey(), {}, new URL('https://shield.test/api/shield/scan-file'),
  );
  assert.equal(response.status, 200);
  const body = await response.json();
  assert.equal(body.meta.sha256_source, 'server');
  assert.equal(body.rawContent, undefined);
  const legacy = await handleV2Shield(
    jsonRequest('/api/shield/scan-file', { name: 'test.txt', contentBase64: b64(new TextEncoder().encode('hello')) }),
    envWithKey(), {}, new URL('https://shield.test/api/shield/scan-file'),
  );
  assert.equal(legacy.status, 400);
});

test('v2 URL probe requires explicit consent and network enablement', async () => {
  const url = new URL('https://shield.test/api/shield/scan-url');
  const response = await handleV2Shield(
    jsonRequest(url.pathname, { url: 'https://example.com', probe: true }),
    envWithKey(), {}, url,
  );
  assert.equal(response.status, 403);
  const denied = await handleV2Shield(
    jsonRequest(url.pathname, { url: 'https://example.com', probe: true, consent: true }),
    envWithKey(), {}, url,
  );
  assert.equal(denied.status, 503);
});

test('v2 audit and research require the existing owner key', async () => {
  for (const [path, method] of [['/api/shield/audit', 'GET'], ['/api/shield/research', 'POST']]) {
    const response = await handleV2Shield(
      request(path, { method }), envWithKey(), {}, new URL(`https://shield.test${path}`),
    );
    assert.equal(response.status, 401);
    const allowed = await handleV2Shield(
      request(path, { method, headers: { 'X-Owner-Key': 'owner-key' } }),
      envWithKey(), {}, new URL(`https://shield.test${path}`),
    );
    assert.notEqual(allowed.status, 401);
  }
  assert.equal(ownerKeyMatches('owner-key', { OWNERCUSTOM_KEY: 'owner-key' }), true);
  assert.equal(ownerKeyMatches('', { OWNERCUSTOM_KEY: 'owner-key' }), false);
});

test('v2 app routes require an app key and never accept owner credentials', async () => {
  const env = { ...envWithKey(), APP_API_KEY: 'app-key' };
  const scan = (headers = {}) => handleV2Shield(
    jsonRequest('/api/shield/scan-url', { url: 'https://example.com' }, headers),
    env, {}, new URL('https://shield.test/api/shield/scan-url'),
  );
  assert.equal((await scan()).status, 403);
  assert.equal((await scan({ 'X-Owner-Key': 'owner-key' })).status, 403);
  assert.equal((await scan({ 'X-App-Key': 'owner-key' })).status, 403);
  assert.equal((await scan({ 'X-App-Key': 'app-key' })).status, 200);
  const reports = await handleV2Shield(
    request('/api/shield/reports', { headers: { 'X-App-Key': 'app-key' } }),
    env, {}, new URL('https://shield.test/api/shield/reports'),
  );
  assert.equal(reports.status, 200);
});

test('APK samples are labelled and a local SHA-256 is matched', async () => {
  const data = new TextEncoder().encode('dex test sample');
  const result = await scanApkParts({
    size: 10 * 1024 * 1024,
    sha256: 'a'.repeat(64),
    entries: ['AndroidManifest.xml', 'classes.dex'],
    entryCount: 2,
    manifest: new TextEncoder().encode('android.permission.SEND_SMS'),
    dex: [{ name: 'classes.dex', data }],
    certs: [],
    partial: true,
  }, 'large.apk', { rules: [{ type: 'sha256', value: 'a'.repeat(64), source: 'local' }] });
  assert.equal(result.meta.sampled, true);
  assert.equal(result.meta.partial, true);
  assert.equal(result.meta.sha256_source, 'client-local');
  assert.equal(result.findings.some((finding) => finding.key === 'sampled-scan'), true);
  assert.equal(result.findings.some((finding) => finding.key === 'rule-sha256'), true);
});

test('bounded full-file scanner never returns raw bytes', async () => {
  assert.equal(MAX_FILE, 5 * 1024 * 1024);
  assert.equal(MAX_DEX_SAMPLE, 1536 * 1024);
  const result = await scanFile(new TextEncoder().encode('hello'), 'hello.txt');
  assert.equal(result.meta.sha256_source, 'server');
  assert.equal(JSON.stringify(result).includes('aGVsbG8='), false);
});

test('version endpoint caches and silently handles offline failures', async () => {
  const env = envWithKey();
  let calls = 0;
  const payload = {
    brain: { version: '2.1.0', updated_at: '2026-12-21' },
    app: {
      version: '2.0.0', publishedAt: '2026-12-10T23:23:01Z',
      apkUrl: 'https://github.com/fahdoozsource/app-fix-phone/releases/download/apk-latest/app-debug.apk',
      notes_ar: 'تحسينات', notes_en: 'Improvements',
    },
  };
  const fetchImpl = async () => {
    calls += 1;
    return new Response(JSON.stringify(payload), { status: 200, headers: { 'content-type': 'application/json' } });
  };
  const first = await versionPayload(env, { fetchImpl });
  const second = await versionPayload(env, { fetchImpl });
  assert.equal(first.app.version, '2.0.0');
  assert.equal(second.cached, true);
  assert.equal(calls, 1);
  const offline = await versionPayload(envWithKey(), { fetchImpl: async () => { throw new Error('offline'); } });
  assert.equal(offline.ok, false);
  assert.equal(offline.reason, 'offline');
});

test('v2 request body limit remains 8 MiB', async () => {
  const response = await handleV2Shield(
    jsonRequest('/api/shield/scan-file', { name: 'big.bin', content: 'A'.repeat(8 * 1024 * 1024) }),
    envWithKey(), {}, new URL('https://shield.test/api/shield/scan-file'),
  );
  assert.equal(response.status, 413);
});
