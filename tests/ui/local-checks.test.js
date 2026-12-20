import test from 'node:test';
import assert from 'node:assert/strict';
import {
  inspectApkBytes, inspectApkFile, inspectLink, MAX_APK_BYTES,
} from '../../platform/shared/ui/local-checks.js';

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

test('link inspection is local syntax checking only', () => {
  const result = inspectLink('https://example.com/path');
  assert.equal(result.status, 'syntax-only');
  assert.equal(result.protocol, 'https:');
  assert.equal(result.hostname, 'example.com');
  assert.equal(result.port, '443');
  assert.equal(result.path, '/path');
  assert.equal(result.secure, true);
  assert.equal(inspectLink('file:///tmp/private').status, 'invalid');
  assert.equal(inspectLink('not a URL').status, 'invalid');

  const reviewHints = inspectLink('http://user:pass@127.0.0.1:8080/private');
  assert.equal(reviewHints.secure, false);
  assert.equal(reviewHints.hasCredentials, true);
  assert.equal(reviewHints.isIpHost, true);
});

test('APK inspection reads structure and hashes the selected bytes', async () => {
  const bytes = makeApk();
  const structure = inspectApkBytes(bytes);
  assert.equal(structure.valid, true);
  assert.equal(structure.entries, 1);
  assert.equal(structure.hasManifest, true);

  const result = await inspectApkFile({
    size: bytes.length,
    arrayBuffer: async () => bytes.buffer,
  });
  assert.equal(result.status, 'structure-only');
  assert.equal(result.fileName, 'selected.apk');
  assert.equal(result.size, bytes.length);
  assert.equal(result.entries, 1);
  assert.equal(result.hasManifest, true);
  assert.equal(result.sha256.length, 64);
});

test('non-APK bytes are not called structurally valid', () => {
  const result = inspectApkBytes(new TextEncoder().encode('not an apk'));
  assert.equal(result.valid, false);
});

test('oversized input is rejected before reading it', async () => {
  let reads = 0;
  const result = await inspectApkFile({
    size: MAX_APK_BYTES + 1,
    arrayBuffer: async () => { reads += 1; return new ArrayBuffer(0); },
  }, 16);
  assert.equal(result.status, 'too-large');
  assert.equal(reads, 0);
});
