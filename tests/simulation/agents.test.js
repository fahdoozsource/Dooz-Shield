import test from 'node:test';
import assert from 'node:assert/strict';
import { SaqrAgent } from '../../agents/saqr/saqr.js';
import { DerAgent } from '../../agents/der/der.js';
import { KashefAgent } from '../../agents/kashef/kashef.js';
import { PurifierAgent } from '../../agents/purifier/purifier.js';
import { BahethAgent, signBundle } from '../../agents/baheth/baheth.js';
import { BudgetGovernor } from '../../core/manager/budget.js';
import { RulePackStore } from '../../core/storage/rule-pack-store.js';
import { sha256Hex } from '../../core/storage/hash.js';

const secret = 'test-only-signing-key';
const initialPack = { version: '1.0.0', rules: [{ type: 'ALLOWED_HOST', value: 'example.com' }] };

test('Saqr recognizes a known hash and allows a safe artifact', async () => {
  const hash = await sha256Hex('known malicious demo payload');
  const agent = new SaqrAgent({ knownHashes: [hash] });
  const malicious = await agent.inspectFile({ name: 'payload.bin', content: 'known malicious demo payload' });
  assert.equal(malicious.verdict, 'MALICIOUS');
  assert.equal(malicious.escalate_to_purifier, true);
  const safe = await agent.inspectFile({ name: 'notes.txt', content: 'ordinary notes' });
  assert.equal(safe.verdict, 'SAFE');
  const spoofedHash = await agent.inspectFile({ name: 'notes.txt', content: 'ordinary notes', sha256: hash });
  assert.equal(spoofedHash.verdict, 'SAFE', 'content must be hashed locally');
  assert.equal((await agent.inspectFile({ name: 'metadata-only' })).verdict, 'SUSPICIOUS');
});

test('Der blocks unsafe links and accepts an allowlisted HTTPS link', async () => {
  const agent = new DerAgent({ phishingDomains: ['phishing-example.invalid'], allowedHosts: ['example.com'] });
  assert.equal((await agent.inspectLink('https://example.com/path')).verdict, 'SAFE');
  assert.equal((await agent.inspectLink('http://phishing-example.invalid/login')).verdict, 'MALICIOUS');
  assert.equal((await agent.inspectLink('javascript:alert(1)')).verdict, 'MALICIOUS');
  assert.equal((await agent.inspectLink('not a url')).verdict, 'MALICIOUS');
});

test('Kashef distinguishes justified and suspicious permission use', async () => {
  const agent = new KashefAgent();
  const justified = await agent.assessPermission({ permission: 'CAMERA', purpose: 'VIDEO_CAPTURE' });
  assert.equal(justified.verdict, 'SAFE');
  const suspicious = await agent.assessPermission({
    permission: 'ACCESSIBILITY', purpose: 'UNKNOWN', background: true, network: true,
    destination: 'unknown.invalid', exfiltrationPattern: true,
  });
  assert.equal(suspicious.verdict, 'MALICIOUS');
  assert.equal(suspicious.escalate_to_purifier, true);
});

test('Purifier quarantines suspicious artifacts without deleting them', async () => {
  const agent = new PurifierAgent();
  const clean = await agent.scanBaseline([{ name: 'safe.txt', content: 'safe' }]);
  assert.equal(clean.verdict, 'CLEAN');
  const remediated = await agent.scanBaseline([{ name: 'script.sh', content: '#!/bin/sh\nchild_process' }]);
  assert.equal(remediated.verdict, 'REMEDIATED');
  assert.equal(remediated.metadata.results[0].remediation.status, 'QUARANTINED');
  assert.equal(remediated.metadata.results[0].remediation.integrity_verified, true);
});

test('Baheth verifies signatures and rejects invalid or stale deltas', async () => {
  const store = new RulePackStore(initialPack);
  const budget = new BudgetGovernor({ charging: true, idle: true, unmeteredWiFi: true });
  const agent = new BahethAgent({ store, secret, budget });
  const bundle = await signBundle({ version: '1.0.1', payload: { rules: [{ type: 'KNOWN_HASH', value: 'abc' }] } }, secret);
  const updated = await agent.update(bundle, { explicit: true, unmeteredWiFi: true });
  assert.equal(updated.metadata.updated, true);
  assert.equal(store.current.version, '1.0.1');
  assert.ok(store.current.rules.some((rule) => rule.type === 'ALLOWED_HOST'));
  assert.ok(store.current.rules.some((rule) => rule.type === 'KNOWN_HASH'));
  const invalid = await agent.update({ ...bundle, version: '1.0.2', signature: 'bad' }, { explicit: true });
  assert.equal(invalid.verdict, 'SUSPICIOUS');
  assert.equal(store.current.version, '1.0.1');
  const stale = await agent.update(bundle, { explicit: true });
  assert.equal(stale.verdict, 'SUSPICIOUS');
  assert.equal(store.current.version, '1.0.1');
});

test('rule pack versions use numeric semantic ordering', () => {
  const store = new RulePackStore({ version: '1.0.9', rules: [] });
  store.swap({ version: '1.0.10', rules: [] });
  assert.equal(store.current.version, '1.0.10');
  assert.throws(() => store.swap({ version: '1.0.2', rules: [] }), /monotonically/);
});

test('Baheth defers opportunistic updates outside the update window', async () => {
  const store = new RulePackStore(initialPack);
  const budget = new BudgetGovernor({ charging: false, idle: false, metered: true });
  const agent = new BahethAgent({ store, secret, budget });
  const bundle = await signBundle({ version: '1.0.1', payload: { rules: [] } }, secret);
  const result = await agent.update(bundle, { explicit: false, unmeteredWiFi: false });
  assert.equal(result.verdict, 'DEFERRED');
  assert.equal(store.current.version, '1.0.0');
});
