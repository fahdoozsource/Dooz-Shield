import test from 'node:test';
import assert from 'node:assert/strict';
import { ShieldEngine } from '../../core/manager/shield-engine.js';
import { DerAgent } from '../../agents/der/der.js';
import { BahethAgent, signBundle } from '../../agents/baheth/baheth.js';
import { BudgetGovernor } from '../../core/manager/budget.js';
import { RulePackStore } from '../../core/storage/rule-pack-store.js';

test('ArrayBuffer artifacts are inspected and null links fail safely', async () => {
  const engine = new ShieldEngine();
  const bytes = new TextEncoder().encode('safe buffer artifact');
  const result = await engine.download({ name: 'buffer.bin', bytes: bytes.buffer });
  assert.equal(result.verdict, 'SAFE');
  assert.equal((await new DerAgent().inspectLink(null)).verdict, 'MALICIOUS');
});

test('quarantine and action logs omit raw artifact content', async () => {
  const engine = new ShieldEngine();
  await engine.download({ name: 'script.sh', content: '#!/bin/sh\nchild_process' });
  const snapshot = engine.snapshot();
  assert.equal(snapshot.quarantine.length, 1);
  assert.equal(snapshot.quarantine[0].content, undefined);
  assert.equal(snapshot.quarantine[0].bytes, undefined);
  assert.equal(JSON.stringify(snapshot.actions).includes('child_process'), false);
});

test('delta signatures use canonical JSON and malformed rules are rejected', async () => {
  const secret = 'canonical-test-only-key';
  const store = new RulePackStore({ version: '1.0.0', rules: [] });
  const agent = new BahethAgent({ store, secret, budget: new BudgetGovernor() });
  const bundle = await signBundle({
    version: '1.0.1', payload: { issuer: 'test', rules: [{ type: 'KNOWN_HASH', value: 'abc' }] },
  }, secret);
  const reordered = {
    signature: bundle.signature,
    payload: { rules: bundle.payload.rules, issuer: 'test' },
    version: bundle.version,
  };
  assert.equal(await agent.verify(reordered), true);
  await assert.rejects(signBundle({ version: '1.0.2', payload: { rules: [{}] } }, secret), /type/);
});
