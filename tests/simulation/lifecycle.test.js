import test from 'node:test';
import assert from 'node:assert/strict';
import { ShieldEngine } from '../../core/manager/shield-engine.js';
import { signBundle } from '../../agents/baheth/baheth.js';

test('deterministic end-to-end lifecycle reaches full screen-off sleep', async () => {
  let id = 0;
  let tick = 0;
  const secret = 'lifecycle-test-only-key';
  const engine = new ShieldEngine({
    idGenerator: () => `event-${++id}`,
    nowUs: () => (tick += 100),
    timestamp: () => 1_700_000_000_000 + tick,
    signingSecret: secret,
  });

  const baseline = await engine.install({ artifacts: [{ name: 'baseline.txt', content: 'safe baseline' }] });
  assert.equal(baseline.agent_id, 'purifier');
  assert.equal(baseline.verdict, 'CLEAN');
  await engine.screenOff();
  assert.ok(Object.values(engine.snapshot().agents).every((agent) => agent.state === 'SLEEPING'));

  const download = await engine.download({ name: 'download.txt', content: 'safe download' });
  assert.equal(download.agent_id, 'saqr');
  assert.equal(download.verdict, 'SAFE');

  const link = await engine.clickLink('https://example.com');
  assert.equal(link.agent_id, 'der');
  assert.equal(link.verdict, 'SAFE');

  const permission = await engine.permission({
    permission: 'ACCESSIBILITY', purpose: 'UNKNOWN', background: true, network: true,
    destination: 'unknown.invalid', appId: 'lifecycle.app',
    artifact: { name: 'permission.txt', content: 'reference artifact' },
  });
  assert.equal(permission.agent_id, 'kashef');
  assert.equal(permission.verdict, 'SUSPICIOUS');
  assert.equal(permission.escalate_to_purifier, true);
  await engine.bus.drain();

  const bundle = await signBundle({
    version: '1.0.1',
    payload: { rules: [{ type: 'KNOWN_HASH', value: 'lifecycle-hash' }] },
  }, secret);
  const delta = await engine.refreshDeltas(bundle, { explicit: true });
  assert.equal(delta.metadata.updated, true);
  assert.equal(engine.rulePackStore.current.version, '1.0.1');

  const screenOff = await engine.screenOff();
  assert.equal(screenOff.state, 'SLEEPING');
  const snapshot = engine.snapshot();
  assert.ok(Object.values(snapshot.agents).every((agent) => agent.state === 'SLEEPING'));
  assert.equal(snapshot.manager_state, 'SLEEPING');
  assert.deepEqual(snapshot.timeline.map((entry) => entry.event_type), [
    'event.scan.baseline',
    'event.download.started',
    'event.link.clicked',
    'event.permission.accessed',
    'event.purifier.escalation',
    'event.delta.refresh',
  ]);
  assert.equal(new Set(snapshot.timeline.map((entry) => entry.event_id)).size, snapshot.timeline.length);
  assert.ok(snapshot.timeline.every((entry) => Number.isInteger(entry.latency_us) && entry.latency_us >= 0));
  assert.ok(screenOff.wake_latches.includes('package_changed'));
});

test('event bus deduplicates repeated event IDs', async () => {
  const engine = new ShieldEngine({ idGenerator: () => 'same-event' });
  const first = await engine.install();
  const second = await engine.install();
  assert.equal(first.verdict, 'CLEAN');
  assert.deepEqual(second, { duplicate: true, event_id: 'same-event' });
  assert.equal(engine.snapshot().timeline.length, 1);
});
