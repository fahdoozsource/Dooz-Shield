import test from 'node:test';
import assert from 'node:assert/strict';
import { percentile, runBenchmark } from './benchmark.js';

test('percentile calculation is deterministic', () => {
  assert.equal(percentile([40, 10, 30, 20], 0.5), 20);
  assert.equal(percentile([40, 10, 30, 20], 0.99), 40);
  assert.throws(() => percentile([], 0.5), /At least one sample/);
});

test('benchmark harness returns all required measurements', async () => {
  const result = await runBenchmark({ iterations: 2, idleMs: 10 });
  assert.equal(result.iterations, 2);
  assert.ok(result.p50_wake_to_verdict_us >= 0);
  assert.ok(result.p99_wake_to_verdict_us >= result.p50_wake_to_verdict_us);
  assert.ok(result.peak_rss_bytes > 0);
  assert.ok(result.idle_cpu_percent >= 0);
});
