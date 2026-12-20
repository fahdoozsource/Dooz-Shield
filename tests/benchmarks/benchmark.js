import { performance } from 'node:perf_hooks';
import { pathToFileURL } from 'node:url';
import { ShieldEngine } from '../../core/manager/shield-engine.js';

export function percentile(values, quantile) {
  if (values.length === 0) throw new RangeError('At least one sample is required.');
  const sorted = [...values].sort((a, b) => a - b);
  const index = Math.min(sorted.length - 1, Math.ceil(quantile * sorted.length) - 1);
  return sorted[Math.max(0, index)];
}

function argument(name, fallback) {
  const inline = process.argv.find((value) => value.startsWith(`--${name}=`));
  if (inline) return Number(inline.slice(name.length + 3));
  const index = process.argv.indexOf(`--${name}`);
  return index >= 0 ? Number(process.argv[index + 1]) : fallback;
}

export async function runBenchmark({ iterations = 50, idleMs = 250 } = {}) {
  let id = 0;
  const engine = new ShieldEngine({
    idGenerator: () => `benchmark-${++id}`,
    signingSecret: 'benchmark-only-not-a-production-key',
  });
  await engine.install();
  const samples = [];
  let peakRss = process.memoryUsage().rss;
  for (let index = 0; index < iterations; index += 1) {
    const started = performance.now();
    await engine.download({ name: `benchmark-${index}.txt`, content: 'benchmark artifact' });
    samples.push((performance.now() - started) * 1000);
    peakRss = Math.max(peakRss, process.memoryUsage().rss);
  }
  const cpuStarted = process.cpuUsage();
  const wallStarted = performance.now();
  await new Promise((resolve) => setTimeout(resolve, idleMs));
  const cpu = process.cpuUsage(cpuStarted);
  const wallMs = performance.now() - wallStarted;
  const idleCpuPercent = wallMs > 0 ? ((cpu.user + cpu.system) / 1000) / wallMs * 100 : 0;
  return {
    iterations,
    p50_wake_to_verdict_us: Math.round(percentile(samples, 0.50)),
    p99_wake_to_verdict_us: Math.round(percentile(samples, 0.99)),
    peak_rss_bytes: peakRss,
    idle_cpu_percent: Number(idleCpuPercent.toFixed(2)),
  };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const iterations = argument('iterations', 50);
  const idleMs = argument('idle-ms', 250);
  if (!Number.isInteger(iterations) || iterations < 1 || !Number.isFinite(idleMs) || idleMs < 0) {
    throw new RangeError('iterations must be positive and idle-ms must be non-negative.');
  }
  console.log(JSON.stringify(await runBenchmark({ iterations, idleMs }), null, 2));
}
