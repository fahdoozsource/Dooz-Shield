import { readdir, readFile } from 'node:fs/promises';
import { spawnSync } from 'node:child_process';
import path from 'node:path';

const root = process.cwd();
const required = [
  'README.md', 'LICENSE', 'docs/architecture.md', 'docs/ipc-schema.md',
  'docs/localization-ar-en.md', 'docs/battery-budget.md', 'proto/agent_events.proto',
  'i18n/en.json', 'i18n/ar.json', 'i18n/ar_EG.json', 'core/manager/manager.js',
  'core/bus/event-bus.js', 'core/storage/event-store.js', 'agents/purifier/purifier.js',
  'agents/saqr/saqr.js', 'agents/der/der.js', 'agents/kashef/kashef.js',
  'agents/baheth/baheth.js', 'platform/android/PackageChangedReceiver.kt',
  'platform/shared/ui/index.html', 'tests/localization/localization.test.js',
  'tests/simulation/lifecycle.test.js', 'tests/benchmarks/benchmark.js',
  '.github/workflows/ci.yml',
];
const errors = [];
for (const file of required) {
  try { await readFile(path.join(root, file)); } catch { errors.push(`Missing required file: ${file}`); }
}

async function javascriptFiles(directory) {
  const entries = await readdir(directory, { withFileTypes: true });
  const files = [];
  for (const entry of entries) {
    if (['.git', 'node_modules', 'google_drive', 'coverage', 'dist'].includes(entry.name)) continue;
    const fullPath = path.join(directory, entry.name);
    if (entry.isDirectory()) files.push(...await javascriptFiles(fullPath));
    else if (entry.isFile() && entry.name.endsWith('.js')) files.push(fullPath);
  }
  return files;
}

const files = await javascriptFiles(root);
for (const file of files) {
  const result = spawnSync(process.execPath, ['--check', file], { encoding: 'utf8' });
  if (result.status !== 0) errors.push(`${path.relative(root, file)}: ${result.stderr.trim()}`);
  const source = await readFile(file, 'utf8');
  if (/^(<<<<<<<|=======|>>>>>>>)/m.test(source)) errors.push(`${path.relative(root, file)}: conflict marker.`);
}
for (const file of ['package.json', 'i18n/en.json', 'i18n/ar.json', 'i18n/ar_EG.json', 'platform/shared/ui/manifest.webmanifest']) {
  try { JSON.parse(await readFile(path.join(root, file), 'utf8')); }
  catch (error) { errors.push(`${file}: invalid JSON: ${error.message}`); }
}
if (errors.length) {
  console.error(errors.join('\n'));
  process.exitCode = 1;
} else {
  console.log(`Source checks passed: ${files.length} JavaScript files and ${required.length} required artifacts.`);
}
