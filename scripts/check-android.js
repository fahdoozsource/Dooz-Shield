import { readFile, readdir } from 'node:fs/promises';
import path from 'node:path';

const root = process.cwd();
const errors = [];
const resourceDirectories = [
  'app/src/main/res/values',
  'app/src/main/res/values-ar',
  'app/src/main/res/values-ar-rEG',
];

async function stringKeys(directory) {
  const xml = await readFile(path.join(root, directory, 'strings.xml'), 'utf8');
  const keys = new Map();
  for (const match of xml.matchAll(/<string\s+name="([^"]+)"[^>]*>([\s\S]*?)<\/string>/g)) {
    keys.set(match[1], match[2].trim());
  }
  return keys;
}

const tables = new Map();
for (const directory of resourceDirectories) {
  const keys = await stringKeys(directory);
  tables.set(directory, keys);
  for (const [key, value] of keys) {
    if (!value) errors.push(`${directory}: empty string ${key}`);
  }
}
const english = tables.get(resourceDirectories[0]);
for (const directory of resourceDirectories.slice(1)) {
  const keys = tables.get(directory);
  for (const key of english.keys()) {
    if (!keys.has(key)) errors.push(`${directory}: missing ${key}`);
  }
  for (const key of keys.keys()) {
    if (!english.has(key)) errors.push(`${directory}: extra ${key}`);
  }
  for (const [key, value] of keys) {
    const placeholders = (text) => [...text.matchAll(/%\d+\$[a-z]/g)].map((match) => match[0]).sort();
    if (JSON.stringify(placeholders(value)) !== JSON.stringify(placeholders(english.get(key) || ''))) {
      errors.push(`${directory}: placeholder mismatch for ${key}`);
    }
  }
}

async function kotlinFiles(directory) {
  const entries = await readdir(path.join(root, directory), { withFileTypes: true });
  const files = [];
  for (const entry of entries) {
    const fullPath = path.join(directory, entry.name);
    if (entry.isDirectory()) files.push(...await kotlinFiles(fullPath));
    else if (entry.isFile() && entry.name.endsWith('.kt')) files.push(fullPath);
  }
  return files;
}
for (const file of await kotlinFiles('app/src')) {
  const source = await readFile(path.join(root, file), 'utf8');
  for (const match of source.matchAll(/R\.string\.([A-Za-z0-9_]+)/g)) {
    if (!english.has(match[1])) errors.push(`${file}: missing string resource ${match[1]}`);
  }
}

const manifest = await readFile(path.join(root, 'app/src/main/AndroidManifest.xml'), 'utf8');
if (!manifest.includes('android:supportsRtl="true"')) errors.push('Manifest must support RTL');
const declaredPermissions = [...manifest.matchAll(/<uses-permission\s+android:name="([^"]+)"/g)]
  .map((match) => match[1]);
for (const permission of declaredPermissions) {
  if (permission !== 'android.permission.INTERNET') {
    errors.push(`Unexpected manifest permission: ${permission}`);
  }
}
for (const forbidden of ['MANAGE_EXTERNAL_STORAGE', 'QUERY_ALL_PACKAGES', 'BIND_ACCESSIBILITY_SERVICE']) {
  if (manifest.includes(forbidden)) errors.push(`Forbidden permission: ${forbidden}`);
}

if (errors.length) {
  console.error(errors.join('\n'));
  process.exitCode = 1;
} else {
  console.log(`Android checks passed: ${english.size} strings × 3 locales; RTL and INTERNET-only manifest verified.`);
}
