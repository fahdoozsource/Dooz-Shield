import { readFile } from 'node:fs/promises';
const localeNames = ['en', 'ar', 'ar_EG'];
const dictionaries = new Map();

for (const locale of localeNames) {
  const url = new URL(`../${locale}.json`, import.meta.url);
  dictionaries.set(locale, JSON.parse(await readFile(url, 'utf8')));
}

const reference = dictionaries.get('en');
const referenceKeys = Object.keys(reference).sort();
const placeholders = (value) => [...value.matchAll(/\{([A-Za-z0-9_]+)\}/g)].map((match) => match[1]).sort();
const errors = [];

for (const [locale, dictionary] of dictionaries) {
  const keys = Object.keys(dictionary).sort();
  if (JSON.stringify(keys) !== JSON.stringify(referenceKeys)) errors.push(`${locale}: key parity failed.`);
  for (const [key, value] of Object.entries(dictionary)) {
    if (typeof value !== 'string' || value.trim().length === 0) errors.push(`${locale}:${key}: empty value.`);
    if (JSON.stringify(placeholders(value)) !== JSON.stringify(placeholders(reference[key] ?? ''))) {
      errors.push(`${locale}:${key}: placeholder mismatch.`);
    }
  }
}

for (const category of ['zero', 'one', 'two', 'few', 'many', 'other']) {
  const key = `plural.event_${category}`;
  for (const locale of localeNames) if (!dictionaries.get(locale)[key]) errors.push(`${locale}:${key}: missing plural form.`);
}

// Every static UI translation hook must exist in every dictionary.
const htmlUrl = new URL('../../platform/shared/ui/index.html', import.meta.url);
const html = await readFile(htmlUrl, 'utf8');
const hooks = [...html.matchAll(/data-i18n(?:-[\w-]+)?="([^"]+)"/g)].map((match) => match[1]);
for (const key of new Set(hooks)) {
  for (const locale of localeNames) if (!dictionaries.get(locale)[key]) errors.push(`${locale}:${key}: UI hook missing.`);
}

if (errors.length > 0) {
  console.error(errors.join('\n'));
  process.exitCode = 1;
} else {
  console.log(`Localization validated: ${referenceKeys.length} keys × ${localeNames.length} locales; ${new Set(hooks).size} UI hooks.`);
}
