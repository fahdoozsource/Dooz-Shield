import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { createTranslator, directionFor, normalizeLocale } from '../../i18n/index.js';

const load = async (locale) => JSON.parse(await readFile(new URL(`../../i18n/${locale}.json`, import.meta.url), 'utf8'));

test('all locale tables have exact key and placeholder parity', async () => {
  const [en, ar, eg] = await Promise.all(['en', 'ar', 'ar_EG'].map(load));
  const keys = Object.keys(en).sort();
  assert.deepEqual(Object.keys(ar).sort(), keys);
  assert.deepEqual(Object.keys(eg).sort(), keys);
  const placeholders = (value) => [...value.matchAll(/\{([A-Za-z0-9_]+)\}/g)].map((match) => match[1]).sort();
  for (const dictionary of [ar, eg]) {
    for (const key of keys) {
      assert.equal(typeof dictionary[key], 'string');
      assert.ok(dictionary[key].trim(), `${key} must not be empty`);
      assert.deepEqual(placeholders(dictionary[key]), placeholders(en[key]), key);
    }
  }
});

test('locale normalization and direction are deterministic', () => {
  assert.equal(normalizeLocale('ar-EG'), 'ar_EG');
  assert.equal(normalizeLocale('ar'), 'ar');
  assert.equal(normalizeLocale('en-US'), 'en');
  assert.equal(directionFor('ar_EG'), 'rtl');
  assert.equal(directionFor('en'), 'ltr');
});

test('translator interpolates and selects Arabic plural categories', async () => {
  const ar = createTranslator(await load('ar_EG'), 'ar_EG');
  assert.equal(ar.t('hero.score_value', { score: 98 }), '‏98/100');
  assert.equal(ar.tp('plural.event', 1), '‏1 حدث');
  assert.equal(ar.tp('plural.event', 2), '‏2 حدثان');
  assert.throws(() => ar.t('missing.key'), /Missing localization key/);
});
