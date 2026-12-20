import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';

const html = await readFile(new URL('../../platform/shared/ui/index.html', import.meta.url), 'utf8');
const css = await readFile(new URL('../../platform/shared/ui/styles.css', import.meta.url), 'utf8');

test('UI uses translation hooks instead of hardcoded visible hero copy', () => {
  assert.match(html, /data-i18n="hero\.title"/);
  assert.match(html, /data-i18n="reference\.title"/);
  assert.doesNotMatch(html, /data-i18n="status\.protected"/);
  assert.doesNotMatch(html, /<h1[^>]*>\s*Your phone/);
  assert.match(html, /data-i18n-content="app\.description"/);
});

test('styles include RTL mirroring and logical layout properties', () => {
  assert.match(css, /\[dir="rtl"\]/);
  assert.match(css, /inset-inline|margin-inline|padding-inline/);
  assert.doesNotMatch(css, /\bmargin-left\s*:/);
  assert.doesNotMatch(css, /\bmargin-right\s*:/);
});
