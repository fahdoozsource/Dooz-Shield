import {
  createTranslator, loadDictionary, normalizeLocale,
} from '../../../i18n/index.js';
import { inspectApkFile, inspectLink } from './local-checks.js';

const $ = (selector) => document.querySelector(selector);
const $$ = (selector) => [...document.querySelectorAll(selector)];
const resultState = { link: null, apk: null, permissions: null };

let translator;
let currentLocale = 'en';
let toastTimer;

const t = (key, params) => translator.t(key, params);

function showToast(message) {
  const toast = $('#toast');
  toast.textContent = message;
  toast.classList.add('visible');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => toast.classList.remove('visible'), 3600);
}

function renderResult(name) {
  const element = $(`#${name}-result`);
  const state = resultState[name];
  if (!state) {
    element.textContent = '';
    element.className = 'result';
    return;
  }
  element.textContent = t(state.key);
  element.className = `result ${state.tone}`;
}

function setResult(name, key, tone = 'neutral') {
  resultState[name] = { key, tone };
  renderResult(name);
}

function renderStatic() {
  document.documentElement.lang = translator.locale;
  document.documentElement.dir = translator.direction;
  document.title = t('app.title');
  $$('[data-i18n]').forEach((element) => { element.textContent = t(element.dataset.i18n); });
  $$('[data-i18n-placeholder]').forEach((element) => {
    element.placeholder = t(element.dataset.i18nPlaceholder);
  });
  $$('[data-i18n-aria-label]').forEach((element) => {
    element.setAttribute('aria-label', t(element.dataset.i18nAriaLabel));
  });
  $$('[data-i18n-content]').forEach((element) => { element.content = t(element.dataset.i18nContent); });
  $('#language-toggle').textContent = translator.locale === 'en' ? 'عربي' : 'EN';
  Object.keys(resultState).forEach(renderResult);
}

function apkResultKey(status) {
  switch (status) {
    case 'structure-only': return 'checks.apk_structure';
    case 'invalid-structure': return 'checks.apk_invalid';
    case 'too-large': return 'checks.apk_too_large';
    default: return 'checks.apk_error';
  }
}

async function changeLocale(locale) {
  const dictionary = await loadDictionary(locale);
  currentLocale = normalizeLocale(locale);
  translator = createTranslator(dictionary, currentLocale);
  try { localStorage.setItem('dooz-locale', currentLocale); } catch { /* Storage is optional. */ }
  renderStatic();
}

function bindEvents() {
  $('#check-link').addEventListener('click', () => {
    const result = inspectLink($('#link-input').value);
    const invalid = result.status === 'invalid';
    setResult(
      'link',
      invalid ? 'checks.link_invalid' : 'checks.link_deferred',
      invalid ? 'error' : 'neutral',
    );
  });

  $('#check-apk').addEventListener('click', async (event) => {
    const button = event.currentTarget;
    const file = $('#apk-input').files?.[0];
    if (!file) {
      setResult('apk', 'checks.choose_file', 'error');
      return;
    }
    button.disabled = true;
    setResult('apk', 'checks.working');
    try {
      const result = await inspectApkFile(file);
      const invalid = result.status === 'invalid-structure' || result.status === 'read-error';
      setResult('apk', apkResultKey(result.status), invalid ? 'error' : 'neutral');
    } catch {
      setResult('apk', 'checks.apk_error', 'error');
    } finally {
      button.disabled = false;
    }
  });

  $('#show-permissions').addEventListener('click', () => {
    setResult('permissions', 'checks.permissions_guidance');
  });

  $('#language-toggle').addEventListener('click', async () => {
    const nextLocale = currentLocale === 'en' ? 'ar_EG' : 'en';
    try {
      await changeLocale(nextLocale);
    } catch (error) {
      console.error(error);
      showToast(t('common.error'));
    }
  });
}

async function init() {
  const requested = new URLSearchParams(location.search).get('lang');
  let saved = null;
  try { saved = localStorage.getItem('dooz-locale'); } catch { /* Storage is optional. */ }
  currentLocale = normalizeLocale(requested || saved || navigator.language || 'en');
  await changeLocale(currentLocale);
  bindEvents();
}

init().catch((error) => {
  console.error(error);
  const container = $('#link-result');
  if (container && translator) {
    container.textContent = t('common.error');
    container.className = 'result error';
  }
});
