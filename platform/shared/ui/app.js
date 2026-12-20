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
const detail = (label, value) => ({ label, value });
const localizedDetail = (label, valueKey, params) => ({ label, valueKey, params });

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
  element.replaceChildren();
  element.className = state ? `result ${state.tone}` : 'result';
  if (!state) return;

  const summary = document.createElement('p');
  summary.className = 'result-summary';
  summary.textContent = t(state.key);
  element.append(summary);

  if (state.subject) {
    const subject = document.createElement('p');
    subject.className = 'result-subject';
    subject.textContent = state.subject;
    element.append(subject);
  }

  (state.details || []).forEach((item) => {
    const row = document.createElement('div');
    row.className = 'result-detail';
    const label = document.createElement('span');
    label.className = 'result-detail-label';
    label.textContent = t(item.label);
    const value = document.createElement('span');
    value.className = 'result-detail-value';
    value.textContent = item.valueKey ? t(item.valueKey, item.params) : item.value;
    row.append(label, value);
    element.append(row);
  });
}

function setResult(name, key, tone = 'neutral', details = [], subject = '') {
  resultState[name] = { key, tone, details, subject };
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

function linkDetails(result) {
  if (result.status === 'invalid') {
    return [localizedDetail('checks.network_scope', 'checks.no_network')];
  }
  const details = [
    detail('checks.protocol', result.protocol),
    detail('checks.host', result.hostname),
    detail('checks.port', result.port),
    detail('checks.path', result.path),
    localizedDetail('checks.connection', result.secure ? 'checks.https' : 'checks.http'),
  ];
  if (result.hasCredentials) {
    details.push(localizedDetail('checks.credentials', 'checks.credentials_present'));
  }
  if (result.isIpHost) {
    details.push(localizedDetail('checks.raw_ip', 'checks.raw_ip_value'));
  }
  if (result.isPunycode) {
    details.push(localizedDetail('checks.punycode', 'checks.punycode_value'));
  }
  details.push(localizedDetail('checks.network_scope', 'checks.no_network'));
  return details;
}

function apkDetails(result) {
  if (!Number.isFinite(result.size)) return [];
  const details = [
    localizedDetail('checks.file_size', 'checks.bytes', { count: result.size }),
  ];
  if (result.sha256) details.push(detail('checks.sha256', result.sha256));
  if (Number.isFinite(result.entries)) {
    details.push(detail('checks.zip_entries', String(result.entries)));
  }
  if (typeof result.hasManifest === 'boolean') {
    details.push(localizedDetail(
      'checks.manifest',
      result.hasManifest ? 'checks.present' : 'checks.missing',
    ));
  }
  details.push(localizedDetail('checks.apk_scope', 'checks.apk_scope_value'));
  return details;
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
    const input = $('#link-input');
    const result = inspectLink(input.value);
    const invalid = result.status === 'invalid';
    setResult(
      'link',
      invalid ? 'checks.link_invalid' : 'checks.link_deferred',
      invalid ? 'error' : 'neutral',
      linkDetails(result),
      input.value.trim(),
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
    setResult('apk', 'checks.working', 'neutral', [], file.name || '');
    try {
      const result = await inspectApkFile(file);
      const invalid = result.status === 'invalid-structure' || result.status === 'read-error';
      setResult(
        'apk',
        apkResultKey(result.status),
        invalid ? 'error' : 'neutral',
        apkDetails(result),
        file.name || '',
      );
    } catch {
      setResult('apk', 'checks.apk_error', 'error', [], file.name || '');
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
