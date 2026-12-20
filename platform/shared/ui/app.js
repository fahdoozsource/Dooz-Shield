import {
  createTranslator, directionFor, loadDictionary, normalizeLocale,
} from '../../../i18n/index.js';

const agentIds = ['manager', 'purifier', 'saqr', 'der', 'kashef', 'baheth'];
const eventKeys = {
  'event.scan.baseline': 'event.baseline',
  'event.download.started': 'event.download',
  'event.file.pre_write': 'event.download',
  'event.link.clicked': 'event.link',
  'event.permission.accessed': 'event.permission',
  'event.purifier.escalation': 'event.escalation',
  'event.delta.refresh': 'event.delta',
};
const $ = (selector) => document.querySelector(selector);
const $$ = (selector) => [...document.querySelectorAll(selector)];

let engine;
let dictionary = {};
let translator;
let currentLocale = 'en';
let latestReport = null;
let privacyReport = { score: 100, recommendations: ['privacy.no_issues'] };
let toastTimer;

const escapeHtml = (value) => String(value).replace(/[&<>'"]/g, (character) => ({
  '&': '&amp;', '<': '&lt;', '>': '&gt;', "'": '&#39;', '"': '&quot;',
}[character]));

const t = (key, params) => translator.t(key, params);
const hasKey = (key) => Object.hasOwn(dictionary, key);
const agentLabel = (id) => hasKey(`agent.${id}`) ? t(`agent.${id}`) : t('common.unavailable');
const eventLabel = (type) => hasKey(eventKeys[type] ?? '') ? t(eventKeys[type]) : t('common.unavailable');
const verdictLabel = (verdict) => hasKey(`verdict.${String(verdict).toLowerCase()}`)
  ? t(`verdict.${String(verdict).toLowerCase()}`) : t('common.unavailable');
const evidenceLabel = (code) => hasKey(`evidence.${code}`) ? t(`evidence.${code}`) : t('common.unavailable');

function showToast(message) {
  const toast = $('#toast');
  toast.textContent = message;
  toast.classList.add('visible');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => toast.classList.remove('visible'), 3600);
}

function setView(view) {
  $$('.tab').forEach((tab) => {
    const active = tab.dataset.view === view;
    tab.classList.toggle('active', active);
    tab.setAttribute('aria-selected', String(active));
  });
  $$('.view').forEach((section) => { section.hidden = section.id !== `view-${view}`; });
  if (view === 'timeline') renderTimeline();
}

function renderStatic() {
  document.documentElement.lang = translator.locale;
  document.documentElement.dir = directionFor(translator.locale);
  document.title = t('app.title');
  $$('[data-i18n]').forEach((element) => { element.textContent = t(element.dataset.i18n); });
  $$('[data-i18n-aria-label]').forEach((element) => {
    element.setAttribute('aria-label', t(element.dataset.i18nAriaLabel));
  });
  $$('[data-i18n-title]').forEach((element) => { element.title = t(element.dataset.i18nTitle); });
  $$('[data-i18n-content]').forEach((element) => { element.content = t(element.dataset.i18nContent); });
  $('#language-toggle').textContent = translator.locale === 'en' ? 'عربي' : 'EN';
}

function renderAgents() {
  const snapshot = engine.snapshot();
  $('#agent-grid').innerHTML = agentIds.map((id) => {
    const state = snapshot.agents[id]?.state ?? 'SLEEPING';
    const active = state === 'ACTIVE' || state === 'WAKING' || state === 'REPORTING';
    return `<article class="agent-card"><div class="agent-card-header"><div class="agent-name"><span class="agent-avatar" aria-hidden="true">${escapeHtml(id.slice(0, 1).toUpperCase())}</span><span>${escapeHtml(agentLabel(id))}</span></div><span class="agent-state ${active ? 'active' : ''}">${escapeHtml(t(active ? 'agent.active' : 'agent.sleeping'))}</span></div><p>${escapeHtml(t(`agent.${id}.description`))}</p></article>`;
  }).join('');
}

function renderStats() {
  const snapshot = engine.snapshot();
  const entries = snapshot.timeline;
  const sleeping = Object.values(snapshot.agents).filter((agent) => agent.state === 'SLEEPING').length;
  $('#stat-agents').textContent = String(sleeping);
  $('#stat-events').textContent = translator.tp('plural.event', entries.length);
  $('#stat-saved').textContent = t('stats.saved_value');
  const score = Math.max(0, 100 - entries.filter((entry) => entry.verdict === 'MALICIOUS').length * 20
    - entries.filter((entry) => entry.verdict === 'SUSPICIOUS' || entry.verdict === 'ERROR').length * 5);
  $('#hero-score').textContent = t('hero.score_value', { score });
}

function renderLatest() {
  const container = $('#latest-decision');
  if (!latestReport) {
    container.innerHTML = `<span class="decision-label">${escapeHtml(t('demo.result'))}</span><p>${escapeHtml(t('demo.empty'))}</p>`;
    return;
  }
  const notification = latestReport.notification;
  const message = notification ? t(notification.locale_key, notification.params ?? {}) : verdictLabel(latestReport.verdict);
  const evidence = latestReport.metadata?.evidence ?? [];
  const chips = evidence.slice(0, 3).map((code) => `<span class="meta-chip">${escapeHtml(evidenceLabel(code))}</span>`).join('');
  container.innerHTML = `<span class="decision-label">${escapeHtml(t('demo.result'))}</span><p>${escapeHtml(message)}</p><div class="decision-meta"><span class="meta-chip">${escapeHtml(agentLabel(latestReport.agent_id))}</span><span class="meta-chip">${escapeHtml(verdictLabel(latestReport.verdict))}</span><span class="meta-chip">${escapeHtml(t('timeline.latency_value', { value: latestReport.latency_us }))}</span>${chips}</div>`;
}

function renderTimeline() {
  const entries = engine.snapshot().timeline;
  $('#timeline-empty').hidden = entries.length > 0;
  $('#timeline-body').innerHTML = entries.map((entry) => {
    const evidence = (entry.evidence ?? []).slice(0, 2).map((code) => `<small>${escapeHtml(evidenceLabel(code))}</small>`).join('');
    return `<tr><td>${escapeHtml(eventLabel(entry.event_type))}</td><td>${escapeHtml(agentLabel(entry.agent_id))}</td><td><span class="verdict-badge ${escapeHtml(String(entry.verdict).toLowerCase())}">${escapeHtml(verdictLabel(entry.verdict))}</span>${evidence}</td><td>${escapeHtml(t('timeline.latency_value', { value: entry.latency_us }))}</td></tr>`;
  }).join('');
}

const initialPermissions = [
  { permission: 'CAMERA', purpose: 'VIDEO_CAPTURE' },
  { permission: 'MICROPHONE', purpose: 'AUDIO_RECORDING' },
];

function renderPrivacy() {
  if (!privacyReport) privacyReport = engine.kashef.buildPrivacyReport('demo.app', initialPermissions);
  $('#privacy-score').textContent = t('privacy.score_value', { score: privacyReport.score });
  $('#privacy-audit-result').textContent = t('privacy.audit_result', { score: privacyReport.score });
  const observations = privacyReport.score === 100 ? initialPermissions : [
    { permission: 'CAMERA', purpose: 'VIDEO_CAPTURE' },
    { permission: 'ACCESSIBILITY', purpose: 'UNKNOWN' },
  ];
  const purposeKeys = {
    VIDEO_CAPTURE: 'purpose.video_capture', AUDIO_RECORDING: 'purpose.audio_recording',
    UNKNOWN: 'purpose.unknown',
  };
  const permissionKeys = {
    CAMERA: 'permission.camera', MICROPHONE: 'permission.microphone', ACCESSIBILITY: 'permission.accessibility',
  };
  $('#privacy-list').innerHTML = observations.map((observation) => {
    const justified = observation.purpose !== 'UNKNOWN';
    return `<div class="permission-row"><div class="permission-name"><strong>${escapeHtml(t(permissionKeys[observation.permission]))}</strong><small>${escapeHtml(t(purposeKeys[observation.purpose]))}</small></div><span class="permission-note">${escapeHtml(t(justified ? 'privacy.no_issues' : 'privacy.review_permissions'))}</span></div>`;
  }).join('');
}

function renderBattery() {
  const budget = engine.budget.snapshot();
  $('#battery-level').textContent = t('battery.level_value', { value: budget.battery_level });
  $('#battery-fill').style.width = `${budget.battery_level}%`;
  $('#battery-thermal').textContent = t('battery.thermal_value', { value: budget.thermal_celsius });
  $('#battery-charging').textContent = t(budget.charging ? 'battery.yes' : 'battery.no');
  $('#battery-metered').textContent = t(budget.metered ? 'battery.yes' : 'battery.no');
}

function renderAll() {
  renderStatic();
  renderAgents();
  renderStats();
  renderLatest();
  renderTimeline();
  renderPrivacy();
  renderBattery();
}

async function perform(action, button) {
  if (button) button.disabled = true;
  try {
    latestReport = await action();
    renderAll();
    const notification = latestReport?.notification;
    if (notification) showToast(t(notification.locale_key, notification.params ?? {}));
  } catch (error) {
    console.error(error);
    showToast(t('common.error'));
  } finally {
    if (button) button.disabled = false;
  }
}

function bindEvents() {
  $$('.tab').forEach((tab) => tab.addEventListener('click', () => setView(tab.dataset.view)));
  $('#view-timeline-button').addEventListener('click', () => setView('timeline'));
  $('#refresh-timeline').addEventListener('click', () => { renderTimeline(); showToast(t('common.refresh')); });
  $('#run-check').addEventListener('click', (event) => perform(async () => {
    await engine.download({ name: 'holiday-photo.jpg', content: 'Dooz Shield safe demo' });
    return engine.clickLink('https://example.com');
  }, event.currentTarget));
  $('#demo-safe').addEventListener('click', (event) => perform(
    () => engine.download({ name: 'notes.txt', content: 'A safe reference artifact' }), event.currentTarget,
  ));
  $('#demo-link').addEventListener('click', (event) => perform(
    () => engine.clickLink('http://phishing-example.invalid/login'), event.currentTarget,
  ));
  $('#demo-permission').addEventListener('click', (event) => perform(() => engine.permission({
    permission: 'ACCESSIBILITY', purpose: 'UNKNOWN', background: true, network: true,
    destination: 'unknown.invalid', appId: 'demo.app',
    artifact: { name: 'permission-artifact.txt', content: 'Reference artifact' },
  }), event.currentTarget));
  $('#reset-demo').addEventListener('click', (event) => perform(async () => {
    const { ShieldEngine } = await import('../../../core/manager/shield-engine.js');
    engine = new ShieldEngine();
    await engine.install({ artifacts: [{ name: 'welcome.txt', content: 'Dooz Shield reference demo' }] });
    latestReport = null;
    privacyReport = engine.kashef.buildPrivacyReport('demo.app', initialPermissions);
    setView('overview');
    return null;
  }, event.currentTarget));
  $('#run-privacy-audit').addEventListener('click', () => {
    privacyReport = engine.kashef.buildPrivacyReport('demo.app', [
      { permission: 'CAMERA', purpose: 'VIDEO_CAPTURE' },
      { permission: 'ACCESSIBILITY', purpose: 'UNKNOWN' },
    ]);
    renderPrivacy();
    showToast(t('privacy.audit_result', { score: privacyReport.score }));
  });
  $('#copy-privacy').addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(t('privacy.audit_result', { score: privacyReport.score }));
      showToast(t('action.copied'));
    } catch {
      showToast(t('common.unavailable'));
    }
  });
  $('#language-toggle').addEventListener('click', async () => {
    currentLocale = currentLocale === 'en' ? 'ar_EG' : 'en';
    try {
      dictionary = await loadDictionary(currentLocale);
      translator = createTranslator(dictionary, currentLocale);
      try { localStorage.setItem('dooz-locale', currentLocale); } catch { /* Storage is optional. */ }
      renderAll();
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
  dictionary = await loadDictionary(currentLocale);
  translator = createTranslator(dictionary, currentLocale);
  const { ShieldEngine } = await import('../../../core/manager/shield-engine.js');
  engine = new ShieldEngine();
  await engine.install({ artifacts: [{ name: 'welcome.txt', content: 'Dooz Shield reference demo' }] });
  privacyReport = engine.kashef.buildPrivacyReport('demo.app', initialPermissions);
  bindEvents();
  renderAll();
}

init().catch((error) => {
  console.error(error);
  const container = $('#latest-decision');
  if (container) container.textContent = translator ? t('common.error') : '';
});
