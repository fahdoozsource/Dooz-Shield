const dictionary = {
  en: {
    eyebrow: 'SERVER-SIDE REVIEW', title: 'Dooz Shield brain',
    intro: 'Review a link or a selected file on the server. Local and remote evidence stay separate.',
    notice: 'This is decision support, not a guarantee of safety. Files are not executed or stored. Live network probes require explicit consent.',
    urlTitle: 'Check a link', urlDescription: 'Local URL and rule-based review; no destination request by default.',
    urlLabel: 'Link', networkConsent: 'Allow a bounded live probe (HTTPS only)',
    scanUrl: 'Scan link on server', fileTitle: 'Check a file / APK', fileDescription: 'SHA-256 and bounded structural review on the server.',
    fileLabel: 'Select a file', fileLimit: 'Maximum 5 MiB. APK permissions and DEX are reported unavailable unless actually parsed.',
    scanFile: 'Scan file on server', resultTitle: 'Latest result', resultEmpty: 'Run a scan to see evidence and limitations.',
    historyTitle: 'Saved reports', refresh: 'Refresh', historyEmpty: 'No reports yet.',
    threatsTitle: 'Threat intelligence', threatsEmpty: 'No normalized feed items yet.',
    protectionTitle: 'Protection status', home: 'Main site', footer: 'Server-side decision support · no protection guarantee',
    working: 'Working…', error: 'The request failed. Try again.', invalidFile: 'Choose a file no larger than 5 MiB.',
    deferred: 'Deferred — no strong verdict', malicious: 'Malicious evidence', suspicious: 'Suspicious evidence', errorVerdict: 'Invalid or incomplete',
    scope: 'Scope', network: 'Network', source: 'Source', report: 'Report', noFindings: 'No strong finding was returned; this is not proof of safety.',
    recommendations: 'Recommendations', refreshError: 'Could not load server data.', liveDisabled: 'Live probe is disabled on this server.',
    appKey: 'App key (optional; memory only)', appKeyNote: 'Used only for this page session when the server requires X-App-Key.',
    checking: 'checking…', guardianOnline: 'guardian online', guardianOffline: 'guardian offline', threatsLabel: 'threats',
  },
  ar: {
    eyebrow: 'فحص على السيرفر', title: 'عقل دوس شيلد',
    intro: 'راجع رابطًا أو ملفًا محددًا على السيرفر. تظل الأدلة المحلية والخارجية منفصلة.',
    notice: 'النتيجة مساعدة اتخاذ قرار وليست ضمان أمان. لا يتم تشغيل الملفات أو حفظها. الفحص الشبكي المباشر يتطلب موافقة صريحة.',
    urlTitle: 'افحص رابطًا', urlDescription: 'فحص محلي للقواعد والروابط؛ لا يُطلب الوجهة افتراضيًا.',
    urlLabel: 'الرابط', networkConsent: 'اسمح بفحص شبكي محدود (HTTPS فقط)',
    scanUrl: 'افحص الرابط على السيرفر', fileTitle: 'افحص ملفًا / APK', fileDescription: 'SHA-256 ومراجعة هيكلية محدودة على السيرفر.',
    fileLabel: 'اختر ملفًا', fileLimit: 'الحد الأقصى 5 ميبي بايت. الصلاحيات وDEX تظهر غير متاحة إلا إذا تم تحليلها فعليًا.',
    scanFile: 'افحص الملف على السيرفر', resultTitle: 'أحدث نتيجة', resultEmpty: 'شغّل فحصًا لعرض الأدلة والحدود.',
    historyTitle: 'التقارير المحفوظة', refresh: 'تحديث', historyEmpty: 'لا توجد تقارير بعد.',
    threatsTitle: 'استخبارات التهديدات', threatsEmpty: 'لا توجد عناصر feeds بعد.',
    protectionTitle: 'حالة الحماية', home: 'الموقع الرئيسي', footer: 'دعم قرار على السيرفر · دون ضمان حماية',
    working: 'جارٍ…', error: 'فشل الطلب. حاول مرة أخرى.', invalidFile: 'اختر ملفًا لا يزيد عن 5 ميبي بايت.',
    deferred: 'مؤجل — لا حكم قوي', malicious: 'أدلة خبيثة', suspicious: 'أدلة مشبوهة', errorVerdict: 'مدخل غير صالح أو فحص غير مكتمل',
    scope: 'النطاق', network: 'الشبكة', source: 'المصدر', report: 'التقرير', noFindings: 'لم تُرجع نتيجة قوية؛ هذا ليس دليل أمان.',
    recommendations: 'التوصيات', refreshError: 'تعذر تحميل بيانات السيرفر.', liveDisabled: 'الفحص الشبكي المباشر معطل على هذا السيرفر.',
    appKey: 'مفتاح التطبيق (اختياري؛ في الذاكرة فقط)', appKeyNote: 'يُستخدم في هذه الجلسة فقط إذا طلب السيرفر X-App-Key.',
    checking: 'جارٍ التحقق…', guardianOnline: 'الحماية تعمل', guardianOffline: 'الحماية متوقفة', threatsLabel: 'تهديدات',
  },
};

const $ = (selector) => document.querySelector(selector);
let locale = 'en';
let latest = null;
let appKey = '';
const t = (key) => dictionary[locale][key] || dictionary.en[key] || key;

function element(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function applyLanguage() {
  document.documentElement.lang = locale;
  document.documentElement.dir = locale === 'ar' ? 'rtl' : 'ltr';
  document.querySelectorAll('[data-i18n]').forEach((node) => { node.textContent = t(node.dataset.i18n); });
  $('#language').textContent = locale === 'ar' ? 'EN' : 'عربي';
  if (latest) renderResult(latest);
  renderHistory();
  renderThreats();
}

function showError(message) {
  const box = $('#result');
  box.replaceChildren(element('p', 'verdict-ERROR', message || t('error')));
}

function renderResult(report) {
  latest = report;
  const box = $('#result');
  box.replaceChildren();
  const verdict = String(report.verdict || 'DEFERRED').toUpperCase();
  const labels = { MALICIOUS: t('malicious'), SUSPICIOUS: t('suspicious'), DEFERRED: t('deferred'), ERROR: t('errorVerdict') };
  box.append(element('p', `result-summary verdict-${verdict}`, labels[verdict] || verdict));
  box.append(element('p', '', `${report.kind || ''} · ${report.subject || ''}`));
  const meta = element('div', 'meta');
  meta.append(element('span', 'pill', `${t('scope')}: ${report.meta?.scope || 'server-local-heuristic'}`));
  if (report.sha256) meta.append(element('span', 'pill', `SHA-256: ${report.sha256}`));
  if (report.reportId) meta.append(element('span', 'pill', `${t('report')}: ${report.reportId}`));
  box.append(meta);
  if (!report.findings?.length) box.append(element('p', 'muted', t('noFindings')));
  (report.findings || []).forEach((item) => {
    const row = element('div', 'finding');
    row.append(element('strong', `verdict-${item.verdict}`, `${item.key} · ${item.verdict}`));
    row.append(element('p', '', item.detail || ''));
    row.append(element('small', '', `${t('source')}: ${item.source || 'unknown'}`));
    box.append(row);
  });
  if (report.meta?.network) box.append(element('p', 'small', `${t('network')}: ${JSON.stringify(report.meta.network)}`));
  if (report.recommendations?.length) {
    box.append(element('h3', '', t('recommendations')));
    const list = element('ul', 'recommendations');
    report.recommendations.forEach((item) => list.append(element('li', '', locale === 'ar' ? item.ar : item.en)));
    box.append(list);
  }
}

async function api(path, options = {}) {
  const response = await fetch(path, {
    ...options,
    headers: {
      Accept: 'application/json',
      ...(options.body ? { 'Content-Type': 'application/json' } : {}),
      ...(appKey ? { 'X-App-Key': appKey } : {}),
      ...options.headers,
    },
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.code || data.error || `HTTP ${response.status}`);
  return data;
}

function setBusy(busy) {
  $('#scan-url').disabled = busy;
  $('#scan-file').disabled = busy;
  $('#scan-url').textContent = busy ? t('working') : t('scanUrl');
  $('#scan-file').textContent = busy ? t('working') : t('scanFile');
}

async function scanUrl() {
  const value = $('#url').value.trim();
  if (!value) return showError(t('error'));
  setBusy(true);
  try {
    const report = await api('/api/shield/scan-url', {
      method: 'POST', body: JSON.stringify({ url: value, probe: $('#network-consent').checked, consent: $('#network-consent').checked }),
    });
    renderResult(report);
    await refreshHistory();
  } catch (error) { showError(error.message); } finally { setBusy(false); }
}

function toBase64(bytes) {
  let binary = '';
  for (let offset = 0; offset < bytes.length; offset += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(offset, offset + 0x8000));
  }
  return btoa(binary);
}

async function scanFile() {
  const file = $('#file').files?.[0];
  if (!file) return showError(t('error'));
  if (file.size > 5 * 1024 * 1024) return showError(t('invalidFile'));
  setBusy(true);
  try {
    const bytes = new Uint8Array(await file.arrayBuffer());
    const report = await api('/api/shield/scan-file', {
      method: 'POST', body: JSON.stringify({ name: file.name, contentBase64: toBase64(bytes) }),
    });
    renderResult(report);
    await refreshHistory();
  } catch (error) { showError(error.message); } finally { setBusy(false); }
}

let historyItems = [];
let threatItems = [];
function renderHistory() {
  const box = $('#history');
  box.replaceChildren();
  if (!historyItems.length) { box.textContent = t('historyEmpty'); box.className = 'muted'; return; }
  box.className = '';
  historyItems.forEach((item) => {
    const row = element('div', 'history-item');
    row.append(element('strong', `verdict-${item.verdict}`, `${item.kind} · ${item.verdict}`));
    row.append(element('p', '', item.subject || ''));
    row.append(element('small', '', item.at || ''));
    box.append(row);
  });
}
function renderThreats() {
  const box = $('#threats');
  box.replaceChildren();
  if (!threatItems.length) { box.textContent = t('threatsEmpty'); box.className = 'muted'; return; }
  box.className = '';
  threatItems.forEach((item) => {
    const row = element('div', 'threat-item');
    row.append(element('strong', '', item.title || item.id));
    row.append(element('p', '', `${item.type || ''} · ${item.severity || ''} · ${item.source || ''}`));
    box.append(row);
  });
}
async function refreshHistory() {
  try { historyItems = (await api('/api/shield/reports?limit=20')).items || []; renderHistory(); }
  catch { /* Public status remains usable when reports require a key. */ }
}
async function refreshThreats() {
  try { threatItems = (await api('/api/shield/threats?limit=20')).items || []; renderThreats(); }
  catch { /* Keep the current page usable. */ }
}
async function refreshStatus() {
  try {
    const status = await api('/api/shield/status');
    $('#service-status').textContent = `${status.guardian?.enabled ? t('guardianOnline') : t('guardianOffline')} · ${status.threatsCount || 0} ${t('threatsLabel')}`;
    $('#protection').textContent = JSON.stringify({ guardian: status.guardian, researcher: status.researcher, liveProbe: status.liveProbe, limits: status.limits });
  } catch { $('#service-status').textContent = t('refreshError'); }
}

function bind() {
  $('#scan-url').addEventListener('click', scanUrl);
  $('#scan-file').addEventListener('click', scanFile);
  $('#refresh-history').addEventListener('click', refreshHistory);
  $('#language').addEventListener('click', () => { locale = locale === 'en' ? 'ar' : 'en'; applyLanguage(); });
  $('#app-key').addEventListener('input', (event) => { appKey = event.target.value; });
  $('#app-key').addEventListener('change', () => {
    // Reports and rules are authenticated when the server configures a key.
    Promise.all([refreshHistory(), refreshThreats(), refreshStatus()]).catch(() => {});
  });
}

applyLanguage();
bind();
Promise.all([refreshHistory(), refreshThreats(), refreshStatus()]).catch(() => showError(t('refreshError')));
