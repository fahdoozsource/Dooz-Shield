// تخزين الشيلد (KV = env.FEEDBACK — نفس نمط الموقع): التقارير وقاعدة التهديدات وقواعد الكشف وسجل الرصد.
// كل حاجة لها سقف عشان ما نكبرش على الـKV: التقارير 30 يومًا، القوائم محدودة بعدد محدد.
import {
  MAX_AUDIT_ENTRIES,
  MAX_REPORTS,
  MAX_RULES,
  MAX_THREATS,
} from '../contract.js';

const KV_TTL = 30 * 24 * 60 * 60;
const REPORT_TTL = 30 * 24 * 60 * 60; // 30 يومًا
const MAX_AUDIT = MAX_AUDIT_ENTRIES;

const K = {
  reports: 'shield:reports',
  report: (id) => 'shield:report:' + id,
  rules: 'shield:rules',
  threats: 'shield:threats',
  audit: 'shield:audit',
  research: 'shield:research',
  status: 'shield:status'
};

async function readJson(env, key, fallback) {
  try {
    const v = await env.FEEDBACK.get(key, 'json');
    return v == null ? fallback : v;
  } catch (_) { return fallback; }
}
async function writeJson(env, key, value, ttl) {
  await env.FEEDBACK.put(key, JSON.stringify(value), { expirationTtl: ttl || KV_TTL });
}

export async function saveReport(env, report) {
  const id = 'r' + Date.now().toString(36) + Math.random().toString(36).slice(2, 8);
  const full = { ...report, id, savedAt: Date.now() };
  await writeJson(env, K.report(id), full, REPORT_TTL);
  const index = await readJson(env, K.reports, []);
  index.unshift({ id, savedAt: full.savedAt, kind: full.kind, subject: String(full.subject || '').slice(0, 200), verdict: full.verdict });
  await writeJson(env, K.reports, index.slice(0, MAX_REPORTS), REPORT_TTL);
  return full;
}

export async function getReport(env, id) {
  const safe = String(id || '').replace(/[^a-z0-9]/gi, '').slice(0, 40);
  if (!safe) return null;
  return readJson(env, K.report(safe), null);
}

export async function listReports(env) {
  return readJson(env, K.reports, []);
}

export async function getRules(env) {
  return readJson(env, K.rules, []);
}

// إضافة قواعد كشف جديدة (من الباحث): بدون تكرار، وتحت السقف.
export async function addRules(env, rules) {
  const existing = await getRules(env);
  const seen = new Set(existing.map((r) => r.kind + '|' + r.value));
  let added = 0;
  for (const r of rules) {
    const key = r.kind + '|' + r.value;
    if (!r || seen.has(key) || typeof r.value !== 'string' || !r.value.trim()) continue;
    seen.add(key);
    existing.push({ kind: r.kind, value: r.value.trim().slice(0, 120), note: String(r.note || '').slice(0, 200), severity: r.severity || 'medium', source: String(r.source || '').slice(0, 120), added: Date.now() });
    added++;
  }
  await writeJson(env, K.rules, existing.slice(-MAX_RULES));
  return { added, total: Math.min(existing.length, MAX_RULES) };
}

export async function getThreats(env) {
  return readJson(env, K.threats, []);
}

export async function saveThreats(env, threats) {
  const merged = [...threats, ...(await getThreats(env))];
  const seen = new Set();
  const out = [];
  for (const t of merged) {
    const key = (t.title || '') + '|' + (t.source || '');
    if (!t || seen.has(key) || !t.title) continue;
    seen.add(key);
    out.push({
      title: String(t.title).slice(0, 200), type: String(t.type || 'other').slice(0, 40),
      severity: ['low', 'medium', 'high', 'critical'].includes(t.severity) ? t.severity : 'medium',
      what: String(t.what || '').slice(0, 600), defense: String(t.defense || '').slice(0, 600),
      // حقول مزدوجة اللغات (من مترجم الباحث): الواجهة بتعرض حسب لغة الجهاز
      title_ar: String(t.title_ar || '').slice(0, 200), title_en: String(t.title_en || '').slice(0, 200),
      what_ar: String(t.what_ar || '').slice(0, 600), what_en: String(t.what_en || '').slice(0, 600),
      defense_ar: String(t.defense_ar || '').slice(0, 600), defense_en: String(t.defense_en || '').slice(0, 600),
      source: String(t.source || '').slice(0, 160), added: t.added || Date.now(),
      translation_status: ['partial', 'translated'].includes(t.translation_status) ? t.translation_status : 'unavailable'
    });
    if (out.length >= MAX_THREATS) break;
  }
  await writeJson(env, K.threats, out);
  return out;
}

export async function appendAudit(env, entry) {
  const log = await readJson(env, K.audit, []);
  log.unshift({ ...entry, at: Date.now() });
  await writeJson(env, K.audit, log.slice(0, MAX_AUDIT));
}

export async function getAudit(env) {
  return readJson(env, K.audit, []);
}

export async function saveResearchReport(env, rep) {
  await writeJson(env, K.research, rep);
  const status = await readJson(env, K.status, {});
  await writeJson(env, K.status, { ...status, lastResearchAt: Date.now(), lastResearchOk: rep.ok !== false });
  return rep;
}

export async function getResearchReport(env) {
  return readJson(env, K.research, null);
}

export async function getStatus(env) {
  const [status, rules, threats, reports, audit, research] = await Promise.all([
    readJson(env, K.status, {}), getRules(env), getThreats(env), listReports(env), getAudit(env), getResearchReport(env)
  ]);
  return {
    guardian: true,
    lastResearchAt: research ? research.at : (status.lastResearchAt || null),
    rulesCount: rules.length,
    threatsCount: threats.length,
    reportsCount: reports.length,
    auditCount: audit.length,
    lastAudit: research && research.audit ? research.audit : null
  };
}
