// محرك الحكم: جمع النتائج → درجة → حكم (نظيف/مشبوه/خطير) + نوع الهجمة + الدليل + التوصية.
// الفلسفة نفسها في التشخيص: حكم «بالتحديد» مع دليل، من غير تخمين، وبلهجتين AR/EN.
export const ATTACK_LABELS = {
  phishing: { ar: 'تصيّد (Phishing)', en: 'Phishing' },
  homoglyph: { ar: 'انتحال دومين (Homoglyph)', en: 'Homoglyph / lookalike domain' },
  trojan: { ar: 'تروجان', en: 'Trojan' },
  spyware: { ar: 'برمجية تجسس', en: 'Spyware' },
  adware: { ar: 'برمجية إعلانات', en: 'Adware' },
  riskware: { ar: 'برمجية خطرة محتملة', en: 'Riskware' },
  scam: { ar: 'احتيال وخداع', en: 'Scam / fraud' },
  'open-redirect': { ar: 'تحويل مفتوح (Open Redirect)', en: 'Open redirect' },
  'malicious-script': { ar: 'سكريبت خبيث', en: 'Malicious script' },
  'unwanted-app': { ar: 'تطبيق غير مرغوب', en: 'Unwanted app' },
  'ssrf-probe': { ar: 'محاولة استكشاف داخلي (SSRF)', en: 'SSRF probe' },
  malware: { ar: 'برمجية خبيثة', en: 'Malware' },
  other: { ar: 'تهديد غير مصنّف', en: 'Unclassified threat' }
};

export const VERDICT_LABELS = {
  clean: { ar: 'نظيف ✅', en: 'Clean ✅' },
  suspicious: { ar: 'مشبوه ⚠️', en: 'Suspicious ⚠️' },
  dangerous: { ar: 'خطير 🚫', en: 'Dangerous 🚫' }
};

const REC = {
  phishing: {
    ar: 'ما تدخلش أي بيانات على الرابط ده، وما تحمّلش منه حاجة. لو دخلت بيانات غيّر الباسورد فورًا من الموقع الرسمي.',
    en: 'Do not enter any data on this link and do not download from it. If you already entered data, change your password immediately from the official site.'
  },
  malware: {
    ar: 'ما تثبّتش الملف ده. لو اتثبت، امسحه وغيّر كلمات السر وشغّل فحص للجهاز.',
    en: 'Do not install this file. If installed, remove it, change your passwords, and scan your device.'
  },
  suspicious: {
    ar: 'اتعامل بحذر شديد واتأكد من المصدر قبل أي خطوة. الأفضل تتجنّبه لحد ما تتاكد.',
    en: 'Be very careful and verify the source before any step. Better avoid it until confirmed.'
  },
  clean: {
    ar: 'مفيش مؤشرات خطيرة ظاهرة — بس دايمًا اتأكد من المصدر قبل التحميل أو إدخال بيانات.',
    en: 'No dangerous indicators found — but always verify the source before downloading or entering data.'
  },
  default: {
    ar: 'اتبع أدلة الحماية العامة: تحديث النظام، تحميل من المصادر الرسمية بس، ونسخ احتياطي دوري.',
    en: 'Follow general safety: keep the system updated, install from official sources only, and keep regular backups.'
  }
};

export function scoreToVerdict(score) {
  if (score >= 60) return 'dangerous';
  if (score >= 25) return 'suspicious';
  return 'clean';
}

export function attackLabel(type, lang) {
  const t = ATTACK_LABELS[type] || ATTACK_LABELS.other;
  return lang === 'en' ? t.en : t.ar;
}

// findings: [{ key, weight, detail, ar, en }] — الدليل الخام لكل إشارة.
export function buildVerdict({ subject, kind, findings = [], attackTypes = [], meta = {} }) {
  const score = Math.max(0, Math.min(100, findings.reduce((s, f) => s + (f.weight || 0), 0)));
  const verdict = scoreToVerdict(score);
  const types = [...new Set(attackTypes)].filter((t) => ATTACK_LABELS[t]);
  if (!types.length && verdict !== 'clean') types.push('other');

  const evidence = findings.map((f) => ({ key: f.key, weight: f.weight || 0, detail: String(f.detail || '').slice(0, 300), ar: f.ar, en: f.en }));
  const recs = [];
  const has = (t) => types.includes(t);
  if (has('phishing') || has('homoglyph') || has('scam') || has('open-redirect')) recs.push(REC.phishing);
  if (has('trojan') || has('spyware') || has('malware') || has('unwanted-app') || has('riskware')) recs.push(REC.malware);
  if (verdict === 'suspicious') recs.push(REC.suspicious);
  if (verdict === 'clean') recs.push(REC.clean);
  recs.push(REC.default);

  return {
    subject: String(subject || '').slice(0, 400),
    kind, // 'url' | 'file'
    verdict,
    score,
    attack_types: types.map((t) => ({ id: t, ar: attackLabel(t, 'ar'), en: attackLabel(t, 'en') })),
    findings,
    evidence,
    recommendations: recs.map((r) => ({ ar: r.ar, en: r.en })),
    meta,
    at: Date.now()
  };
}

// صياغة الملخص النصي للنتيجة (يستخدم في الواجهة والتقارير)
export function verdictSummary(v, lang) {
  const l = lang === 'en' ? 'en' : 'ar';
  const label = VERDICT_LABELS[v.verdict][l];
  const types = v.attack_types.map((t) => t[l]).join(l === 'en' ? ', ' : '، ');
  if (v.verdict === 'clean') return l === 'en' ? label + ': no dangerous indicators detected.' : label + ': مفيش مؤشرات خطيرة مكتشفة.';
  return l === 'en' ? label + ': ' + types + '.' : label + ': ' + types + '.';
}
