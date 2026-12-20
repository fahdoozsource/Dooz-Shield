export const supportedLocales = Object.freeze(['en', 'ar', 'ar_EG']);

export function normalizeLocale(locale = 'en') {
  const normalized = String(locale).replace('-', '_');
  if (normalized === 'ar_EG' || normalized === 'ar_EG_EG') return 'ar_EG';
  if (normalized.startsWith('ar')) return 'ar';
  return 'en';
}

export function directionFor(locale) {
  return normalizeLocale(locale).startsWith('ar') ? 'rtl' : 'ltr';
}

function interpolate(template, params) {
  return template.replace(/\{([A-Za-z0-9_]+)\}/g, (match, key) => (
    Object.hasOwn(params, key) ? String(params[key]) : match
  ));
}

/** Missing keys are errors, never a visible raw-key fallback. */
export function createTranslator(dictionary, locale = 'en') {
  const normalized = normalizeLocale(locale);
  const t = (key, params = {}) => {
    if (!Object.hasOwn(dictionary, key) || typeof dictionary[key] !== 'string' || !dictionary[key]) {
      throw new Error(`Missing localization key: ${key}`);
    }
    return interpolate(dictionary[key], params);
  };
  const tp = (baseKey, count, params = {}) => {
    const category = new Intl.PluralRules(normalized.replace('_', '-')).select(count);
    const specificKey = `${baseKey}_${category}`;
    const key = Object.hasOwn(dictionary, specificKey) ? specificKey : `${baseKey}_other`;
    return t(key, { ...params, count });
  };
  return { t, tp, locale: normalized, direction: directionFor(normalized) };
}

export async function loadDictionary(locale, fetchImpl = globalThis.fetch) {
  const normalized = normalizeLocale(locale);
  const url = new URL(`./${normalized}.json`, import.meta.url);
  const response = await fetchImpl(url);
  if (!response.ok) throw new Error(`Unable to load locale ${normalized}.`);
  return response.json();
}
