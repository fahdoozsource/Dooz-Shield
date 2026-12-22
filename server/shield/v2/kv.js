const fallbacks = new WeakMap();

/** Small in-memory KV fallback for reference/tests; production uses FEEDBACK. */
export class MemoryKv {
  constructor() {
    this.values = new Map();
  }

  async get(key, type) {
    const entry = this.values.get(String(key));
    if (!entry || entry.expiresAt <= Date.now()) {
      this.values.delete(String(key));
      return null;
    }
    if (type === 'json') {
      try { return JSON.parse(entry.value); } catch (_) { return null; }
    }
    return entry.value;
  }

  async put(key, value, options = {}) {
    const ttl = Number(options.expirationTtl) || 0;
    this.values.set(String(key), {
      value: String(value),
      expiresAt: ttl > 0 ? Date.now() + ttl * 1000 : Number.POSITIVE_INFINITY,
    });
  }
}

export function withKvFallback(env = {}) {
  if (env.FEEDBACK) return env;
  let fallback = fallbacks.get(env);
  if (!fallback) {
    fallback = new MemoryKv();
    fallbacks.set(env, fallback);
  }
  return { ...env, FEEDBACK: fallback };
}
