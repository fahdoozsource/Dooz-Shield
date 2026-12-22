import { jsonResponse } from '../contract.js';

// These are the v2 shield buckets only. Existing site buckets are untouched.
export const SHIELD_RATE = Object.freeze({
  shieldScan: Object.freeze({ max: 20, windowMs: 60 * 60 * 1000 }),
  shieldProbe: Object.freeze({ max: 10, windowMs: 60 * 60 * 1000 }),
});

const hits = new Map();
let lastSweep = 0;

export function rateLimited(request, bucket) {
  const config = SHIELD_RATE[bucket];
  if (!config) throw new TypeError(`Unknown shield rate bucket: ${bucket}`);
  const now = Date.now();
  if (now - lastSweep > 10 * 60 * 1000) {
    lastSweep = now;
    for (const [key, value] of hits) {
      if (value.reset <= now) hits.delete(key);
    }
    if (hits.size > 5000) hits.clear();
  }
  const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
  const key = `${bucket}:${ip}`;
  let current = hits.get(key);
  if (!current || current.reset <= now) {
    current = { count: 0, reset: now + config.windowMs };
    hits.set(key, current);
  }
  current.count += 1;
  return current.count > config.max;
}

export function tooMany() {
  return jsonResponse(
    { error: 'استخدمت الخدمة كتير في وقت قصير. استنى شوية وجرّب تاني.', code: 'rate', retry: false },
    429,
  );
}
