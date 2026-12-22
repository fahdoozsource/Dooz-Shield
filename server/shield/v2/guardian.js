import { appendAudit } from './store.js';
import { MAX_JSON_BYTES, MAX_FILE_BYTES } from '../contract.js';

const BASE_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), payment=(), usb=()',
  'Cross-Origin-Opener-Policy': 'same-origin',
  'Cross-Origin-Resource-Policy': 'same-origin',
};
const SHIELD_CSP = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'; object-src 'none'";
const API_CSP = "default-src 'none'; frame-ancestors 'none'";

export function withSecurityHeaders(response, pathname) {
  const headers = new Headers(response.headers);
  for (const [key, value] of Object.entries(BASE_HEADERS)) {
    if (!headers.has(key)) headers.set(key, value);
  }
  if (pathname?.startsWith('/api/')) {
    if (!headers.has('Content-Security-Policy')) headers.set('Content-Security-Policy', API_CSP);
  } else if (pathname === '/shield' || pathname?.startsWith('/shield/')) {
    headers.set('Content-Security-Policy', SHIELD_CSP);
  }
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

const ATTACK_PATTERNS = [
  { re: /(\.\.\/|\.\.%2f|%2e%2e%2f)/i, key: 'path-traversal', block: true },
  { re: /<script[\s>]|javascript\s*:/i, key: 'xss-try', block: true },
  { re: /(union\s+select|or\s+1\s*=\s*1|';\s*drop\s+table)/i, key: 'sqli-try', block: true },
  { re: /\$\{jndi:|\/bin\/bash\s+-c|;\s*curl\s+http|;\s*wget\s+http/i, key: 'rce-try', block: true },
  { re: /(\/etc\/passwd|\/proc\/self\/environ|windows\\system32)/i, key: 'lfi-try', block: true },
  { re: /base64,\s*[A-Za-z0-9+/=]{200,}/i, key: 'payload-blob', block: false },
  { re: /(sqlmap|nikto|nmap|acunetix|masscan|dirbuster)/i, key: 'scanner-ua', block: false },
];

export function screenRequest(request, bodyText) {
  const findings = [];
  let blocked = false;
  const checks = [request.url, bodyText || '', request.headers.get('User-Agent') || ''];
  for (const text of checks) {
    for (const pattern of ATTACK_PATTERNS) {
      if (pattern.re.test(text)) {
        findings.push({ key: pattern.key, block: pattern.block });
        if (pattern.block) blocked = true;
      }
    }
  }
  return { blocked, findings };
}

export async function auditRequest(request, env, extra = {}) {
  try {
    // Audit metadata is owner-only and deliberately excludes IPs, keys, URLs and bodies.
    await appendAudit(env, {
      path: String(new URL(request.url).pathname).slice(0, 120),
      method: String(request.method).slice(0, 20),
      blocked: !!extra.blocked,
      findings: Array.isArray(extra.findings) ? extra.findings.slice(0, 20).map(String) : [],
    });
  } catch (_) {
    // Auditing must never make a request fail.
  }
}

export function selfAudit(env) {
  const checks = [
    { name: 'GEMINI_API_KEY set', pass: !!env.GEMINI_API_KEY },
    { name: 'APP_API_KEY set', pass: !!env.APP_API_KEY },
    { name: 'FEEDBACK KV bound', pass: !!env.FEEDBACK },
    { name: 'QUOTA DO bound', pass: !!env.QUOTA },
    { name: 'ASSETS bound', pass: !!env.ASSETS },
    { name: 'MAX_JSON_BODY=8MB unchanged', pass: MAX_JSON_BYTES === 8 * 1024 * 1024 },
    { name: 'MAX_FILE=5MB unchanged', pass: MAX_FILE_BYTES === 5 * 1024 * 1024 },
  ];
  const passed = checks.filter((check) => check.pass).length;
  return {
    ok: passed === checks.length,
    passed,
    total: checks.length,
    checks: checks.map((check) => ({ ...check, note: check.pass ? 'ok' : 'unavailable' })),
    at: Date.now(),
  };
}
