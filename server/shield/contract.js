export const MAX_FILE_BYTES = 5 * 1024 * 1024;
export const MAX_JSON_BYTES = 8 * 1024 * 1024;
export const MAX_URL_LENGTH = 2048;
export const MAX_REPORTS = 100;
export const MAX_THREATS = 500;
export const MAX_RULES = 500;
export const MAX_AUDIT_ENTRIES = 200;

const encoder = new TextEncoder();

export class ShieldError extends Error {
  constructor(code, status = 400, detail = code) {
    super(detail);
    this.name = 'ShieldError';
    this.code = code;
    this.status = status;
  }
}

export function securityHeaders(api = true) {
  return {
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
    'X-Frame-Options': 'DENY',
    ...(api ? {
      'Content-Security-Policy': "default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
    } : {}),
  };
}

export function jsonResponse(value, status = 200, headers = {}) {
  return new Response(JSON.stringify(value), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      ...securityHeaders(true),
      ...headers,
    },
  });
}

export function shieldError(error) {
  if (error instanceof ShieldError) {
    return jsonResponse({ error: error.code, code: error.code }, error.status);
  }
  return jsonResponse({ error: 'INTERNAL_ERROR', code: 'INTERNAL_ERROR' }, 500);
}

export async function readJson(request, maxBytes = MAX_JSON_BYTES) {
  const declared = Number(request.headers.get('content-length') || 0);
  if (Number.isFinite(declared) && declared > maxBytes) {
    throw new ShieldError('PAYLOAD_TOO_LARGE', 413);
  }
  const contentType = request.headers.get('content-type') || '';
  if (contentType && !contentType.toLowerCase().includes('application/json')) {
    throw new ShieldError('INVALID_CONTENT_TYPE', 415);
  }
  const buffer = await request.arrayBuffer();
  if (buffer.byteLength > maxBytes) throw new ShieldError('PAYLOAD_TOO_LARGE', 413);
  let text;
  try {
    text = new TextDecoder('utf-8', { fatal: true }).decode(buffer);
  } catch {
    throw new ShieldError('INVALID_JSON', 400);
  }
  let value;
  try {
    value = JSON.parse(text);
  } catch {
    throw new ShieldError('INVALID_JSON', 400);
  }
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new ShieldError('INVALID_JSON', 400);
  }
  return value;
}

export function decodeBase64(value) {
  if (typeof value !== 'string' || value.length === 0 || value.length % 4 !== 0) {
    throw new ShieldError('INVALID_FILE_ENCODING', 400);
  }
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(value) || value.includes('=')) {
    // Padding is allowed only at the end; the expression above is deliberately
    // supplemented by the round-trip check below.
    if (!/^[A-Za-z0-9+/]+={0,2}$/.test(value)) {
      throw new ShieldError('INVALID_FILE_ENCODING', 400);
    }
  }
  const maxEncoded = Math.ceil(MAX_FILE_BYTES / 3) * 4;
  if (value.length > maxEncoded) throw new ShieldError('FILE_TOO_LARGE', 413);
  let binary;
  try {
    binary = globalThis.atob(value);
  } catch {
    throw new ShieldError('INVALID_FILE_ENCODING', 400);
  }
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index += 1) bytes[index] = binary.charCodeAt(index);
  if (bytes.byteLength > MAX_FILE_BYTES) throw new ShieldError('FILE_TOO_LARGE', 413);
  // Reject non-canonical padding and any decoder leniency.
  if (globalThis.btoa(binary) !== value) throw new ShieldError('INVALID_FILE_ENCODING', 400);
  return bytes;
}

export function constantTimeEqual(left, right) {
  const a = encoder.encode(String(left ?? ''));
  const b = encoder.encode(String(right ?? ''));
  let difference = a.length ^ b.length;
  const length = Math.max(a.length, b.length);
  for (let index = 0; index < length; index += 1) {
    difference |= (a[index % (a.length || 1)] || 0) ^ (b[index % (b.length || 1)] || 0);
  }
  return difference === 0;
}

export function sanitizeUrl(value, { preservePath = false } = {}) {
  try {
    const url = new URL(String(value));
    url.username = '';
    url.password = '';
    url.search = '';
    url.hash = '';
    if (!preservePath) url.pathname = '/';
    return url.toString();
  } catch {
    return '';
  }
}

export function sanitizeFileName(value) {
  const name = String(value || 'file')
    .split(/[\\/]/)
    .pop()
    .replace(/[\u0000-\u001f\u007f]/g, '')
    .trim()
    .slice(0, 120);
  return name || 'file';
}

export function boundedText(value, max = 300) {
  return String(value ?? '').replace(/[\u0000-\u001f\u007f]/g, ' ').trim().slice(0, max);
}
