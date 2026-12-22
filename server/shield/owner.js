import { constantTimeEqual } from './contract.js';

/** Owner authentication uses the existing OWNERCUSTOM_KEY/X-Owner-Key contract. */
export function ownerKeyMatches(key, cfg) {
  let supplied = String(key || '').trim();
  try {
    supplied = decodeURIComponent(supplied);
  } catch (_) {
    // Keep the original value when it is not URI-encoded.
  }
  const expected = String(cfg?.OWNERCUSTOM_KEY || '').trim();
  if (!expected || !supplied) return false;
  return constantTimeEqual(supplied, expected);
}

export function isOwnerRequest(request, cfg) {
  return ownerKeyMatches(request.headers.get('X-Owner-Key'), cfg);
}
