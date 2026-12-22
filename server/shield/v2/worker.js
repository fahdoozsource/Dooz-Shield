import { handleV2Shield } from './routes.js';
import { withSecurityHeaders } from './guardian.js';
import { jsonResponse } from '../contract.js';

/** Worker entry point for the shield v2 routes only; existing website handlers stay in worker.js. */
export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    try {
      if (url.pathname === '/healthz') return jsonResponse({ ok: true });
      const response = await handleV2Shield(request, env, ctx, url, env.shieldOptions || {});
      return withSecurityHeaders(response, url.pathname);
    } catch (_) {
      return withSecurityHeaders(jsonResponse({ error: 'internal_error', code: 'internal' }, 500), url.pathname);
    }
  },
};
