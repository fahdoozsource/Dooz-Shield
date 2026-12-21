import { ShieldService } from './routes.js';

/**
 * Optional Cloudflare Worker adapter. The main site can mount this handler beside
 * its existing routes without changing those routes. Provide a persistent store
 * in options for production; MemoryShieldStore is only the default reference.
 *
 * Environment variables are read on the first fetch/scheduled invocation so a
 * module-level `createShieldWorker()` works with Cloudflare's env argument.
 */
export function createShieldWorker(options = {}) {
  let service = null;
  let initialization = null;
  const getService = (env = {}) => {
    if (!service) {
      service = new ShieldService({
        ...options,
        appKey: options.appKey ?? env.DOOZ_SHIELD_APP_KEY ?? '',
        ownerKey: options.ownerKey ?? env.DOOZ_SHIELD_OWNER_KEY ?? '',
        allowLiveProbe: options.allowLiveProbe ?? (env.DOOZ_SHIELD_ALLOW_LIVE_PROBE === 'true'),
      });
    }
    return service;
  };
  const init = async (env) => {
    const current = getService(env);
    if (!initialization) {
      initialization = current.init().catch((error) => {
        initialization = null;
        throw error;
      });
    }
    await initialization;
    return current;
  };
  return {
    async fetch(request, env, _ctx) {
      const current = await init(env);
      return current.handle(request);
    },
    async scheduled(event, env, _ctx) {
      const current = await init(env);
      return current.scheduled();
    },
  };
}
