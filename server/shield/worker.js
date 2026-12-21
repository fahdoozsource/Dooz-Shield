import { ShieldService } from './routes.js';

/**
 * Optional Cloudflare Worker adapter. The main site can mount this handler beside
 * its existing routes without changing those routes. Provide a persistent store
 * in options for production; MemoryShieldStore is only the default reference.
 */
export function createShieldWorker(options = {}) {
  const service = new ShieldService(options);
  let initialization = null;
  const init = () => {
    if (!initialization) initialization = service.init();
    return initialization;
  };
  return {
    async fetch(request) {
      await init();
      return service.handle(request);
    },
    async scheduled() {
      await init();
      return service.scheduled();
    },
  };
}
