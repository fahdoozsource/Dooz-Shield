import { createServer } from 'node:http';
import { readFile, stat } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { ShieldService } from '../../server/shield/routes.js';
import { FileShieldStore } from '../../server/shield/node-store.js';
import { MemoryShieldStore } from '../../server/shield/store.js';
import { MAX_JSON_BYTES } from '../../server/shield/contract.js';
import { isPrivateStaticFile } from './static-paths.js';

const root = path.resolve(fileURLToPath(new URL('../../', import.meta.url)));
const shieldDataDirectory = path.resolve(process.env.DOOZ_SHIELD_DATA_DIR || path.join(root, 'tmp', 'shield'));
const port = Number(process.env.PORT || 3000);
const host = '0.0.0.0';
const mimeTypes = {
  '.html': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8', '.json': 'application/json; charset=utf-8',
  '.webmanifest': 'application/manifest+json; charset=utf-8', '.svg': 'image/svg+xml',
  '.png': 'image/png', '.ico': 'image/x-icon', '.md': 'text/markdown; charset=utf-8',
  '.proto': 'text/plain; charset=utf-8',
};

let shieldStore;
try {
  const fileStore = new FileShieldStore(shieldDataDirectory);
  await fileStore.init();
  shieldStore = fileStore;
} catch (error) {
  console.error('Shield persistent store unavailable; using memory:', error.message);
  shieldStore = new MemoryShieldStore();
  await shieldStore.init();
}
const shieldService = new ShieldService({
  store: shieldStore,
  appKey: process.env.APP_API_KEY || process.env.VITE_APP_KEY || process.env.DOOZ_SHIELD_APP_KEY || '',
  ownerKey: process.env.OWNERCUSTOM_KEY || process.env.DOOZ_SHIELD_OWNER_KEY || '',
  allowLiveProbe: process.env.DOOZ_SHIELD_ALLOW_LIVE_PROBE === 'true',
  fetchImpl: globalThis.fetch,
});

async function readNodeBody(request) {
  if (request.method === 'GET' || request.method === 'HEAD') return undefined;
  const chunks = [];
  let size = 0;
  for await (const chunk of request) {
    size += chunk.length;
    if (size > MAX_JSON_BYTES + 1024) {
      const error = new Error('payload too large');
      error.status = 413;
      throw error;
    }
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

function webRequest(request, body) {
  const headers = new Headers();
  for (const [key, value] of Object.entries(request.headers)) {
    if (Array.isArray(value)) value.forEach((item) => headers.append(key, item));
    else if (value !== undefined) headers.set(key, String(value));
  }
  const url = new URL(request.url || '/', 'http://dooz.local');
  return new Request(url, {
    method: request.method,
    headers,
    body,
  });
}

async function sendWebResponse(response, webResponse) {
  const headers = {};
  webResponse.headers.forEach((value, key) => { headers[key] = value; });
  const body = Buffer.from(await webResponse.arrayBuffer());
  response.writeHead(webResponse.status, headers);
  response.end(body);
}

const server = createServer(async (request, response) => {
  try {
    const requestUrl = new URL(request.url ?? '/', 'http://dooz.local');
    if (requestUrl.pathname.startsWith('/api/shield/') || requestUrl.pathname === '/api/version') {
      let body;
      try {
        body = await readNodeBody(request);
      } catch (error) {
        response.writeHead(error.status || 413, {
          'Content-Type': 'application/json; charset=utf-8',
          'Cache-Control': 'no-store',
          Connection: 'close',
        });
        response.end(JSON.stringify({ error: 'PAYLOAD_TOO_LARGE', code: 'PAYLOAD_TOO_LARGE' }));
        return;
      }
      const webResponse = await shieldService.handle(webRequest(request, body));
      await sendWebResponse(response, webResponse);
      return;
    }

    let pathname = decodeURIComponent(requestUrl.pathname);
    if (pathname === '/') pathname = '/platform/shared/ui/index.html';
    if (pathname === '/shield' || pathname.startsWith('/shield/')) {
      pathname = `/platform/shared/ui${pathname}`;
    }
    if (pathname.endsWith('/')) pathname += 'index.html';
    if (pathname.split('/').some((segment) => segment.startsWith('.'))) {
      response.writeHead(404).end('Not found');
      return;
    }
    let filePath = path.resolve(root, `.${pathname}`);
    if (!filePath.startsWith(`${root}${path.sep}`)) {
      response.writeHead(403).end('Forbidden');
      return;
    }
    if (isPrivateStaticFile(root, filePath, shieldDataDirectory)) {
      response.writeHead(404).end('Not found');
      return;
    }
    const info = await stat(filePath);
    if (info.isDirectory()) filePath = path.join(filePath, 'index.html');
    const extension = path.extname(filePath);
    if (!mimeTypes[extension]) {
      response.writeHead(404).end('Not found');
      return;
    }
    const content = await readFile(filePath);
    response.writeHead(200, {
      'Content-Type': mimeTypes[extension],
      'Cache-Control': 'no-cache',
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'no-referrer',
      'Content-Security-Policy': "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'",
    });
    response.end(content);
  } catch {
    response.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' }).end('Not found');
  }
});

server.listen(port, host, () => {
  console.log(`Dooz Shield UI listening on ${host}:${port}`);
});

for (const signal of ['SIGINT', 'SIGTERM']) {
  process.on(signal, () => server.close(() => process.exit(0)));
}
