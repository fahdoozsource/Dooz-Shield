# Dooz Shield server brain integration

## What is in this repository

This branch adds a self-contained server-side integration module and a second web page:

- `platform/shared/ui/shield/`: Arabic/English `/shield` page for URL and selected-file review, saved reports, threat items, and service status.
- `server/shield/`: runtime-neutral scanning, bounded storage, optional research, request routing, and an optional Cloudflare Worker adapter.
- `app/.../security/ShieldBrainClient.kt`: Android client for the same API. The base URL is supplied by the user; the app key is held only in memory for a request.
- `platform/shared/server.js`: local Node adapter for the reference website and API.

The main `dooz-fix-phone` website is a separate repository. This branch does **not** claim to have changed or deployed that repository. The integration files can be mounted there by its owner; see the mounting example below.

## Local run

```bash
npm install
npm run dev
```

Open `http://localhost:3000/shield` (or the port printed by the server). The page uses same-origin `/api/shield/*` requests. The local persistent adapter writes only sanitized report metadata under `tmp/shield/`; that directory is ignored by Git. Raw file bytes are never written by the shield service.

## API contract

All responses are JSON and include `Cache-Control: no-store` plus security headers.

| Route | Method | Purpose |
| --- | --- | --- |
| `/api/shield/status` | GET | Public aggregate service status and limits |
| `/api/shield/threats` | GET | Normalized, bounded threat-feed metadata |
| `/api/shield/scan-url` | POST | `{ "url": "https://…", "probe": false, "consent": false }` |
| `/api/shield/scan-file` | POST | `{ "name": "demo.apk", "contentBase64": "…" }` |
| `/api/shield/reports` | GET | Sanitized saved reports; requires app auth when configured |
| `/api/shield/report?id=…` | GET | One saved report; requires app auth when configured |
| `/api/shield/rules` | GET | Active rule metadata; requires app auth when configured |
| `/api/shield/audit` | GET | Owner-only audit metadata; no URLs, IPs, keys, or bodies |
| `/api/shield/research` | POST | Owner-only manual research run |

A scan returns `reportId`, `subject`, `kind`, `verdict`, `severity`, `findings`, `recommendations`, `meta`, and `at`. Verdicts are `DEFERRED`, `SUSPICIOUS`, `MALICIOUS`, or `ERROR`. `DEFERRED` means that no strong verdict was established; it is not a clean bill of health.

Limits are **5 MiB per file** and **8 MiB per JSON request**. File content is base64-encoded only for transport. The service computes SHA-256 and bounded structural/raw-sample facts, but does not execute the file, decompress a full APK, or claim to have parsed DEX/permissions when it did not.

## Authentication and privacy

- Set `DOOZ_SHIELD_APP_KEY` to require `X-App-Key` for scans, reports, and rules. The Android field and web field keep it in memory only; it is not written to preferences, logs, reports, or Git.
- Set `DOOZ_SHIELD_OWNER_KEY` to enable owner-only audit and manual research routes. Without an owner key, those routes remain closed.
- URL reports remove credentials, query strings, fragments, and the path; stored subjects are origin-only. File reports contain a sanitized name and hash, never the file bytes.
- The optional live probe requires both server enablement (`DOOZ_SHIELD_ALLOW_LIVE_PROBE=true`) and request consent. It uses manual redirects, a timeout, a 16 KiB metadata cap, and private-address/localhost blocks. It returns status/headers only, never page content.
- Production DNS-rebinding protection requires an egress proxy or resolved-address policy at the hosting layer. A URL hostname check alone is not a complete SSRF defense.

## Mounting in the main Cloudflare website

Copy or package `server/shield/` and `platform/shared/ui/shield/` into the main site's deployment, then mount the new handler **in addition to** its existing routes. Do not change existing limits or protected routes.

```js
import { createShieldWorker } from './server/shield/worker.js';

// Provide a persistent D1/KV-backed store in production.
const shield = createShieldWorker({ /* store: persistentStore */ });

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    // Mount before the existing asset fallback; leave existing routes intact.
    if (url.pathname.startsWith('/api/shield/')) return shield.fetch(request, env, ctx);
    // Serve public/shield/index.html and its assets for /shield.
    // Continue with the main site's existing fetch handling.
  },
  async scheduled(event, env, ctx) {
    // Optional; configure the desired cron trigger in the main Worker.
    return shield.scheduled(event, env, ctx);
  },
};
```

`DOOZ_SHIELD_APP_KEY`, `DOOZ_SHIELD_OWNER_KEY`, and `DOOZ_SHIELD_ALLOW_LIVE_PROBE` are read from the Worker `env` on the first invocation. Explicit options passed to `createShieldWorker` take precedence.

The adapter's default store is memory-only and is intended for reference/tests. A production deployment needs a persistent store adapter and distributed rate limiting. The researcher fetches only hard-coded public feeds when explicitly run; it does not visit URLs listed in those feeds. Feed-derived domain rules are marked `SUSPICIOUS` and `reviewRequired`, not automatic proof of malware. No live research run was performed by the tests.

## Android connection

In the Android Scan page, open **Website server brain**, enter the deployed HTTPS base URL, optionally enter the app key, and accept the submission consent. Use **Scan link on server** or **Choose APK for server scan**. Results have the `SERVER_BRAIN` source and are separate from local and VirusTotal results. Android cleartext traffic remains disabled; loopback HTTP is accepted only by the client for loopback tests.

## Validation

```bash
npm run check
npm test
npm run check:android
npm run i18n:validate
./gradlew testDebugUnitTest assembleDebug
```

The server tests use fake fetch implementations and loopback fixtures only. They do not contact VirusTotal, CISA, URLhaus, OpenPhish, NVD, or a user-supplied destination. Kotlin JVM tests cover parsing and a loopback status request. Real-device UI/network testing and deployment to the main website remain pending.
