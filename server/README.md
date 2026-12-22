# Dooz Shield server module

`shield/` contains the runtime-neutral server brain used by the local reference server and the optional Cloudflare adapter.

- `contract.js`: bounded JSON/base64 handling, stable errors, and privacy helpers.
- `scanners.js`: conservative URL and file analysis; no file execution.
- `store.js` / `node-store.js`: bounded memory and Node file-backed metadata stores.
- `researcher.js`: optional hard-coded public feed normalization; no listed URL is visited.
- `routes.js`: `/api/shield/*` request handling and optional scheduled research.
- `worker.js`: optional Cloudflare Worker mount.

See `docs/server-brain-integration.md` for the API, privacy model, deployment mounting example, and limitations. No secrets belong in this directory.
