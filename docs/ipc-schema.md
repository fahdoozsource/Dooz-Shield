# IPC schema

The canonical schema is `proto/agent_events.proto` (package `dooz.shield.v1`). JavaScript mirrors its vocabulary in `core/bus/envelope.js`.

Every event has `event_id`, `event_type`, `locale_key`, and a typed `payload`. Every report/envelope contains:

- `event_id` and `agent_id`
- `confidence` in the inclusive range 0–1
- `severity`, `verdict`, and `recommended_action`
- `artifacts` and evidence metadata
- non-negative integer `latency_us`
- `locale_key` and Unix-millisecond `timestamp_ms`
- an escalation flag and a localized notification key

The lifecycle has only `SLEEPING`, `WAKING`, `ACTIVE`, and `REPORTING` states. `QUARANTINED` and `THROTTLED` are policy metadata, not extra lifecycle states. Invalid transitions throw instead of being silently accepted.

The event bus serializes handlers to prevent concurrent mutation of the same event. Nested escalation events are published without being awaited by the active handler; `drain()` establishes a quiescent boundary for tests and screen-off.

Rule deltas contain a version, a rules array, and an HMAC-SHA256 signature in the reference implementation. Production provisioning should use an asymmetric Keystore-backed signing key and a verified transport; the signing secret is injected and is never committed.
