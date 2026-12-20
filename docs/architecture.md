# Architecture

Dooz Shield Pro uses a serialized event bus and a central Manager. The bus has no timer loop: an OS hook or an explicit caller enqueues an event, and `drain()` is used only at a lifecycle boundary. Each sub-agent owns a lifecycle and a local rule snapshot. The Manager is the only component that routes events, records policy actions, and requests escalation.

## Event flow

1. An adapter emits an `AgentEvent` with a unique `event_id` and a locale key.
2. The bus deduplicates the ID and serializes handlers.
3. The Manager selects exactly one route: Purifier, Saqr, Der', Kashef, or Baheth.
4. The selected lifecycle moves through `SLEEPING -> WAKING -> ACTIVE -> REPORTING -> SLEEPING`.
5. The agent returns a typed report. The Manager adds latency, timestamp, notification, and evidence metadata.
6. The Manager records a timeline entry and dispatches an explicit action through an adapter.
7. If an artifact is available and escalation is required, a separate Purifier event is queued. No sub-agent mutates another agent directly.
8. Screen-off drains the bus, flushes the timeline, sleeps every lifecycle, and arms lightweight wake latches.

## Trust boundaries

Adapters are injected at the composition root. The reference actions adapter records intended actions rather than deleting files or revoking real permissions. A native Android adapter must implement those operations with user consent and an auditable rollback path. Network inspection never follows redirects unless a transport is explicitly supplied; the reference Der' agent examines only supplied redirect metadata.

## Rule packs

A rule pack is an immutable snapshot with a monotonically increasing version. Baheth verifies the signature before swapping the snapshot. The Manager reapplies hash, domain, destination, and permission-purpose rules to the relevant agents. Invalid or older bundles leave the current snapshot untouched.

## Security limitations

Magic-byte, entropy, URL, and permission heuristics are not a substitute for a vetted antivirus engine. A production deployment needs a native threat model, Android API level target, Keystore-backed signing keys, secure update transport, permission review, and independent penetration testing. The reference implementation intentionally fails to `SUSPICIOUS`/`ERROR` rather than claiming unknown input is safe.
