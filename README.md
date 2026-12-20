# Dooz Shield Pro

Dooz Shield Pro is an open-source, event-driven security and privacy shield reference implementation. It combines a Manager, five isolated agents, typed events, an explainable trust timeline, bilingual Arabic/English localization, and a modern responsive interface.

> **Current scope:** Android Phase 1 is a native Kotlin/Compose local security review app. It can explain user-supplied link syntax, inspect a user-selected APK's structure and available package metadata, and explain requested permissions in apps visible to Android. The JavaScript implementation remains a deterministic reference core and web prototype with browser-local checks. This project does not claim to be a complete antivirus product or to guarantee protection. See `STATUS.md` for verified and pending work.

## Android application

The native app uses Kotlin, Compose Material 3, Coroutines, Hilt, Room, DataStore, and WorkManager dependencies. It supports English LTR, Arabic RTL, and Egyptian Arabic resources. It declares no dangerous permissions in Phase 1 and contains no Play Services, analytics, ads, or trackers.

Build with JDK 17 and Android SDK 35:

```bash
./gradlew testDebugUnitTest assembleDebug
```

The debug APK is written to `app/build/outputs/apk/debug/`. The Android CI job also uploads it as the `dooz-shield-debug-apk` artifact. A CI artifact is a build result, not a verified public download link; see `STATUS.md` for the current validation and delivery status.

The main Android screen is intentionally simple and Arabic-first:

- **Check a link** examines URL syntax and an optional local denylist without opening the destination. The result appears beside the input and shows the parsed protocol, host, port, path, and connection type. A valid-looking link is not labelled safe because its reputation was not tested.
- **Check an APK** uses Android's document picker to read a user-selected file locally. It calculates a SHA-256 digest, checks basic ZIP/APK structure, reports entry and manifest facts, and uses Android package-archive metadata when available to show the package name and requested permissions. It does not execute the file or request broad storage access. Unknown files produce a limited result, not a safety guarantee.
- **Review app permissions** shows every sensitive requested permission with its full name, possible purpose, and a conservative category-based state: expected, needs review, or possible extra access. Other requested permissions can be expanded for inspection. Requested permissions are not necessarily granted permissions, and the category hint does not prove actual use. Package visibility depends on the device and Android version; this is not a complete installed-app audit.

The guided demo, internal agent cards, battery metrics, and synthetic protection scores are no longer part of the main screen. Link and APK results appear next to their inputs instead of being buried below the installed-app list. Hash and package metadata are shown as facts, not safety scores. Purifier compares only explicitly supplied signature evidence. Missing evidence produces `DEFERRED`, not a safety claim. Automatic virus blocking, cross-app remediation, network interception, and a real threat-intelligence feed remain outside this phase.

## Reference quick start

Requirements: Node.js 22 or newer. There are no runtime npm dependencies.

```bash
npm install
npm test
npm run i18n:validate
npm run check
npm run check:android
npm run dev
```

Open the local URL printed by the development server. The reference UI supports Arabic RTL and English LTR and performs browser-local URL-syntax and selected-file APK-structure checks. Results include parsed link fields, file size, SHA-256, ZIP entry count, and manifest presence. It does not upload the entered link or file, open the destination, inspect installed Android apps, or provide a protection guarantee. The native Android app remains the implementation that reviews visible app permissions and opens system settings.

## Architecture

- `core/manager`: reference event routing, lifecycle state machine, policy actions, escalation, and sleep/wake coordination.
- `core/bus`: deduplicating, serialized event bus with explicit idle draining; agents never poll.
- `core/storage`: bounded timeline storage, quarantine metadata, and atomic rule-pack snapshots.
- `agents/saqr`: pre-commit file/download inspection using magic bytes, entropy, hashes, and structural checks.
- `agents/der`: link, URL, redirect, TLS, homograph, and phishing-indicator inspection.
- `agents/kashef`: permission-purpose and background-behavior anomaly scoring.
- `agents/purifier`: baseline verification, quarantine metadata, rollback, and integrity checks.
- `agents/baheth`: verified signed delta bundles and atomic rule-pack swaps.
- `app/`: native Android Phase 1 application, resources, Hilt modules, Room entities, and Compose UI.
- `proto/agent_events.proto`: versioned IPC contract for all envelopes and reports.
- `platform/shared/ui`: responsive Arabic/English reference interface with browser-local link and APK structural checks; it is not the native Android protection app.
- `platform/android`: native integration contract and broadcast adapter reference.

## Safety and privacy model

The reference core uses injected adapters rather than silently accessing files, sensors, or networks. A malicious verdict produces an explicit action request; the default in-memory adapter records that request without deleting user data. Native adapters must enforce user consent, least privilege, Android Keystore-backed keys, and an auditable rollback path.

Heuristic verdicts are decision support, not a guarantee of safety. Unknown or ambiguous artifacts are marked `SUSPICIOUS` or `DEFERRED`, never automatically labeled safe. No secret is stored in this repository. The native app does not use AccessibilityService, `MANAGE_EXTERNAL_STORAGE`, a remote VPN, interception of other apps' downloads, or deletion/quarantine of other apps' files.

Baheth updates are data-only. Signed envelopes carry a version and payload size, are verified before an atomic Room replacement, and are never executed as code. Private signing keys must remain offline or non-exportable in Android Keystore; updates require review and must not be applied from unverified sources.

## Tests and benchmarks

```bash
npm test                         # localization, agents, and end-to-end lifecycle
npm run i18n:validate            # exact AR/EN key and placeholder parity
npm run check                    # syntax and required-file checks
npm run check:android            # native resource and permission checks
npm run benchmark                # p50/p99 latency, peak RSS, and idle CPU sample
./gradlew testDebugUnitTest      # native JVM tests when Android tooling is available
```

The deterministic reference lifecycle test covers install/baseline, sleep, download, link click, permission escalation, signed delta update, and screen-off sleep. Benchmark results are measurements, not universal performance guarantees; run them on the target Android device before setting production budgets.

## Localization

All user-facing copy is keyed in `i18n/en.json`, `i18n/ar.json`, and `i18n/ar_EG.json` for the reference UI. Native Android copy uses `app/src/main/res/values`, `values-ar`, and `values-ar-rEG`. Validation rejects missing keys, extra keys, empty values, and placeholder mismatches. Logical layout properties and explicit Compose layout direction support RTL mirroring.

## License

See `LICENSE` for the selected open-source license and third-party notices.
