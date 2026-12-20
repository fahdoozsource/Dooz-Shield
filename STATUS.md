# Dooz Shield status

Date: 2026-12-20
Branch: `arena/e9e0e656-dooz-shield`

## Current phase: native Android Phase 1

The repository now contains a native Android source skeleton in `app/`, separate from the JavaScript reference implementation. The skeleton includes Kotlin, Compose Material 3, Coroutines, Hilt, Room, DataStore, WorkManager dependencies, Arabic/English resources, RTL/LTR handling, an event bus, lifecycle routing, five agents, a local timeline, and a data-only signed rule-pack verifier.

This is not yet a production-readiness claim. No protection guarantee is made. Android's restrictions are explicit: this phase does not use AccessibilityService, broad storage access, a remote VPN, interception of other apps' downloads, or deletion/quarantine of other apps' files.

## Completed and locally checked

- Reference JavaScript checks: `npm run check` passed.
- Reference tests: `npm test` passed 19/19.
- Reference localization: 169 keys across `en`, `ar`, and `ar_EG` passed validation.
- Native JVM source compilation of the platform-independent event bus, Manager, agents, and rule-pack verifier passed with JDK 17 and Kotlin compiler.
- Native JVM smoke checks passed for deduplication, event routing, screen-off sleep, URL checks, and RSA rule-pack verification.
- Android XML resources were parsed locally; English, Arabic, and Egyptian Arabic resource key sets were checked for parity.

## Pending / not yet verified

- A local Gradle distribution and Android SDK were not available in the initial workspace. The Gradle wrapper and an Android CI job were added, but a local APK build has not yet been completed.
- No APK is claimed until `assembleDebug` succeeds and the artifact is inspected.
- No emulator or physical-device installation, RTL rendering, permission-revocation, battery, thermal, or offline update test has been completed.
- Real download/link/permission interception and cross-app remediation are intentionally not implemented in this phase.
- Baheth verifies supplied data-only envelopes. Network transport and an offline signing-key ceremony remain separate implementation work; the private key is not stored in source control.

## Next actions

1. Run the Android CI job and fix any compiler, Hilt, Room, resource, or lint findings.
2. Produce and inspect a debug APK; record its SHA-256 and build metadata in this file.
3. Install on a test device or emulator and verify Arabic RTL, English LTR, event ordering, screen-off draining, and signed-pack rejection.
4. Add device benchmarks for wake-to-verdict p50/p99, peak RSS, and idle CPU. Existing JavaScript benchmark numbers are not Android-device measurements.
5. Complete later phases only after the native foundation and security review are accepted.
