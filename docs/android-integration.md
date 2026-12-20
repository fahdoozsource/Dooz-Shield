# Android integration contract

The JavaScript reference core is platform-neutral. The native Phase 1 application in `app/` provides the first Android implementation; the Kotlin file in `platform/android/` remains a small integration reference.

## Event sources

- `MainActivity` registers package and screen-off receivers only while the activity exists. Receivers enqueue typed events; they do not scan on the main thread.
- `EventBus` serializes events and deduplicates keys. `Manager` waits for an explicit idle boundary before screen-off sleep.
- Guided demo and user-link actions are explicit local inputs. They are not represented as intercepted system events.

## Action and permission limits

The app declares no dangerous permissions in Phase 1. It does not use AccessibilityService, `MANAGE_EXTERNAL_STORAGE`, a remote VPN, interception of other apps' downloads, or deletion/quarantine of other apps' files. Purifier compares only explicitly supplied signature evidence. Saqr and Der' inspect supplied local metadata; Kashef compares supplied permission purpose. A `DEFERRED` result means required evidence is missing, not that a device is safe.

## Wake and battery behavior

Agents return to `SLEEPING` after each event. Screen-off drains queued work, flushes the local timeline, and sleeps every lifecycle. There is no continuous polling loop. Device battery and thermal measurements must be collected on target hardware before production budgets are set.

## Rule transport and signing

Baheth accepts a signed, data-only envelope containing a version and payload size. RSA verification, version checks, and an atomic Room replacement are implemented. Downloaded content is never executed. The private signing key is not committed; Android Keystore holds a non-exportable key for verification, while offline signing requires a separately reviewed key ceremony and pull request review.

## Required device tests

Before release, test real devices for Arabic RTL and English LTR, locale changes, permission revocation, offline behavior, battery/thermal throttling, signature rejection, and screen-off wake behavior. The web UI is a prototype and is not a substitute for an Android APK.

## Device validation workflow

`.github/workflows/android-device.yml` provides an API 35 x86_64 emulator smoke test. It builds the debug and instrumentation APKs, installs them, launches `MainActivity`, and runs `connectedDebugAndroidTest`. The workflow runs for changes to the device tests/build configuration and can also be dispatched manually after it reaches the default branch. Its current smoke coverage is activity launch, English/Arabic activity locale and layout-direction configuration, and local BaselineStore persistence. Emulator success does not replace physical-device rendering, permission, battery, thermal, offline, or screen-off validation.
