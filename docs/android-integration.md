# Android integration contract

The JavaScript reference core is platform-neutral. The native Phase 1 application in `app/` provides the first Android implementation; the Kotlin file in `platform/android/` remains a small integration reference.

## Event sources

- `MainActivity` registers package and screen-off receivers only while the activity exists. Receivers enqueue typed events; they do not scan on the main thread.
- `EventBus` serializes events and deduplicates keys. `Manager` waits for an explicit idle boundary before screen-off sleep.
- User-link and user-selected APK actions are explicit user inputs. They are not represented as intercepted system events. Link network inspection is a separate opt-in action; it uses bounded HTTP requests and never renders a page or executes JavaScript. The optional VirusTotal action is separately consented and can return provider engine and URL observation facts; it does not execute JavaScript in the app.
- The document picker reads only the file the user chooses. It does not request `MANAGE_EXTERNAL_STORAGE` or scan private files in the background. APK inspection reports size, SHA-256, ZIP entries, manifest presence, DEX/signature facts, bounded static indicators, and—when Android can parse the selected archive—package name, components, signatures, and requested permissions. Temporary metadata copies are deleted after inspection. The external APK flow reads one bounded snapshot, inspects that snapshot locally, and uploads the same bytes only after consent; it never executes the APK on the phone.
- The permission review uses `PackageManager` for apps visible under Android package-visibility rules. A `<queries>` launcher intent is declared instead of `QUERY_ALL_PACKAGES`. It includes system/user origin and install source only when Android provides evidence, requested versus granted permission state, possible purpose, and a conservative category-based assessment. Other requested permissions are available in an expandable section. Unknown origin or grant state is shown as unknown, never guessed.

## Action and permission limits

The app declares only the normal `INTERNET` permission for user-consented network and external-provider requests; it declares no dangerous permissions. It does not use AccessibilityService, `MANAGE_EXTERNAL_STORAGE`, a remote VPN, interception of other apps' downloads, or deletion/quarantine of other apps' files. APK inspection calculates a digest and performs bounded static structure/DEX/package review; it does not execute the file on the phone or claim to detect every virus. Local link inspection can follow a bounded redirect chain, inspect TLS/status/content type, and read a bounded content prefix after consent; it does not run scripts. The optional VirusTotal client uses an API key in memory and requires explicit consent before any submission. It can show engine detections and provider URL observations; APK sandbox behavior, requested runtime permissions, and provider-flagged suspicious behavior are included only when returned by the provider. Missing behavior data is reported as unavailable, not as safe. Permission review is advisory and opens system settings rather than revoking access silently. A category-based `EXPECTED` or `EXTRA_RISK` state is a review hint, not proof of actual behavior. Purifier compares only explicitly supplied signature evidence. A `DEFERRED` result means required evidence or a deeper check is missing, not that a device is safe.

On-device behavioral APK execution requires the separate `tools/isolated_apk_scan.py` companion on a verified ADB emulator. The companion requires explicit `--execute`, refuses physical devices and pre-existing packages, does not upload the APK, and attempts cleanup. It is not a one-click execution feature inside the phone app; see `tools/README.md`. VirusTotal's external sandbox, when available, is a separate provider result and must not be confused with a local ADB run.

## Wake and battery behavior

Agents return to `SLEEPING` after each event. Screen-off drains queued work, flushes the local timeline, and sleeps every lifecycle. There is no continuous polling loop. Device battery and thermal measurements must be collected on target hardware before production budgets are set.

## Rule transport and signing

Baheth accepts a signed, data-only envelope containing a version and payload size. RSA verification, version checks, and an atomic Room replacement are implemented. Downloaded content is never executed. The private signing key is not committed; Android Keystore holds a non-exportable key for verification, while offline signing requires a separately reviewed key ceremony and pull request review.

## Required device tests

Before release, test real devices for Arabic RTL and English LTR, locale changes, document-picker APK inspection (valid, invalid, and unreadable files), package-visibility-limited permission review, opening app settings, permission revocation, offline behavior, battery/thermal throttling, signature rejection, and screen-off wake behavior. The web UI is a prototype and is not a substitute for an Android APK.

## Device validation workflow

`.github/workflows/android-device.yml` provides an API 35 x86_64 emulator smoke test. It builds the debug and instrumentation APKs, installs them, launches `MainActivity`, and runs `connectedDebugAndroidTest`. The workflow runs for native app source, resource, test, and build-configuration changes and can also be dispatched manually after it reaches the default branch. Its smoke coverage is activity launch, English/Arabic activity locale and layout-direction configuration, local BaselineStore persistence, and inspection of the installed APK through Android's `ContentResolver`. Emulator success does not replace physical-device rendering, permission, battery, thermal, offline, or screen-off validation.

## Browser reference

`platform/shared/ui/local-checks.js` provides the separate browser reference with URL-syntax checks and user-selected File inspection. It reads ZIP central-directory structure and calculates SHA-256 locally without opening the link, executing the file, or uploading the input. Results show parsed link fields, file size, hash, ZIP entry count, and manifest presence. A browser cannot inspect installed Android apps or their requested permissions; that review remains in the native app. These limited checks are not a malware engine or a protection guarantee.
