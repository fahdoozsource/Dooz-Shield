# Android platform reference

`PackageChangedReceiver.kt` shows the original broadcast-to-event integration contract. The Phase 1 native implementation now lives in `app/src/main/java/com/dooz/shield/`, with `EventReceivers.kt`, `MainActivity.kt`, Hilt modules, Room storage, Compose UI, and local agents.

The native application is work in progress, not a claim of a complete or audited antivirus product. Native file/socket interception, cross-app quarantine, network rule transport, and Play Store packaging require separate review and device testing. See `docs/android-integration.md` and `STATUS.md`.
