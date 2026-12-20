# Localization: Arabic and English

The reference UI uses `i18n/en.json`, `i18n/ar.json`, and `i18n/ar_EG.json`; `npm run i18n:validate` checks exact keys and placeholders.

The native Android UI uses Android resources:

- `app/src/main/res/values/strings.xml`: default English (LTR).
- `app/src/main/res/values-ar/strings.xml`: natural Arabic.
- `app/src/main/res/values-ar-rEG/strings.xml`: Egyptian Arabic variants.
- `android:supportsRtl="true"` and an explicit Compose `LocalLayoutDirection` provide RTL/LTR behavior.

All visible native labels, alerts, evidence explanations, and content descriptions use resource keys. Internal event and evidence codes remain English schema identifiers and are mapped to localized text before display. Unknown diagnostics use a localized fallback rather than leaking raw codes.

Run `npm run check:android` to check resource parity, Kotlin resource references, and forbidden native permission declarations. Device rendering still requires an emulator or physical-device test.
