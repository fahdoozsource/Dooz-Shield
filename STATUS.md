# Dooz Shield status

Date: 2026-12-20  
Branch: `arena/e9e0e656-dooz-shield`  
Pull request: [#7](https://github.com/fahdoozsource/Dooz-Shield/pull/7) — see the PR for the current head and checks.

## Current phase: bounded APK and version/update integration

The current branch adds a bilingual `/shield` page linked from the reference website, bounded `/api/shield/*` routes, sanitized report metadata, conservative URL/file review, optional public-feed research, `/api/version`, and an Android **Website server brain** client. Server and local/external evidence remain separate. The Android server-APK flow streams the selected document once and uploads only bounded manifest/DEX/certificate samples plus the locally computed full-file hash; it does not retain, upload, or execute the complete APK.

Update and threat metadata use an explicit user-supplied `baseUrl`; there is no hard-coded brain host or network request for an empty endpoint. Update checks are throttled and daily refresh is available after endpoint configuration. APK parts are capped at 1,500 entry names, a 2 MiB manifest, two 1.5 MiB DEX samples, and two 128 KiB certificate samples.

The reference server also blocks direct static access to `tmp/` and the persisted shield data directory. Local validation for this integration passes `npm run check`, `npm test` (42/42), `npm run check:android` (339 strings × 3 locales), `npm run i18n:validate` (225 keys × 3 locales), Python companion tests (4/4), and `git diff --check`. CI status for the current integration is tracked on PR #7; the older results below are historical.

The main `dooz-fix-phone` website is a separate repository and has not been modified or deployed by this branch. Deployment needs a persistent production store, credentials, and the mounting/cron configuration in `docs/server-brain-integration.md`. Live network probes, real research runs, and a live end-to-end APK upload to a deployed server have not been performed.

## Historical phase: hybrid local and isolated external review

The native app has separate Home, Scan, and Apps sections. Link/APK tools and installed-app review do not crowd the main screen.

- Local link checks retain URL-syntax and denylist results. With explicit consent, bounded HTTP inspection can report redirects, TLS cipher, HTTP status, content type, and a limited content prefix. It does not render pages or execute JavaScript.
- Local APK inspection includes size, SHA-256, ZIP/manifest facts, bounded DEX and signature-file facts, package/component/signature metadata when Android can read it, and conservative static review indicators. Static indicators are not malicious verdicts or a complete antivirus scan.
- The optional external section uses VirusTotal only after a user-supplied API key and explicit upload consent. The key is transient memory only and is cleared after the request is handed to the ViewModel. Local static details and external provider facts are labeled separately.
- External results can include engine counts and findings, provider URL redirect/HTTP observations, APK sandbox behavior, sandbox-requested runtime permissions, and provider-flagged malicious or suspicious behavior. These fields are shown only when the provider actually returns them. Missing behavior data is reported as unavailable, not as safe. A provider sandbox verdict of malicious is classified as malicious rather than downgraded to suspicious.
- Installed-app review lists apps visible under Android package-visibility rules. It shows system/user origin and install source only when Android provides evidence, requested versus granted permission state when available, possible purpose, and expected/review/possible-extra assessments. Details are expandable rather than truncated raw lists.
- The browser reference remains browser-local: URL syntax and selected-file structure/SHA-256 checks only, without opening destinations, executing files, uploading inputs, or inspecting installed Android apps.

On-device behavioral APK execution remains separate from the phone app. `tools/isolated_apk_scan.py` is an optional host-side companion for a verified ADB emulator. It requires explicit `--execute`, refuses physical devices and pre-existing packages, does not upload the APK, collects bounded package/log evidence, and attempts cleanup. VirusTotal's external sandbox is a different provider result and is not a local ADB run. See `tools/README.md`.

This is still a development build, not a complete antivirus or anti-hacking product. It does not automatically block viruses, intercept downloads, revoke permissions, delete other apps' files, or guarantee prevention of data theft.

## Verified native validation (prior hybrid baseline)

- The historical hybrid implementation at `6c183f1` passed CI run [50693177275](https://github.com/fahdoozsource/Dooz-Shield/actions/runs/50693177275), including `verify` and `android`; its separate emulator run [50693172795](https://github.com/fahdoozsource/Dooz-Shield/actions/runs/50693172795) also passed. These runs do not validate the later server-brain commits.
- The Android job passed 34 JVM tests, including provider parsing, consent, and loopback-only link/APK HTTP-flow tests, and assembled and inspected the debug and instrumentation APKs. Build annotations are nondeterministic; use the current run's annotations for artifact size and SHA-256.
- Emulator run [50693172795](https://github.com/fahdoozsource/Dooz-Shield/actions/runs/50693172795) passed 8 API 35 instrumentation tests, including visible-app review and network-consent behavior.
- Local checks passed: `npm run check`, `npm test` (23/23), `npm run check:android` (308 strings across English, Arabic, and Egyptian Arabic), and `npm run i18n:validate` (224 keys across three locales and 31 UI hooks).
- The isolated companion passed 4 local safety/parsing tests with `python3 -m unittest discover -s tools -p 'test_*.py' -v`; CI also runs this step.
- XML parsing and `git diff --check` passed for the string resources and patch.

## Scope and honest assessment

- No API key was supplied during this work. No live VirusTotal request, APK upload, selected-APK execution, or live provider verdict was performed. The new HTTP tests use only a loopback fake server and do not claim a real provider scan.
- VirusTotal engine results are provider evidence, not a guarantee of safety or a complete antivirus verdict. A zero-detection result is still not proof of safety.
- Link reputation and provider HTTP observations are not a full browser attack simulation. APK dynamic behavior, runtime permissions, and suspicious-behavior fields depend on provider availability and may be unavailable for a new or unsupported sample.
- APK static analysis does not execute the file on the phone. The external flow inspects and uploads the same bounded byte snapshot, but the provider's analysis environment is separate from the user's device.
- Behavioral analysis on a dedicated emulator still requires the separate verified ADB companion. Its tests validate safety guards and parsing, not a real malware execution run.
- Permission review is limited by Android package visibility. Origin, install source, and grant state are shown only when known; unknown values are not guessed. Category-based assessments are advisory hints, not proof of purpose or maliciousness.

## Pending / not yet verified

- Deployment to the main `dooz-fix-phone` website with a persistent store and scheduled researcher configuration.
- A live end-to-end sampled APK request to a deployed server, including cap/truncation behavior and confirmation that the full APK is not retained or uploaded.
- Real-device update/threat refresh and offline behavior after explicitly configuring a server endpoint.
- A live, consent-based VirusTotal test with a user-supplied key and a benign test link/APK, checking the actual returned engine and behavior fields.
- Physical-device installation and visual testing of navigation, Arabic RTL, English LTR, document picking, external consent/key handling, and opening app settings.
- Real-device permission revocation, offline behavior, battery/thermal behavior, signature rejection, and screen-off behavior.
- A real behavioral APK run on a dedicated emulator using the companion, followed by independent security review.

## Historical reference

PR #5 was merged at `c9315aff2118ce9d21dfc17616a80194d9ae6047`. Earlier `debug-latest` release assets and PR #4 do not validate the current hybrid implementation. A CI artifact alone is not a public download link; any future release asset must be checked separately.
