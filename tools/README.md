# Isolated APK behavioral companion

`isolated_apk_scan.py` is an optional host-side companion for collecting behavioral evidence from an APK on an **Android emulator**. It is deliberately separate from the phone application: an app cannot safely execute an untrusted APK inside its own process or on the user's primary device.

## Safety boundaries

- `--execute` is mandatory; without it the tool exits before calling ADB.
- The device must report emulator properties such as `ro.kernel.qemu`, `goldfish`, or `ranchu`. Physical-device execution is refused.
- The package must not already be installed; the tool refuses to overwrite it.
- The APK is passed directly to ADB. It is not uploaded to a reputation service or other external service.
- The tool makes a bounded package/log collection attempt and attempts to uninstall the package afterward.
- Emulator isolation, network configuration, and the activity being launched remain the operator's responsibility. Observational evidence is not a complete antivirus verdict.

## Usage

Install Android platform-tools so `adb` is on `PATH`, start a dedicated emulator, and provide the APK's expected package and main component:

```bash
python3 tools/isolated_apk_scan.py \
  --device emulator-5554 \
  --apk /path/to/application.apk \
  --package com.example.application \
  --activity com.example.application/.MainActivity \
  --execute \
  --output isolated-report.json
```

The JSON report contains the APK size/SHA-256, installation and launch state, selected package facts, a bounded runtime-log excerpt, cleanup state, and explicit limitations. Do not treat a missing indicator as proof that an app is safe.

## Tests

The companion's safety and parsing tests do not require an emulator:

```bash
python3 -m unittest discover -s tools -p 'test_*.py' -v
```

A real behavioral run still requires a verified emulator and must be reviewed on that emulator; the unit tests do not claim such a run occurred.
