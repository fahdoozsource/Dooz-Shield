import unittest

from tools.isolated_apk_scan import (
    SafetyError,
    collect_package_facts,
    emulator_evidence,
    main,
    validate_identifiers,
)


class IsolatedApkScanTest(unittest.TestCase):
    def test_emulator_properties_are_required(self):
        self.assertTrue(emulator_evidence("ro.kernel.qemu=1", "ro.hardware=ranchu"))
        self.assertFalse(emulator_evidence("ro.product.name=Pixel_8", "ro.hardware=qcom"))

    def test_identifiers_are_validated_before_adb(self):
        validate_identifiers("emulator-5554", "com.example.app", "com.example/.MainActivity")
        with self.assertRaises(SafetyError):
            validate_identifiers("bad device", "com.example.app", "com.example/.Main")
        with self.assertRaises(SafetyError):
            validate_identifiers("emulator-5554", "bad package", "com.example/.Main")
        with self.assertRaises(SafetyError):
            validate_identifiers("emulator-5554", "com.example.app", "not-a-component")

    def test_package_facts_are_bounded_and_filtered(self):
        facts = collect_package_facts(
            "ignored line\npackage: com.example.app\nversionName=1.0\n" + "noise\n" * 100
        )
        self.assertIn("package: com.example.app", facts)
        self.assertIn("versionName=1.0", facts)
        self.assertLessEqual(len(facts), 80)
        self.assertNotIn("ignored line", facts)

    def test_execution_requires_explicit_consent(self):
        result = main(
            [
                "--device",
                "emulator-5554",
                "--apk",
                "not-read.apk",
                "--package",
                "com.example.app",
                "--activity",
                "com.example/.MainActivity",
            ]
        )
        self.assertEqual(2, result)


if __name__ == "__main__":
    unittest.main()
