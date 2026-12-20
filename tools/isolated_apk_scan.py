#!/usr/bin/env python3
"""Collect bounded behavioral evidence from an APK on an verified Android emulator.

This is a companion tool, not part of the phone app. It refuses physical devices and
requires explicit execution consent. It never uploads the APK or its report.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Any


MAX_APK_BYTES = 100 * 1024 * 1024
DEVICE_PATTERN = re.compile(r"^[A-Za-z0-9_.:-]+$")
PACKAGE_PATTERN = re.compile(r"^[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)+$")
ACTIVITY_PATTERN = re.compile(r"^[A-Za-z0-9_.]+/[A-Za-z0-9_.$]+$")
EMULATOR_MARKERS = ("goldfish", "ranchu", "qemu", "emulator")


class SafetyError(RuntimeError):
    """Raised before execution when the requested environment is not safe enough."""


def emulator_evidence(*outputs: str) -> bool:
    """Return true only when device properties identify an emulator."""
    value = " ".join(outputs).lower()
    return any(marker in value for marker in EMULATOR_MARKERS)


def validate_identifiers(device: str, package: str, activity: str) -> None:
    if not DEVICE_PATTERN.fullmatch(device):
        raise SafetyError("Invalid ADB device serial")
    if not PACKAGE_PATTERN.fullmatch(package):
        raise SafetyError("Invalid Android package name")
    if not ACTIVITY_PATTERN.fullmatch(activity):
        raise SafetyError("Activity must use package/component notation")


def sha256_and_size(path: Path) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as source:
        while True:
            chunk = source.read(1024 * 1024)
            if not chunk:
                break
            size += len(chunk)
            if size > MAX_APK_BYTES:
                raise SafetyError("APK exceeds the 100 MiB companion-tool limit")
            digest.update(chunk)
    return digest.hexdigest(), size


def adb(
    adb_path: str,
    device: str,
    *args: str,
    timeout: int = 30,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [adb_path, "-s", device, *args],
        check=False,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def output_text(result: subprocess.CompletedProcess[str]) -> str:
    return (result.stdout or "") + (result.stderr or "")


def collect_package_facts(text: str) -> list[str]:
    needles = (
        "package=",
        "package:",
        "versionName=",
        "versionCode=",
        "userId=",
        "codePath=",
        "requested permissions:",
        "install permissions:",
        "runtime permissions:",
        "disabled=",
    )
    lines = [line.strip() for line in text.splitlines() if any(n in line for n in needles)]
    return lines[:80]


def collect_runtime_excerpt(text: str, package: str) -> list[str]:
    needles = (package.lower(), "androidruntime", "activitymanager", "fatal exception")
    lines = [
        line.strip()
        for line in text.splitlines()
        if any(needle in line.lower() for needle in needles)
    ]
    return lines[-100:]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--adb", default="adb", help="ADB executable (default: adb)")
    parser.add_argument("--device", required=True, help="Emulator serial, for example emulator-5554")
    parser.add_argument("--apk", required=True, type=Path, help="APK file to inspect")
    parser.add_argument("--package", required=True, help="Expected Android package name")
    parser.add_argument(
        "--activity",
        required=True,
        help="Component to launch, for example com.example/.MainActivity",
    )
    parser.add_argument(
        "--execute",
        action="store_true",
        help="Explicit consent to install and launch on the verified emulator",
    )
    parser.add_argument("--output", type=Path, help="Optional JSON report path")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if not args.execute:
        print("Refused: --execute is required; no APK was installed or launched.", file=sys.stderr)
        return 2
    try:
        validate_identifiers(args.device, args.package, args.activity)
        apk = args.apk.expanduser().resolve()
        if not apk.is_file():
            raise SafetyError("APK file does not exist")
        digest, size = sha256_and_size(apk)
    except (SafetyError, OSError) as error:
        print(f"Refused: {error}", file=sys.stderr)
        return 2

    report: dict[str, Any] = {
        "schema": 1,
        "status": "not_started",
        "device": args.device,
        "package": args.package,
        "activity": args.activity,
        "apk": {"file_name": apk.name, "size_bytes": size, "sha256": digest},
        "installed": False,
        "launched": False,
        "package_facts": [],
        "runtime_log_excerpt": [],
        "limitations": [
            "Observational evidence only; this is not a complete malware verdict.",
            "The operator must verify emulator isolation and network configuration.",
            "The observation window is short; delayed behavior may be missed.",
            "No APK or report was uploaded to an external service.",
        ],
    }
    installed = False
    try:
        properties = [
            adb(args.adb, args.device, "shell", "getprop", prop, timeout=15)
            for prop in ("ro.kernel.qemu", "ro.hardware", "ro.product.name")
        ]
        if not emulator_evidence(*(output_text(result) for result in properties)):
            raise SafetyError("Device was not verified as an emulator; execution refused")

        existing = adb(args.adb, args.device, "shell", "pm", "path", args.package, timeout=15)
        if "package:" in output_text(existing):
            raise SafetyError("Package is already installed; refusing to overwrite it")

        install = adb(args.adb, args.device, "install", str(apk), timeout=120)
        if install.returncode != 0:
            after_failure = adb(
                args.adb, args.device, "shell", "pm", "path", args.package, timeout=15
            )
            installed = "package:" in output_text(after_failure)
            report["installed"] = installed
            raise RuntimeError(f"ADB install failed: {output_text(install).strip()}")
        installed = True
        report["installed"] = True
        report["status"] = "installed"

        launch = adb(
            args.adb,
            args.device,
            "shell",
            "am",
            "start",
            "-W",
            "-n",
            args.activity,
            timeout=30,
        )
        report["launched"] = launch.returncode == 0
        if launch.returncode != 0:
            raise RuntimeError(f"ADB launch failed: {output_text(launch).strip()}")
        time.sleep(3)

        package_dump = adb(
            args.adb,
            args.device,
            "shell",
            "dumpsys",
            "package",
            args.package,
            timeout=20,
        )
        if package_dump.returncode != 0:
            raise RuntimeError(f"ADB package inspection failed: {output_text(package_dump).strip()}")
        report["package_facts"] = collect_package_facts(output_text(package_dump))
        logs = adb(
            args.adb,
            args.device,
            "shell",
            "logcat",
            "-d",
            "-t",
            "300",
            timeout=20,
        )
        if logs.returncode != 0:
            raise RuntimeError(f"ADB log collection failed: {output_text(logs).strip()}")
        report["runtime_log_excerpt"] = collect_runtime_excerpt(
            output_text(logs), args.package
        )
        report["status"] = "completed"
    except (SafetyError, RuntimeError, OSError, subprocess.SubprocessError) as error:
        report["status"] = "failed"
        report["error"] = str(error)
    finally:
        if installed:
            try:
                cleanup = adb(args.adb, args.device, "uninstall", args.package, timeout=30)
                report["uninstalled"] = cleanup.returncode == 0
                if cleanup.returncode != 0:
                    report["cleanup_error"] = output_text(cleanup).strip()
            except (OSError, subprocess.SubprocessError) as error:
                report["cleanup_error"] = str(error)
            if report.get("cleanup_error"):
                report["status"] = "failed"

    rendered = json.dumps(report, ensure_ascii=False, indent=2)
    try:
        if args.output:
            output = args.output.expanduser().resolve()
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(rendered + "\n", encoding="utf-8")
        else:
            print(rendered)
    except OSError as error:
        print(f"Could not write report: {error}", file=sys.stderr)
        return 1
    return 0 if report["status"] == "completed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
