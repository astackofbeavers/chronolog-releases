#!/usr/bin/env python3
"""Check an APK against safety/expected.json and write what was found.

Usage: python3 scripts/check_apk.py v0.6.0 release/ results.json

The release folder holds chronolog.apk, SHA256SUMS.txt and, for releases made
since the report exists, build-info.json. Exits with 1 if any check fails. Needs
aapt2 and apksigner from the Android build tools, which GitHub's Linux runners
have.
"""

import datetime
import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent


def find_tool(name):
    sdk = os.environ.get("ANDROID_HOME") or os.environ.get("ANDROID_SDK_ROOT") or ""
    versions = pathlib.Path(sdk, "build-tools").glob(f"*/{name}")
    # Numeric order, so that 36.0.0 beats 9.0.0. Previews such as 37.0.0-rc1 lose.
    found = sorted(
        (path for path in versions if re.fullmatch(r"[\d.]+", path.parent.name)),
        key=lambda path: [int(part) for part in path.parent.name.split(".")],
    )
    if not found:
        raise SystemExit(f"{name} not found. Is ANDROID_HOME set?")
    return str(found[-1])


def run(*command):
    return subprocess.run(command, check=True, capture_output=True, text=True).stdout


def read_badging(text):
    """Read the facts we need from `aapt2 dump badging`."""
    package = re.search(r"^package: name='([^']+)'.*? versionName='([^']*)'", text, re.M)
    if not package:
        raise SystemExit("aapt2 didn't report a package name.")
    return {
        "app_id": package.group(1),
        "version": package.group(2),
        "permissions": sorted(set(re.findall(r"^uses-permission[^:]*: name='([^']+)'", text, re.M))),
        "debuggable": bool(re.search(r"^application-debuggable", text, re.M)),
    }


def read_certificates(text):
    """Read the signers from `apksigner verify --print-certs`."""
    return sorted(set(re.findall(r"certificate SHA-256 digest: ([0-9a-f]{64})", text)))


def find_problems(facts, expected, tag, published_sha256):
    problems = []
    if facts["app_id"] != expected["app_id"]:
        problems.append(f"The app id is {facts['app_id']}, not {expected['app_id']}.")
    if f"v{facts['version']}" != tag:
        problems.append(f"The APK says version {facts['version']}, but the release is {tag}.")
    if facts["certificates"] != [expected["certificate_sha256"]]:
        problems.append(f"The APK isn't signed with the permanent key: {facts['certificates']}.")
    if facts["sha256"] != published_sha256:
        problems.append("The APK doesn't match SHA256SUMS.txt.")
    if facts["debuggable"]:
        problems.append("The APK is a debug build.")
    extra = sorted(set(facts["permissions"]) - set(expected["allowed_permissions"]))
    if extra:
        problems.append(f"Permissions not in safety/expected.json: {', '.join(extra)}.")
    return problems


def main():
    tag, folder, output = sys.argv[1], pathlib.Path(sys.argv[2]), pathlib.Path(sys.argv[3])
    apk = folder / "chronolog.apk"
    expected = json.loads((ROOT / "safety/expected.json").read_text())

    sums = (folder / "SHA256SUMS.txt").read_text()
    published = re.search(r"^([0-9a-f]{64}) [ *]chronolog\.apk$", sums, re.M)

    facts = read_badging(run(find_tool("aapt2"), "dump", "badging", str(apk)))
    facts["certificates"] = read_certificates(
        run(find_tool("apksigner"), "verify", "--print-certs", str(apk))
    )
    facts["sha256"] = hashlib.sha256(apk.read_bytes()).hexdigest()
    facts["size_mb"] = round(apk.stat().st_size / 1_000_000)

    problems = find_problems(facts, expected, tag, published and published.group(1))
    build_info = folder / "build-info.json"
    results = {
        "tag": tag,
        "checked_on": datetime.datetime.now(datetime.timezone.utc).date().isoformat(),
        "apk": facts,
        "problems": problems,
        "reported_by_developer": json.loads(build_info.read_text()) if build_info.exists() else None,
    }
    output.write_text(json.dumps(results, indent=2) + "\n")
    print(json.dumps({**results, "reported_by_developer": bool(build_info.exists())}, indent=2))
    for problem in problems:
        print(f"::error::{problem}")
    sys.exit(1 if problems else 0)


if __name__ == "__main__":
    main()
