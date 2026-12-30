#!/usr/bin/env python3
"""Fail when a daily check found something the developer should know.

Usage: python3 scripts/alert.py results.json previous.json

A failed run is the alert: GitHub notifies the owner. One or two antivirus flags
alert once, when they are new. A library flaw or many flags alert every day,
until a new version fixes or accepts them.
"""

import datetime
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
# Repeat scans can take a day. Longer than this means that they don't work.
OLDEST_SCAN_DAYS = 3
# A normal scan gets an answer from 60 to 70 engines.
FEWEST_ANSWERS = 50


def reasons(results, previous, hold_at):
    found = []
    for flaw in results["library_flaws"].get("found", []):
        found.append(
            f"{flaw['library']} {flaw['version']} has a known flaw: https://osv.dev/vulnerability/{flaw['id']}"
        )
    if results["library_flaws"]["status"] == "no_answer":
        found.append("The lookup of known flaws in libraries didn't work today.")

    scan = results["virustotal"]
    before = previous.get("virustotal", {}).get("flagged", 0) if previous.get("tag") == results["tag"] else 0
    flagged = scan.get("flagged", 0)
    if flagged >= hold_at or flagged > before:
        link = f"https://www.virustotal.com/gui/file/{results['apk']['sha256']}"
        found.append(f"{flagged} of {scan['engines']} antivirus engines flag the APK (before: {before}): {link}")
    if scan["status"] == "no_answer":
        found.append("The VirusTotal scan didn't work today.")
    if scan.get("answered", FEWEST_ANSWERS) < FEWEST_ANSWERS:
        found.append(f"Only {scan['answered']} antivirus engines finished the newest scan.")
    if "scanned_on" in scan:
        today, scanned = (datetime.date.fromisoformat(day) for day in (results["checked_on"], scan["scanned_on"]))
        if (today - scanned).days > OLDEST_SCAN_DAYS:
            found.append(f"The newest VirusTotal scan is from {scanned}. Repeat scans don't seem to finish.")
    return found


def main():
    results = json.loads(pathlib.Path(sys.argv[1]).read_text())
    saved = pathlib.Path(sys.argv[2])
    previous = json.loads(saved.read_text()) if saved.exists() else {}
    hold_at = json.loads((ROOT / "safety/expected.json").read_text())["virustotal_hold_at"]
    found = reasons(results, previous, hold_at)
    for reason in found:
        print(f"::error::{results['tag']}: {reason}")
    if found:
        sys.exit(1)
    print(f"{results['tag']}: nothing new.")


if __name__ == "__main__":
    main()
