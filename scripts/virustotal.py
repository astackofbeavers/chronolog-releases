#!/usr/bin/env python3
"""Scan an APK with VirusTotal and add the result to the check results.

Usage: python3 scripts/virustotal.py release/chronolog.apk results.json [--again]

Needs VIRUSTOTAL_API_KEY. Without it, or when VirusTotal gives no answer in
time, the result says so and the report repeats it. Exits with 1 only when at
least `virustotal_hold_at` engines flag the file. One or two are usually false
alarms, and the report shows them.

With --again, a file that VirusTotal knows is scanned anew, and flags never stop
the run. The daily check uses this and alerts afterwards. A repeat scan can wait
in VirusTotal's queue for a long time. Then the result is its newest finished
scan, and the next daily check picks up the one that was still waiting.
"""

import datetime
import json
import os
import pathlib
import subprocess
import sys
import time
import urllib.error
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
API = "https://www.virustotal.com/api/v3"
# The free service allows 4 requests a minute.
WAIT_SECONDS = 30
ATTEMPTS = 40
ATTEMPTS_AGAIN = 10


def get(path, key, method="GET"):
    request = urllib.request.Request(f"{API}/{path}", headers={"x-apikey": key}, method=method)
    with urllib.request.urlopen(request, timeout=60) as response:
        return json.load(response)["data"]


def upload(apk, key):
    # Files over 32 MB need a one-time upload address. The key goes through
    # standard input so that it never shows in the process list.
    url = get("files/upload_url", key)
    answer = subprocess.run(
        ["curl", "--silent", "--show-error", "--fail", "--max-time", "600",
         "--config", "-", "--form", f"file=@{apk};filename=chronolog.apk", url],
        input=f'header = "x-apikey: {key}"\n',
        check=True, capture_output=True, text=True,
    ).stdout
    return json.loads(answer)["data"]["id"]


def summarize(stats):
    """Turn VirusTotal's counts into the numbers in the report."""
    flagged = stats.get("malicious", 0) + stats.get("suspicious", 0)
    clean = stats.get("undetected", 0) + stats.get("harmless", 0)
    if flagged + clean == 0:
        return None
    return {"status": "done", "flagged": flagged, "engines": flagged + clean}


def dated(result, seconds):
    if result:
        day = datetime.datetime.fromtimestamp(seconds, datetime.timezone.utc).date()
        result["scanned_on"] = day.isoformat()
    return result


def newest_finished(sha256, key):
    attributes = get(f"files/{sha256}", key)["attributes"]
    result = summarize(attributes.get("last_analysis_stats", {}))
    return dated(result, attributes.get("last_analysis_date", 0))


def scan(apk, sha256, key, again=False, wait=time.sleep):
    analysis = None
    try:
        if again:
            analysis = get(f"files/{sha256}/analyse", key, "POST")["id"]
        else:
            known = newest_finished(sha256, key)
            if known:
                return known
    except urllib.error.HTTPError as error:
        if error.code != 404:
            raise
    rescan = analysis is not None
    analysis = analysis or upload(apk, key)
    for _ in range(ATTEMPTS_AGAIN if rescan else ATTEMPTS):
        wait(WAIT_SECONDS)
        attributes = get(f"analyses/{analysis}", key)["attributes"]
        if attributes["status"] == "completed":
            return dated(summarize(attributes["stats"]), attributes.get("date", time.time())) or {"status": "no_answer"}
    if rescan:
        print("The repeat scan is still waiting. Using the newest finished one.")
        return newest_finished(sha256, key) or {"status": "no_answer"}
    return {"status": "no_answer"}


def main():
    apk, output, again = sys.argv[1], pathlib.Path(sys.argv[2]), "--again" in sys.argv[3:]
    results = json.loads(output.read_text())
    hold_at = json.loads((ROOT / "safety/expected.json").read_text())["virustotal_hold_at"]
    key = os.environ.get("VIRUSTOTAL_API_KEY", "").strip()

    if not key:
        print("::warning::VIRUSTOTAL_API_KEY is not set. The report will say that this scan wasn't run.")
        result = {"status": "not_run"}
    else:
        try:
            result = scan(apk, results["apk"]["sha256"], key, again)
        except (OSError, KeyError, ValueError, subprocess.CalledProcessError) as error:
            # Never print the error itself: it could repeat the request.
            print(f"::warning::VirusTotal gave no result ({type(error).__name__}).")
            result = {"status": "no_answer"}

    results["virustotal"] = result
    output.write_text(json.dumps(results, indent=2) + "\n")
    print(f"VirusTotal: {result}")
    if not again and result.get("flagged", 0) >= hold_at:
        print(f"::error::{result['flagged']} VirusTotal engines flag this APK. Look at the results before publishing.")
        sys.exit(1)


if __name__ == "__main__":
    main()
