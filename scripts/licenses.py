#!/usr/bin/env python3
"""Read the licenses of the app's libraries from the APK itself.

Usage: python3 scripts/licenses.py release/chronolog.apk results.json

Flutter puts the license texts of the libraries in the APK. This checks that every
library in the release's build-info.json has its text there, and that each text is one
that allows this use (scripts/license_texts.py). Adds the names of the licenses to the
check results. Exits with 1 if a text is missing or unknown.
"""

import gzip
import json
import pathlib
import sys
import zipfile

import license_texts

NOTICES = "assets/flutter_assets/NOTICES.Z"
SEPARATOR = "\n" + "-" * 80 + "\n"


def read_notices(text):
    """Library name -> its license texts. Each part starts with one or more names."""
    texts = {}
    for part in text.split(SEPARATOR):
        names, _, body = part.partition("\n\n")
        for name in names.splitlines():
            texts.setdefault(name.strip(), []).append(body)
    return texts


def look_up(info, notices):
    """Return the license of each library, and what is wrong."""
    names, problems = {}, []
    for item in info["libraries"]:
        texts = notices.get(item["name"], [])
        licenses = [license_texts.recognize(text) for text in texts]
        if not texts:
            problems.append(f"The APK has no license text for {item['name']}.")
        elif None in licenses:
            unknown = license_texts.fingerprint(texts[licenses.index(None)])
            problems.append(
                f"{item['name']} {item['version']} has a license that isn't in scripts/license_texts.py ({unknown})."
            )
        else:
            names[item["name"]] = " and ".join(sorted(set(licenses)))
    return names, problems


def main():
    apk, output = sys.argv[1], pathlib.Path(sys.argv[2])
    results = json.loads(output.read_text())
    info, problems = results["reported_by_developer"], []
    if not info:
        results["licenses"] = {"status": "no_list"}
    else:
        with zipfile.ZipFile(apk) as files:
            notices = read_notices(gzip.decompress(files.read(NOTICES)).decode("utf-8"))
        names, problems = look_up(info, notices)
        results["licenses"] = {"status": "done", "names": names}
        results["problems"] += problems
    output.write_text(json.dumps(results, indent=2) + "\n")
    print(f"Licenses: {results['licenses']}")
    for problem in problems:
        print(f"::error::{problem}")
    sys.exit(1 if problems else 0)


if __name__ == "__main__":
    main()
