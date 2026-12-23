#!/usr/bin/env python3
"""Look up the app's libraries in the OSV database of known security flaws.

Usage: python3 scripts/library_flaws.py results.json

Adds the result to the check results. The list of libraries comes from the
release's build-info.json. Flaws that the developer accepted there, with a
reason, are left out here because the report lists them separately.
"""

import json
import pathlib
import sys
import urllib.parse
import urllib.request

API = "https://api.osv.dev/v1"


def call(path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(f"{API}/{path}", data=data, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=60) as response:
        return json.load(response)


def look_up(info):
    libraries = info["libraries"]
    accepted = {flaw["id"] for flaw in info["accepted_flaws"]}
    queries = [
        {"package": {"name": item["name"], "ecosystem": "Pub"}, "version": item["version"]}
        for item in libraries
    ]
    answers = call("querybatch", {"queries": queries})["results"]
    if len(answers) != len(libraries):
        raise ValueError("OSV answered for a different number of libraries")
    found = {}
    for item, answer in zip(libraries, answers):
        for flaw in (answer or {}).get("vulns", []):
            details = call(f"vulns/{urllib.parse.quote(flaw['id'], safe='')}")
            if accepted.isdisjoint({flaw["id"], *details.get("aliases", [])}):
                found[flaw["id"]] = {"id": flaw["id"], "library": item["name"], "version": item["version"]}
    return [found[key] for key in sorted(found)]


def main():
    output = pathlib.Path(sys.argv[1])
    results = json.loads(output.read_text())
    info = results["reported_by_developer"]
    if not info:
        result = {"status": "no_list"}
    else:
        try:
            result = {"status": "done", "found": look_up(info)}
        except (OSError, KeyError, ValueError) as error:
            print(f"::warning::OSV gave no result ({type(error).__name__}).")
            result = {"status": "no_answer"}
    results["library_flaws"] = result
    output.write_text(json.dumps(results, indent=2) + "\n")
    print(f"Known flaws in libraries: {result}")


if __name__ == "__main__":
    main()
