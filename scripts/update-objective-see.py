#!/usr/bin/env python3
"""Refresh data/objective_see_families.txt from Objective-See's public Mac malware collection.

  scripts/update-objective-see.py           update the file and list what changed
  scripts/update-objective-see.py --check   only report; exit 1 when the file is out of date

Run it before a release. The collection (https://github.com/Objective-see/Malware) has one
zip per family; only the names are read, no samples are downloaded. Uses `gh api` when the
GitHub CLI is signed in, otherwise api.github.com without a token (60 requests an hour).

Family names are shown on the Sources page only; they are not rules. For a new family, find
its published analysis and add its install locations as rules: first in
data/online-rules.txt (`path@objective-see <regex> <Family> 惡意軟體`, reaches every user within
6 hours), then in OBJECTIVE_SEE_ARTIFACTS in src/sources.rs with the next release.
"""
import json
import shutil
import subprocess
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FILE = ROOT / "data/objective_see_families.txt"
REPO = "objective-see/Malware"
HEADER = "# Mac malware families listed by Objective-See (https://github.com/Objective-see/Malware), names only"


def listing():
    if shutil.which("gh"):
        r = subprocess.run(["gh", "api", f"repos/{REPO}/contents"], capture_output=True, text=True)
        if r.returncode == 0:
            return json.loads(r.stdout)
    req = urllib.request.Request(f"https://api.github.com/repos/{REPO}/contents", headers={"Accept": "application/vnd.github+json", "User-Agent": "sanitized-build-script"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.load(resp)


def main():
    check = "--check" in sys.argv[1:]
    entries = listing()
    families = [e["name"][: -len(".zip")] for e in entries if e.get("type") == "file" and e["name"].endswith(".zip")]
    if len(families) < 100:
        sys.exit(f"Only {len(families)} families found; the repository layout may have changed. File left as is.")
    old = [l for l in FILE.read_text().splitlines() if l.strip() and not l.startswith("#")] if FILE.exists() else []
    added = [f for f in families if f not in old]
    removed = [f for f in old if f not in families]
    print(f"{len(families)} families on GitHub, {len(old)} in {FILE.relative_to(ROOT)}")
    for f in added:
        print(f"  + {f}")
    for f in removed:
        print(f"  - {f}")
    if not added and not removed:
        print("Up to date.")
        return
    if check:
        sys.exit(1)
    FILE.write_text(HEADER + "\n" + "\n".join(families) + "\n")
    print(f"Updated {FILE.relative_to(ROOT)}.")
    if added:
        print("For each new family, look up its install locations and add rules (see this script's help).")


if __name__ == "__main__":
    main()
