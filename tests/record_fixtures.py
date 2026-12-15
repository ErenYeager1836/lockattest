"""Re-record the HTTP fixtures used by the offline tests (needs network).

Run from the repository root:  python tests/record_fixtures.py
Simple pages are trimmed to the files the tests lock, so fixtures stay small.
"""

import hashlib
import json
from pathlib import Path

from lockattest.index import SIMPLE_JSON, HttpFetcher

OUT = Path(__file__).parent / "data" / "http"
PROJECTS = {"sampleproject": "4.0.0", "mdurl": "0.1.2"}


def name(url: str) -> str:
    return hashlib.sha256(url.encode()).hexdigest()[:24] + ".json"


def main() -> None:
    fetch = HttpFetcher()
    OUT.mkdir(parents=True, exist_ok=True)
    index = {}
    for project, version in PROJECTS.items():
        url = f"https://pypi.org/simple/{project}/"
        page = fetch.get_json(url, SIMPLE_JSON)
        page["files"] = [f for f in page["files"] if f"-{version}" in f["filename"]]
        page.pop("versions", None)
        (OUT / name(url)).write_text(json.dumps(page, indent=1, sort_keys=True) + "\n")
        index[url] = name(url)
        for f in page["files"]:
            if f.get("provenance"):
                body = fetch.get_json(f["provenance"], "application/json")
                (OUT / name(f["provenance"])).write_text(json.dumps(body, indent=1) + "\n")
                index[f["provenance"]] = name(f["provenance"])
    (OUT / "index.json").write_text(json.dumps(index, indent=1, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
