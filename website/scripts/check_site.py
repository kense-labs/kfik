#!/usr/bin/env python3
"""Build (if needed) and validate the kfik KUI documentation site, installer contract, and benchmark datasets."""

import argparse
import json
import shutil
import subprocess
import sys
from html.parser import HTMLParser
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
LEGACY_WEBSITE = ROOT / "website"
DATASETS = {
    "performance-data.json",
    "performance-comparison.json",
    "ai-gateway-comparison.json",
}


class Links(HTMLParser):
    def __init__(self, source):
        super().__init__()
        self.hrefs = set()
        self.feed(source)

    def handle_starttag(self, tag, attributes):
        if tag == "a":
            self.hrefs.add(dict(attributes).get("href"))


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--dir", default=None, help="already-built site directory to validate")
    ap.add_argument("--pandoc", default=shutil.which("pandoc") or "/opt/homebrew/bin/pandoc", help="pandoc executable")
    args = ap.parse_args()

    if args.dir:
        site_dir = Path(args.dir).resolve()
    else:
        site_dir = ROOT / "build" / "site"
        cmd = [
            sys.executable,
            str(ROOT / "docs" / "site" / "build.py"),
            "--out",
            str(site_dir),
            "--pandoc",
            args.pandoc,
            "--check",
        ]
        subprocess.run(cmd, check=True)

    index_path = site_dir / "index.html"
    zh_path = site_dir / "README.zh-CN.html"
    if not index_path.is_file() or not zh_path.is_file():
        raise SystemExit("missing bilingual landing pages (index.html / README.zh-CN.html)")

    source = index_path.read_text(encoding="utf-8")
    links = Links(source).hrefs
    if "./install.sh" not in links or not (ROOT / "install.sh").is_file() or not (site_dir / "install.sh").is_file():
        raise SystemExit("missing Linux installer or installer link")
    if "./install.ps1" in links or (site_dir / "install.ps1").exists():
        raise SystemExit("the site must not publish a Windows installer")
    if "<title>kfik</title>" not in source:
        raise SystemExit("index.html title must be <title>kfik</title>")

    for required in (
        "docs/index.html",
        "docs/zh/index.html",
        "docs/interactive-labs.html",
        "docs/zh/interactive-labs.html",
        "docs/diagrams.html",
        "docs/zh/diagrams.html",
        "style.css",
        "site.js",
        "search.js",
        "interactive_labs.js",
        ".nojekyll",
    ):
        if not (site_dir / required).is_file():
            raise SystemExit(f"missing required site artifact: {required}")

    for name in DATASETS:
        for base in (LEGACY_WEBSITE, site_dir):
            dataset = base / "assets" / name
            if dataset.is_file() and not isinstance(json.loads(dataset.read_text(encoding="utf-8")), dict):
                raise SystemExit(f"{dataset.name} must be a JSON object")

    print(f"kfik KUI documentation site, installer contract, and datasets passed ({site_dir})")


if __name__ == "__main__":
    main()
