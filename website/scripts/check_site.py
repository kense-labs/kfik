#!/usr/bin/env python3
"""Build (if needed) and validate the kfik KUI documentation site, installer contract, and benchmark datasets."""

import argparse
import json
import shutil
import subprocess
import sys
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote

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
        self.ids = set()
        self.current = []
        self.code = None
        self.examples = set()
        self.feed(source)

    def handle_starttag(self, tag, attributes):
        attrs = dict(attributes)
        if "id" in attrs:
            self.ids.add(attrs["id"])
        if tag == "code":
            self.code = []
        if tag == "a":
            self.hrefs.add(attrs.get("href"))
            if "sb-row" in attrs.get("class", "").split():
                if attrs.get("aria-current") == "page":
                    self.current.append(attrs["href"])
                # English-only operations guides must retain their targets in both locales.
                if "/ops/enterprise-" in attrs.get("data-en-href", ""):
                    if attrs.get("data-zh-href") != attrs["data-en-href"]:
                        raise SystemExit(f"unexpected operations link: {attrs['href']}")

    def handle_data(self, text):
        if self.code is not None:
            self.code.append(text)

    def handle_endtag(self, tag):
        if tag == "code" and self.code is not None:
            self.examples.add(" ".join("".join(self.code).split()))
            self.code = None


def check_search(site):
    indexes = list(site.glob("search.*.json"))
    if len(indexes) != 1:
        raise SystemExit("expected one search index")
    entries = json.loads(indexes[0].read_text(encoding="utf-8"))
    pages = {}
    for entry in entries:
        name, _, fragment = entry["url"].partition("#")
        if name in {"index.html", "README.zh-CN.html"}:
            raise SystemExit(f"search link to hidden landing content: {entry['url']}")
        if name not in pages:
            pages[name] = Links((site / name).read_text(encoding="utf-8"))
        page = pages[name]
        if fragment and unquote(fragment) not in page.ids:
            raise SystemExit(f"missing search target: {entry['url']}")
        if len(page.current) > 1:
            raise SystemExit(f"multiple active sidebar entries on {name}: {page.current}")
    # Markdown backslash escaping can split nested ACL backticks into
    # several fragments. Check the code a reader can actually copy.
    for name in ("docs/configuration.html", "docs/zh/configuration.html"):
        for example in ("Method(`GET`) || Method(`POST`)", "Headers(`X-Tenant`, `acme`)"):
            if name not in pages or example not in pages[name].examples:
                raise SystemExit(f"missing rendered ACL predicate on {name}: {example}")
    if not entries:
        raise SystemExit("empty search index")
    print(f"Checked {len(entries)} search targets and sidebars on {len(pages)} pages")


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

    check_search(site_dir)

    for name in DATASETS:
        for base in (LEGACY_WEBSITE, site_dir):
            dataset = base / "assets" / name
            if dataset.is_file() and not isinstance(json.loads(dataset.read_text(encoding="utf-8")), dict):
                raise SystemExit(f"{dataset.name} must be a JSON object")

    print(f"kfik KUI documentation site, installer contract, and datasets passed ({site_dir})")


if __name__ == "__main__":
    main()
