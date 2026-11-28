#!/usr/bin/env python3
"""Check that every relative link and #anchor in the repository's .md files
resolves: the file exists, and the anchor is a heading of that file, named
the way GitHub names it. Links to http(s) and mailto are not fetched.

    python3 -I scripts/check-links.py        # exit 1 and one line per broken link
"""
import os
import re
import subprocess
import sys
import urllib.parse

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LINK = re.compile(r"!?\[(?:[^\]\\]|\\.)*\]\(\s*<?([^)\s>]+)>?(?:\s+\"[^\"]*\")?\s*\)")
HTML = re.compile(r"""<(?:a|img)\b[^>]*?\b(?:href|src)=["']([^"']+)["']""", re.I)
FENCE = re.compile(r"^\s*(```|~~~)")


def md_files():
    out = subprocess.run(["git", "-C", ROOT, "ls-files", "*.md", "**/*.md"], capture_output=True, text=True, check=True)
    return sorted(set(l for l in out.stdout.splitlines() if l))


def slug(text):
    # GitHub: drop markup, lower-case, keep letters, digits, spaces, - and _;
    # spaces become hyphens.
    text = re.sub(r"<[^>]+>", "", text)
    text = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", text)
    text = text.replace("`", "").strip().lower()
    text = "".join(c for c in text if c.isalnum() or c in " -_")
    return text.replace(" ", "-")


_anchors = {}


def anchors(path):
    if path not in _anchors:
        seen, found, fenced = {}, set(), False
        with open(path, encoding="utf-8") as f:
            for line in f:
                if FENCE.match(line):
                    fenced = not fenced
                    continue
                m = None if fenced else re.match(r"^(#{1,6})\s+(.*?)\s*#*\s*$", line)
                if not m:
                    continue
                s = slug(m.group(2))
                n = seen.get(s, 0)
                seen[s] = n + 1
                found.add(s if n == 0 else f"{s}-{n}")
        _anchors[path] = found
    return _anchors[path]


def links(path):
    # Fenced blocks become empty lines and code spans are dropped, line by
    # line; the link pattern then runs over the whole text, so a link whose
    # text wraps onto the next line is found too.
    fenced, kept = False, []
    with open(path, encoding="utf-8") as f:
        for line in f:
            if FENCE.match(line):
                fenced = not fenced
                kept.append("\n")
                continue
            kept.append("\n" if fenced else re.sub(r"``[^`]*``|`[^`]*`", "", line))
    text = "".join(kept)
    for m in sorted(list(LINK.finditer(text)) + list(HTML.finditer(text)), key=lambda m: m.start()):
        yield text.count("\n", 0, m.start()) + 1, m.group(1)


def main():
    bad = checked = 0
    files = md_files()
    for rel in files:
        path = os.path.join(ROOT, rel)
        for no, target in links(path):
            if re.match(r"^[a-z][a-z0-9+.-]*:", target, re.I):
                continue  # http, https, mailto
            checked += 1
            file, _, frag = target.partition("#")
            file = urllib.parse.unquote(file)
            dest = path if file == "" else os.path.normpath(os.path.join(os.path.dirname(path), file))
            if not os.path.exists(dest):
                print(f"{rel}:{no}: {target}: no such file")
                bad += 1
                continue
            if frag and dest.endswith(".md") and urllib.parse.unquote(frag).lower() not in anchors(dest):
                print(f"{rel}:{no}: {target}: no heading #{frag} in {os.path.relpath(dest, ROOT)}")
                bad += 1
    print(f"check-links: {checked} relative links in {len(files)} files, {bad} broken")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
