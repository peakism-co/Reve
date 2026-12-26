#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Peakism
# SPDX-License-Identifier: GPL-3.0-only
"""Recompute the Content-Security-Policy hash of the web app's inline script.

Run after any change to the script in index.html:

    python3 tools/update_csp_hash.py

The script element is found by its id="app" attribute, so comments and other
text that mention script tags do not confuse it.
"""

import base64
import hashlib
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parent.parent
INDEX = ROOT / "index.html"

html = INDEX.read_text(encoding="utf-8")
match = re.search(r'<script id="app">(.*?)</script>', html, re.S)
if not match:
    raise SystemExit("index.html: could not find <script id=\"app\">...</script>")
digest = base64.b64encode(hashlib.sha256(match.group(1).encode("utf-8")).digest()).decode("ascii")
value = "sha256-" + digest

pattern = re.compile(r"(script-src ')[^']+(')")
updated, count = pattern.subn(lambda m: m.group(1) + value + m.group(2), html, count=1)
if count != 1:
    raise SystemExit("index.html: could not find the script-src hash in the CSP meta tag")
INDEX.write_text(updated, encoding="utf-8")
print("CSP script hash set to", value)
