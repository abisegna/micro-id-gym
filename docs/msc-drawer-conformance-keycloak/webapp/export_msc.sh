#!/bin/bash
# Exports the MSC that the MSC Drawer web app draws for a session as a vector PDF (the figures of the paper).
# Usage: ./export_msc.sh <sessionId> <out.pdf>      Requires Google Chrome and the web app on http://localhost:5001.
set -eu
CH="${CHROME:-/Applications/Google Chrome.app/Contents/MacOS/Google Chrome}"
T=$(mktemp -d)
printf '<html><body onload="document.forms[0].submit()"><form method="post" action="http://localhost:5001/app/msc"><input name="sessionId" value="%s"></form></body></html>' "$1" > "$T/open.html"
"$CH" --headless=new --disable-gpu --no-first-run --user-data-dir="$T/profile" --virtual-time-budget=9000 --dump-dom "file://$T/open.html" > "$T/dom.html" 2>/dev/null
python3 -I - "$T/dom.html" "$T/svg.html" <<'PY'
import re, sys
d = open(sys.argv[1], encoding='utf-8').read()
svg = re.search(r'<div id="diagram"[^>]*>(<svg.*?</svg>)', d, re.S).group(1)   # the diagram drawn by script/poll.js
tag = re.match(r'<svg[^>]*>', svg).group(0)
w = float(re.search(r'width="([\d.]+)', tag).group(1)); h = float(re.search(r'height="([\d.]+)', tag).group(1))
open(sys.argv[2], 'w', encoding='utf-8').write(
    f'<html><head><style>@page{{size:{w+8}px {h+8}px;margin:0}}body{{margin:4px}}</style></head><body>{svg}</body></html>')
print('messages:', svg.count('class="signal"'), 'size:', w, 'x', h)
PY
"$CH" --headless=new --disable-gpu --no-first-run --user-data-dir="$T/profile" --no-pdf-header-footer --print-to-pdf="$2" "file://$T/svg.html" 2>/dev/null
