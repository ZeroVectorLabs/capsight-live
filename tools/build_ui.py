#!/usr/bin/env python3
"""Build the web UI the app serves: Capsight's built page (from the pinned submodule) plus the live layer.

    python3 tools/build_ui.py          # writes build/ui/index.html
    python3 tools/build_ui.py --check  # fails if the submodule's page is missing or stale against its sources
"""
import hashlib, os, subprocess, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CAP = ROOT / 'vendor' / 'capsight'
OUT = ROOT / 'build' / 'ui' / 'index.html'


def main():
    page = CAP / 'dist' / 'capsight.html'
    if not page.exists():
        sys.exit('vendor/capsight is empty: run  git submodule update --init')
    # the submodule's committed page must match its own sources (Capsight's build check)
    env = dict(os.environ, PYTHONUTF8='1')      # Capsight's build reads its sources as UTF-8 on every OS
    r = subprocess.run([sys.executable, str(CAP / 'tools' / 'build.py'), '--check'], cwd=CAP, capture_output=True, text=True, encoding='utf-8', env=env)
    if r.returncode:
        sys.exit('vendor/capsight/dist/capsight.html does not match its sources:\n' + r.stdout + r.stderr)
    html = page.read_text(encoding='utf-8')
    css = (ROOT / 'web' / 'live.css').read_text(encoding='utf-8')
    js = (ROOT / 'web' / 'live.js').read_text(encoding='utf-8')
    assert '</head>' in html and '</body>' in html
    import re
    html = re.sub(r'<title>[^<]*</title>', '<title>Capsight Live: live network traffic analysis</title>', html, count=1)
    html = html.replace('</head>', '<style>\n' + css + '</style>\n</head>', 1)
    i = html.rindex('</body>')                     # the page's own end: the report templates inside its script contain </body> too
    html = html[:i] + '<script>\n' + js + '</script>\n' + html[i:]
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(html, encoding='utf-8')
    print('built %s (%d KB, sha256 %s)' % (OUT.relative_to(ROOT), len(html.encode()) // 1024, hashlib.sha256(html.encode()).hexdigest()[:16]))


if __name__ == '__main__':
    main()
