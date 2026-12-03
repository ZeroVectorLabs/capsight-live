#!/usr/bin/env python3
"""Every change ships to all three operating systems with one version. This fails CI when they drift:
app version == each platforms/<os>/platform.json version == the newest CHANGELOG entry, and every OS folder
has its platform.json and README.md with the fields the build needs."""
import json, re, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OSES = ('windows', 'linux', 'macos')


def main():
    errs = []
    v = re.search(r"VERSION = '([\d.]+)'", (ROOT / 'app/capsight_live/version.py').read_text(encoding='utf-8')).group(1)
    top = re.search(r'^## ([\d.]+)', (ROOT / 'CHANGELOG.md').read_text(encoding='utf-8'), re.M)
    if not top or top.group(1) != v:
        errs.append('CHANGELOG.md newest entry is %s, app is %s' % (top and top.group(1), v))
    for os_ in OSES:
        d = ROOT / 'platforms' / os_
        for f in ('platform.json', 'README.md'):
            if not (d / f).exists():
                errs.append('platforms/%s/%s is missing' % (os_, f))
        try:
            c = json.loads((d / 'platform.json').read_text(encoding='utf-8'))
        except Exception as e:
            errs.append('platforms/%s/platform.json: %s' % (os_, e))
            continue
        if c.get('version') != v:
            errs.append('platforms/%s/platform.json is %s, app is %s' % (os_, c.get('version'), v))
        for k in ('targets', 'python', 'build', 'capture_tool', 'privileges', 'runtime_dependencies'):
            if k not in c:
                errs.append('platforms/%s/platform.json has no %s' % (os_, k))
        for t in c.get('targets', []):
            if not t.get('asset', '').startswith('capsight-live-%s-%s' % (os_, t.get('arch'))):
                errs.append('platforms/%s: asset %s does not match its OS and arch' % (os_, t.get('asset')))
    print('\n'.join(errs) or 'versions in step: %s on %s' % (v, ', '.join(OSES)))
    sys.exit(1 if errs else 0)


if __name__ == '__main__':
    main()
