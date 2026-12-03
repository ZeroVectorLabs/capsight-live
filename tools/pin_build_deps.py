#!/usr/bin/env python3
"""Re-pin the build dependencies: download PyInstaller and its dependencies for every build platform from
PyPI and write platforms/requirements-build.txt with the SHA-256 of every wheel.

    python3 tools/pin_build_deps.py 6.22.3
"""
import collections, glob, hashlib, os, subprocess, sys, tempfile

PLATFORMS = ['manylinux2014_x86_64', 'manylinux2014_aarch64', 'win_amd64', 'win_arm64', 'macosx_11_0_arm64', 'macosx_10_13_x86_64']
OS_ONLY = {'macholib': "sys_platform == 'darwin'", 'pefile': "sys_platform == 'win32'", 'pywin32-ctypes': "sys_platform == 'win32'"}
PY = '3.12'


def main():
    ver = sys.argv[1] if len(sys.argv) > 1 else None
    spec = 'pyinstaller' + ('==' + ver if ver else '')
    d = tempfile.mkdtemp()
    for plat in PLATFORMS:
        subprocess.run([sys.executable, '-m', 'pip', 'download', spec, '--only-binary=:all:', '--platform', plat, '--python-version', PY,
                        '--implementation', 'cp', '-d', os.path.join(d, plat), '-q'], check=True)
    subprocess.run([sys.executable, '-m', 'pip', 'download', *OS_ONLY, '--no-deps', '--only-binary=:all:', '-d', os.path.join(d, 'os'), '-q'], check=True)
    pk = collections.defaultdict(set)
    for f in glob.glob(os.path.join(d, '*', '*.whl')):
        n, v = os.path.basename(f).split('-')[:2]
        pk[(n.replace('_', '-').lower(), v)].add(hashlib.sha256(open(f, 'rb').read()).hexdigest())
    head = open('platforms/requirements-build.txt').read().split('\n')[:3]
    out = head
    for (n, v), hs in sorted(pk.items()):
        m = (' ; ' + OS_ONLY[n]) if n in OS_ONLY else ''
        out.append('%s==%s%s \\\n' % (n, v, m) + ' \\\n'.join('    --hash=sha256:' + h for h in sorted(hs)))
    open('platforms/requirements-build.txt', 'w').write('\n'.join(out) + '\n')
    print('pinned', len(pk), 'packages')


if __name__ == '__main__':
    main()
