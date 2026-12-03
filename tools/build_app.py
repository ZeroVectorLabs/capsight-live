#!/usr/bin/env python3
"""Build the single-file executable for the OS this runs on, from platforms/<os>/platform.json.

    python3 tools/build_ui.py && python3 tools/build_app.py        # -> dist/capsight-live-<os>-<arch>[.exe]

Needs the hash-pinned build dependencies:  pip install --require-hashes -r platforms/requirements-build.txt
"""
import json, os, platform, subprocess, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OS = {'win32': 'windows', 'darwin': 'macos'}.get(sys.platform, 'linux')
ARCH = 'arm64' if platform.machine().lower() in ('arm64', 'aarch64') else 'x64'
DATA = ['build/ui/index.html', 'vendor/capsight/assets/logo-64.png', 'vendor/capsight/samples/attack_scenario.pcap']


def version_file(ver, path):
    v = tuple(int(x) for x in ver.split('.')) + (0,)
    path.write_text(f"""VSVersionInfo(
  ffi=FixedFileInfo(filevers={v}, prodvers={v}, mask=0x3f, flags=0x0, OS=0x40004, fileType=0x1, subtype=0x0, date=(0, 0)),
  kids=[StringFileInfo([StringTable('040904B0', [
    StringStruct('CompanyName', 'ZeroVector'), StringStruct('FileDescription', 'Capsight Live: live network traffic analysis'),
    StringStruct('FileVersion', '{ver}'), StringStruct('InternalName', 'capsight-live'), StringStruct('LegalCopyright', 'MIT License, ZeroVector'),
    StringStruct('OriginalFilename', 'capsight-live.exe'), StringStruct('ProductName', 'Capsight Live'), StringStruct('ProductVersion', '{ver}')])]),
    VarFileInfo([VarStruct('Translation', [1033, 1200])])])
""", encoding='utf-8')


def main():
    cfg = json.loads((ROOT / 'platforms' / OS / 'platform.json').read_text(encoding='utf-8'))
    target = next(t for t in cfg['targets'] if t['arch'] == ARCH)
    name = target['asset'][:-4] if target['asset'].endswith('.exe') else target['asset']
    for f in DATA:
        if not (ROOT / f).exists():
            sys.exit('missing %s (run tools/build_ui.py and git submodule update --init)' % f)
    sep = ';' if OS == 'windows' else ':'
    cmd = [sys.executable, '-m', 'PyInstaller', '--onefile', '--clean', '--noconfirm', '--name', name,
           '--distpath', str(ROOT / 'dist'), '--workpath', str(ROOT / 'build' / 'pyinstaller'), '--specpath', str(ROOT / 'build'),
           '--paths', str(ROOT / 'app'), '--hidden-import', 'capsight_live.gui']
    for f in DATA:
        cmd += ['--add-data', '%s%s%s' % (ROOT / f, sep, str(Path(f).parent))]
    if cfg['build'].get('windowed'):
        cmd.append('--windowed')
    if cfg['build'].get('icon'):
        cmd += ['--icon', str(ROOT / cfg['build']['icon'])]
    if OS == 'windows':
        vf = ROOT / 'build' / 'version_info.txt'
        vf.parent.mkdir(parents=True, exist_ok=True)
        version_file(cfg['version'], vf)
        cmd += ['--version-file', str(vf)]
    cmd.append(str(ROOT / 'app' / 'capsight_live.py'))
    print(' '.join(cmd))
    subprocess.run(cmd, check=True)
    out = ROOT / 'dist' / target['asset']
    print('built', out, '%.1f MB' % (out.stat().st_size / 1e6))


if __name__ == '__main__':
    main()
