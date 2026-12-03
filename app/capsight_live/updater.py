"""Check the latest Capsight Live release on GitHub at every start, and update in place when the user agrees.

The download is only installed if its SHA-256 matches the SHA256SUMS file published with the same release
(every release is built by GitHub Actions, which also publishes a build-provenance attestation you can check
with `gh attestation verify <file> --repo ZeroVectorLabs/capsight-live`)."""
import hashlib, json, os, platform, re, ssl, subprocess, sys, tempfile, urllib.request
from .version import VERSION, REPO
from . import paths

API = 'https://api.github.com/repos/%s/releases/latest' % REPO
UA = 'CapsightLive/%s (+https://github.com/%s)' % (VERSION, REPO)


def vtuple(v):
    return tuple(int(x) for x in re.findall(r'\d+', v)[:3]) or (0,)


def asset_name():
    os_ = {'win32': 'windows', 'darwin': 'macos'}.get(sys.platform, 'linux')
    m = platform.machine().lower()
    arch = 'arm64' if m in ('arm64', 'aarch64') else 'x64'
    return 'capsight-live-%s-%s%s' % (os_, arch, '.exe' if os_ == 'windows' else '')


def _get(url, timeout=8):
    req = urllib.request.Request(url, headers={'User-Agent': UA, 'Accept': 'application/vnd.github+json'})
    return urllib.request.urlopen(req, timeout=timeout, context=ssl.create_default_context())


def latest(timeout=6):
    """{'version', 'url', 'notes', 'asset', 'sums'} when a newer release exists, else None. Never raises."""
    try:
        with _get(API, timeout) as r:
            rel = json.loads(r.read())
        tag = rel.get('tag_name') or ''
        if rel.get('draft') or rel.get('prerelease') or vtuple(tag) <= vtuple(VERSION):
            return None
        assets = {a['name']: a['browser_download_url'] for a in rel.get('assets', [])}
        return {'version': tag.lstrip('v'), 'url': rel.get('html_url'), 'notes': (rel.get('body') or '')[:1500],
                'asset': assets.get(asset_name()), 'sums': assets.get('SHA256SUMS')}
    except Exception:
        return None


def can_self_update(info):
    return bool(paths.FROZEN and info and info.get('asset') and info.get('sums'))


def download_and_install(info, progress=None):
    """Download, verify against SHA256SUMS, swap the executable. Returns the path to restart."""
    exe = os.path.realpath(sys.executable)
    with _get(info['sums'], 20) as r:
        sums = r.read().decode()
    want = None
    for line in sums.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1].lstrip('*') == asset_name():
            want = parts[0].lower()
    if not want:
        raise RuntimeError('The release has no checksum for %s.' % asset_name())
    d = os.path.dirname(exe)
    fd, tmp = tempfile.mkstemp(prefix='.capsight-update-', dir=d)
    h = hashlib.sha256()
    try:
        with os.fdopen(fd, 'wb') as f, _get(info['asset'], 30) as r:
            total, got = int(r.headers.get('Content-Length') or 0), 0
            while True:
                b = r.read(1 << 16)
                if not b:
                    break
                f.write(b)
                h.update(b)
                got += len(b)
                if progress and total:
                    progress(got / total)
        if h.hexdigest() != want:
            raise RuntimeError('The download does not match the published SHA-256; nothing was changed.')
        os.chmod(tmp, 0o755)
        if sys.platform == 'win32':
            old = exe + '.old'
            if os.path.exists(old):
                os.remove(old)
            os.replace(exe, old)          # a running .exe can be renamed but not overwritten
            os.replace(tmp, exe)
        else:
            os.replace(tmp, exe)
    except Exception:
        if os.path.exists(tmp):
            os.remove(tmp)
        raise
    return exe


def cleanup_old():
    if paths.FROZEN and sys.platform == 'win32':
        try:
            os.remove(os.path.realpath(sys.executable) + '.old')
        except OSError:
            pass


def restart(exe, args):
    flags = getattr(subprocess, 'DETACHED_PROCESS', 0) | getattr(subprocess, 'CREATE_NEW_PROCESS_GROUP', 0)
    env = dict(os.environ, PYINSTALLER_RESET_ENVIRONMENT='1')   # start the new build as a fresh process
    subprocess.Popen([exe] + args, close_fds=True, env=env, creationflags=flags if sys.platform == 'win32' else 0)
