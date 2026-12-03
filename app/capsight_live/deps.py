"""Step 1 of the start-up chain: check what live capture needs, explain what is missing, and install or
update it from the operating system's own verified source.

  Linux    tcpdump from the distribution's package manager (packages signed by the distribution)
  macOS    tcpdump built into macOS (signed by Apple, updated with macOS); nothing to install
  Windows  Wireshark's dumpcap and the Npcap driver through winget (manifests pin each installer's SHA-256;
           both installers are Authenticode-signed). Npcap's licence doesn't allow bundling it.

The app itself needs nothing else at run time: it is the Python standard library, frozen into the executable.
"""
import os, re, shutil, subprocess, sys
from . import capture

OS = capture.OS
WIN_PKGS = {'wireshark': 'WiresharkFoundation.Wireshark', 'npcap': 'Insecure.Npcap'}
NOWIN = getattr(subprocess, 'CREATE_NO_WINDOW', 0)


class Check:
    def __init__(self, key, label, ok, detail, fix=None, fix_label=None, required=True, manual=None):
        self.key, self.label, self.ok, self.detail = key, label, ok, detail
        self.fix, self.fix_label, self.required, self.manual = fix, fix_label, required, manual

    def as_dict(self):
        return {'key': self.key, 'label': self.label, 'ok': self.ok, 'detail': self.detail, 'required': self.required,
                'fixable': bool(self.fix), 'fix_label': self.fix_label, 'manual': self.manual}


def run(cmd, timeout=600):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, creationflags=NOWIN)
        return r.returncode, (r.stdout or '') + (r.stderr or '')
    except FileNotFoundError:
        return 127, 'not found: ' + cmd[0]
    except subprocess.TimeoutExpired:
        return 124, 'timed out'


def tool_version(tool):
    if not tool:
        return ''
    code, out = run([tool, '--version'], 20)
    m = re.search(r'(tcpdump|Dumpcap)[^\d]*([\d.]+)', out, re.I)
    return m.group(2) if m else ''


# ---------------------------------------------------------------- Linux
def linux_pm():
    for pm, inst, upd in (('apt-get', ['apt-get', 'install', '-y', 'tcpdump'], ['apt-get', 'install', '-y', '--only-upgrade', 'tcpdump']),
                          ('dnf', ['dnf', 'install', '-y', 'tcpdump'], ['dnf', 'upgrade', '-y', 'tcpdump']),
                          ('yum', ['yum', 'install', '-y', 'tcpdump'], ['yum', 'update', '-y', 'tcpdump']),
                          ('zypper', ['zypper', '--non-interactive', 'install', 'tcpdump'], ['zypper', '--non-interactive', 'update', 'tcpdump']),
                          ('pacman', ['pacman', '-S', '--noconfirm', '--needed', 'tcpdump'], ['pacman', '-S', '--noconfirm', 'tcpdump']),
                          ('apk', ['apk', 'add', 'tcpdump'], ['apk', 'upgrade', 'tcpdump'])):
        if shutil.which(pm):
            return pm, inst, upd
    return None, None, None


def as_root(cmd, interactive):
    """Run a package-manager command as root: directly, with sudo, or with the desktop's password dialog."""
    if capture.is_admin():
        return cmd
    if run(['sudo', '-n', 'true'], 10)[0] == 0:
        return ['sudo', '-n'] + cmd
    if capture.has_display() and shutil.which('pkexec'):
        return ['pkexec'] + cmd
    if interactive and sys.stdin and sys.stdin.isatty():
        return ['sudo'] + cmd
    return None


def linux_update_available(pm):
    if pm == 'apt-get':
        code, out = run(['apt-get', '-s', 'install', '--only-upgrade', 'tcpdump'], 60)
        return bool(re.search(r'^Inst tcpdump ', out, re.M))
    if pm in ('dnf', 'yum'):
        code, out = run([pm, '-q', 'check-update', 'tcpdump'], 120)
        return code == 100
    if pm == 'zypper':
        code, out = run(['zypper', '-q', 'list-updates'], 120)
        return bool(re.search(r'\|\s*tcpdump\s*\|', out))
    return False


def linux_checks(interactive, check_updates):
    out = []
    tool = capture.find_tool()
    pm, inst, upd = linux_pm()
    if tool:
        v = tool_version(tool)
        out.append(Check('tool', 'tcpdump', True, 'Installed%s (%s)' % (' ' + v if v else '', tool)))
        if check_updates and pm and linux_update_available(pm):
            def fix_up():
                c = as_root(upd, interactive)
                if not c:
                    raise RuntimeError('Run as root to update: ' + ' '.join(upd))
                code, o = run(c)
                if code:
                    raise RuntimeError(o.strip()[-600:])
            out.append(Check('tool-update', 'tcpdump update', False, 'A newer tcpdump is available from your distribution.', fix_up, 'Update tcpdump', required=False))
    else:
        def fix():
            if not pm:
                raise RuntimeError('No supported package manager found. Install tcpdump with your system\'s package manager.')
            c = as_root(inst, interactive)
            if not c:
                raise RuntimeError('Installing needs root. Run: sudo ' + ' '.join(inst))
            code, o = run(c)
            if code or not capture.find_tool():
                raise RuntimeError(o.strip()[-600:] or 'tcpdump did not install.')
        out.append(Check('tool', 'tcpdump', False, 'Not installed. Capsight uses tcpdump from your distribution to capture.', fix, 'Install tcpdump',
                         manual='sudo ' + ' '.join(inst) if inst else 'Install the tcpdump package'))
    if tool:
        if capture.is_admin():
            out.append(Check('priv', 'Capture permission', True, 'Running as root.'))
        elif capture.linux_can_capture_unprivileged(tool):
            out.append(Check('priv', 'Capture permission', True, 'tcpdump may capture without root (cap_net_raw).'))
        elif capture.has_display() and shutil.which('pkexec'):
            out.append(Check('priv', 'Capture permission', True, 'Your system will ask for your password when capture starts.'))
        elif sys.stdin and sys.stdin.isatty():
            out.append(Check('priv', 'Capture permission', True, 'sudo will ask for your password when capture starts.'))
        else:
            out.append(Check('priv', 'Capture permission', False, 'Capturing needs root. Start Capsight with sudo, or allow tcpdump to capture: sudo setcap cap_net_raw,cap_net_admin=eip ' + os.path.realpath(tool),
                             manual='sudo setcap cap_net_raw,cap_net_admin=eip ' + os.path.realpath(tool)))
    return out


# ---------------------------------------------------------------- macOS
def macos_checks(interactive, check_updates):
    tool = capture.find_tool()
    out = []
    if tool:
        v = tool_version(tool)
        out.append(Check('tool', 'tcpdump', True, 'Built into macOS%s, updated with macOS.' % (' (' + v + ')' if v else '')))
    else:
        out.append(Check('tool', 'tcpdump', False, '/usr/sbin/tcpdump is missing, which is unusual: reinstall or update macOS.', manual='Update macOS from System Settings'))
    if capture.is_admin():
        out.append(Check('priv', 'Capture permission', True, 'Running as root.'))
    elif capture.macos_bpf_ok():
        out.append(Check('priv', 'Capture permission', True, 'Your account can read the capture devices.'))
    else:
        out.append(Check('priv', 'Capture permission', True, 'macOS will ask for your password when capture starts.'))
    return out


# ---------------------------------------------------------------- Windows
def npcap_installed():
    sysroot = os.environ.get('SystemRoot', r'C:\Windows')
    if os.path.isfile(os.path.join(sysroot, 'System32', 'Npcap', 'wpcap.dll')):
        return True
    code, out = run(['sc', 'query', 'npcap'], 15)
    return code == 0 and 'npcap' in out.lower()


def winget():
    w = shutil.which('winget')
    if not w:
        la = os.environ.get('LOCALAPPDATA', '')
        c = os.path.join(la, 'Microsoft', 'WindowsApps', 'winget.exe')
        w = c if os.path.isfile(c) else None
    return w


def winget_install(pkg, upgrade=False):
    w = winget()
    if not w:
        raise RuntimeError('winget is not available on this computer.')
    code, o = run([w, 'upgrade' if upgrade else 'install', '--id', pkg, '-e', '--source', 'winget', '--accept-package-agreements', '--accept-source-agreements'], 1800)
    # 0 = done; -1978335189 (0x8A15002B) = no newer version; -1978335135 (0x8A150061) = already installed
    if code not in (0, -1978335189, -1978335135, 2316632107, 2316632161):
        raise RuntimeError(o.strip()[-600:] or 'winget failed (%d)' % code)


def winget_update_available(pkg):
    w = winget()
    if not w:
        return False
    code, out = run([w, 'list', '--id', pkg, '-e', '--upgrade-available', '--source', 'winget', '--accept-source-agreements'], 120)
    return code == 0 and pkg.lower() in out.lower()


def windows_checks(interactive, check_updates):
    out = []
    tool = capture.find_tool()
    have_w = bool(winget())
    if tool:
        v = tool_version(tool)
        out.append(Check('tool', 'dumpcap (Wireshark)', True, 'Installed%s' % (' ' + v if v else '')))
        if check_updates and have_w and winget_update_available(WIN_PKGS['wireshark']):
            out.append(Check('tool-update', 'Wireshark update', False, 'A newer Wireshark (with dumpcap) is available.', lambda: winget_install(WIN_PKGS['wireshark'], True), 'Update Wireshark', required=False))
    else:
        out.append(Check('tool', 'dumpcap (Wireshark)', False, 'Not installed. Capsight captures with dumpcap, which comes with Wireshark.',
                         (lambda: winget_install(WIN_PKGS['wireshark'])) if have_w else None, 'Install Wireshark with winget',
                         manual='winget install --id WiresharkFoundation.Wireshark -e   (or https://www.wireshark.org/download.html)'))
    if npcap_installed():
        out.append(Check('npcap', 'Npcap driver', True, 'Installed.'))
    else:
        out.append(Check('npcap', 'Npcap driver', False, 'Not installed. Npcap is the capture driver; its installer opens and asks a few questions.',
                         (lambda: winget_install(WIN_PKGS['npcap'])) if have_w else None, 'Install Npcap with winget',
                         manual='winget install --id Insecure.Npcap -e   (or https://npcap.com/#download)'))
    return out


def check(interactive=True, check_updates=True):
    try:
        f = {'linux': linux_checks, 'macos': macos_checks, 'windows': windows_checks}[OS]
        return f(interactive, check_updates)
    except Exception as e:      # a broken check must never stop the app from starting
        return [Check('error', 'Dependency check', False, 'Could not check dependencies: %s' % e, required=False)]


def ready(checks):
    return all(c.ok or not c.required for c in checks)
