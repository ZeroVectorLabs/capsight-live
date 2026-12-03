"""The capture daemon: runs the OS capture tool on every interface, keeps a rolling window in memory,
optionally records to disk, and fans packets out to live stream subscribers.

  Linux    tcpdump -i any            (from the distribution's signed packages)
  macOS    tcpdump -i pktap,all      (Apple's built-in tcpdump; PKTAP is unwrapped per interface)
  Windows  dumpcap -i 1 -i 2 ...     (Wireshark's dumpcap on Npcap, installed through winget)
"""
import os, re, shutil, struct, subprocess, sys, tempfile, threading, time, queue
from collections import deque
from pathlib import Path
from . import pcapio

OS = {'win32': 'windows', 'darwin': 'macos'}.get(sys.platform, 'linux')
SKIP_WIN_IFACE = re.compile(r'bluetooth|usbpcap|etw|ciscodump|sshdump|udpdump|randpkt|wifidump|androiddump', re.I)


def find_tool():
    """The capture tool for this OS, or None."""
    if OS == 'windows':
        cands = [shutil.which('dumpcap')] + [os.path.join(os.environ.get(v, ''), 'Wireshark', 'dumpcap.exe') for v in ('ProgramFiles', 'ProgramW6432', 'ProgramFiles(x86)')]
    elif OS == 'macos':
        cands = ['/usr/sbin/tcpdump', shutil.which('tcpdump')]
    else:
        cands = [shutil.which('tcpdump'), '/usr/sbin/tcpdump', '/usr/bin/tcpdump', '/sbin/tcpdump']
    for c in cands:
        if c and os.path.isfile(c):
            return c
    return None


def windows_interfaces(dumpcap):
    """dumpcap -D: '1. \\Device\\NPF_{...} (Ethernet)'. Skips extcap and Bluetooth/USB pseudo-interfaces."""
    r = subprocess.run([dumpcap, '-D'], capture_output=True, text=True, timeout=30, creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    out = []
    for line in r.stdout.splitlines():
        m = re.match(r'\s*(\d+)\.\s+(\S+)(?:\s+\((.*)\))?', line)
        if m and not SKIP_WIN_IFACE.search(line):
            out.append((m.group(1), m.group(3) or m.group(2)))
    return out, (r.stderr or '').strip()


def is_admin():
    if OS == 'windows':
        try:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    return os.geteuid() == 0


def has_display():
    if OS in ('windows', 'macos'):
        return True
    return bool(os.environ.get('DISPLAY') or os.environ.get('WAYLAND_DISPLAY'))


def linux_can_capture_unprivileged(tool):
    """tcpdump with cap_net_raw (set by the admin) captures without root."""
    getcap = shutil.which('getcap') or '/usr/sbin/getcap'
    try:
        r = subprocess.run([getcap, os.path.realpath(tool)], capture_output=True, text=True, timeout=5)
        return 'cap_net_raw' in r.stdout
    except Exception:
        return False


def macos_bpf_ok():
    try:
        fd = os.open('/dev/bpf0', os.O_RDONLY)
        os.close(fd)
        return True
    except OSError as e:
        return e.errno == 16      # busy: readable, just in use


def build_filter(exclude_ports, user_filter=''):
    # never capture our own UI and stream traffic: it would loop back into the stream
    own = ' or '.join('tcp port %d' % p for p in exclude_ports if p)
    parts = (['not (%s)' % own] if own else []) + (['(%s)' % user_filter] if user_filter.strip() else [])
    return ' and '.join(parts)


class Source:
    """A running capture: yields raw bytes from the tool's stdout (or a FIFO)."""
    name = 'capture'

    def __init__(self):
        self.proc, self.fifo, self.err, self.stopped = None, None, '', False

    def stop(self):
        self.stopped = True
        p = self.proc
        if p and p.poll() is None:
            try:
                p.terminate()
                p.wait(3)
            except Exception:
                try:
                    p.kill()
                except Exception:
                    pass
        if self.fifo:
            try:
                os.unlink(self.fifo)
            except OSError:
                pass


class ToolSource(Source):
    def __init__(self, tool, filt, elevate=None, ifaces=None):
        super().__init__()
        self.tool, self.filt, self.elevate, self.ifaces = tool, filt, elevate, ifaces
        self.name = os.path.basename(tool)

    def command(self):
        t = self.tool
        if OS == 'windows':
            cmd = [t, '-q', '-w', '-']
            for num, _ in self.ifaces or []:
                cmd += ['-i', num] + (['-f', self.filt] if self.filt else [])
            return cmd
        iface = 'pktap,all' if OS == 'macos' else 'any'
        cmd = [t, '-i', iface, '-n', '-U', '-s', '0', '-B', '4096', '--immediate-mode', '-w', '-']
        if self.filt:
            cmd.append(self.filt)
        return cmd

    def open(self):
        cmd = self.command()
        if self.elevate == 'pkexec':
            cmd = ['pkexec'] + cmd
        elif self.elevate == 'sudo':
            cmd = ['sudo', '-n'] + cmd
        elif self.elevate == 'sudo-tty':
            cmd = ['sudo'] + cmd
        elif self.elevate == 'osascript':
            return self._open_osascript(cmd)
        flags = getattr(subprocess, 'CREATE_NO_WINDOW', 0)
        self.proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL if self.elevate != 'sudo-tty' else None, creationflags=flags, bufsize=0)
        threading.Thread(target=self._stderr, daemon=True).start()
        return self.proc.stdout

    def _open_osascript(self, cmd):
        """macOS without root: run tcpdump as root via the system password dialog, writing into a FIFO we own."""
        d = tempfile.mkdtemp(prefix='capsight-')
        self.fifo = os.path.join(d, 'live.pcap')
        os.mkfifo(self.fifo, 0o600)
        cmd = [c for c in cmd if c != '-']
        cmd[cmd.index('-w') + 1:cmd.index('-w') + 1] = [self.fifo]
        sh = ' '.join("'" + c.replace("'", "'\\''") + "'" for c in cmd) + ' >/dev/null 2>&1 &'
        script = 'do shell script "%s" with administrator privileges with prompt "Capsight needs your password to capture network traffic."' % sh.replace('\\', '\\\\').replace('"', '\\"')
        r = subprocess.run(['osascript', '-e', script], capture_output=True, text=True)
        if r.returncode:
            raise PermissionError((r.stderr or 'Administrator access was not given.').strip())
        return open(self.fifo, 'rb', buffering=0)    # blocks until tcpdump opens it; it exits when we close it

    def _stderr(self):
        try:
            for line in iter(self.proc.stderr.readline, b''):
                t = line.decode('utf-8', 'replace').strip()
                if t and not re.match(r'(tcpdump: )?(listening on|data link type|Capturing on|File:|Packets)', t):
                    self.err = (self.err + '\n' + t)[-2000:]
        except Exception:
            pass


class ReplaySource(Source):
    """Replays a capture file as if live (timestamps moved to now). For the demo and the self-test."""

    def __init__(self, path, speed=1.0, loop=True):
        super().__init__()
        self.path, self.speed, self.loop, self.name = path, speed, loop, 'replay'

    def packets(self):
        data = Path(self.path).read_bytes()
        while not self.stopped:
            rd = pcapio.StreamReader('replay')
            pk = rd.feed(data)
            if not pk:
                return
            t0, w0 = pk[0].ts_ns, time.time_ns()
            for p in pk:
                if self.stopped:
                    return
                due = w0 + int((p.ts_ns - t0) / self.speed)
                d = (due - time.time_ns()) / 1e9
                if d > 0:
                    time.sleep(min(d, 1.0))
                p.ts_ns = time.time_ns()
                yield p
            if not self.loop:
                return


class Engine:
    """Rolling window in memory, live subscribers, optional rotating recording, counters."""

    def __init__(self, app='Capsight', ring_seconds=900, ring_bytes=256 << 20):
        self.app, self.ring_seconds, self.ring_bytes = app, ring_seconds, ring_bytes
        self.lock = threading.Lock()
        self.ifaces = []                 # [(name, linktype)]
        self.ifindex = {}
        self.ring, self.ring_size = deque(), 0
        self.subs = []
        self.source, self.thread = None, None
        self.state, self.error = 'stopped', ''
        self.packets = self.bytes = self.dropped_subs = 0
        self.per_if = {}
        self.rate = deque(maxlen=12)
        self.started = None
        self.tool = None
        self.record_dir, self.rec, self.rec_size, self.rec_files = None, None, 0, deque()
        self.rec_max, self.rec_keep = 100 << 20, 20
        self.linux_names = {}

    # ---------------------------------------------------------------- lifecycle
    def start(self, source):
        self.stop()
        with self.lock:
            self.source, self.state, self.error, self.started = source, 'starting', '', time.time()
            self.tool = source.name
        self.thread = threading.Thread(target=self._run, args=(source,), daemon=True)
        self.thread.start()

    def stop(self):
        s = self.source
        if s:
            s.stop()
        if self.thread and self.thread is not threading.current_thread():
            self.thread.join(4)
        with self.lock:
            if self.state != 'error':
                self.state = 'stopped'
            self.source = None
            self._rec_close()

    def _run(self, source):
        try:
            if isinstance(source, ReplaySource):
                with self.lock:
                    self.state = 'running'
                for p in source.packets():
                    self._add(p)
            else:
                stream = source.open()
                rd = pcapio.StreamReader('any' if OS == 'linux' else 'capture')
                first = True
                while not source.stopped:
                    chunk = stream.read(65536) if not hasattr(stream, 'read1') else stream.read1(65536)
                    if not chunk:
                        break
                    if first:
                        with self.lock:
                            self.state = 'running'
                        first = False
                    for p in rd.feed(chunk):
                        self._add(p)
                if not source.stopped:
                    time.sleep(0.3)
                    msg = (source.err or '').strip() or 'The capture tool stopped.'
                    raise RuntimeError(msg)
        except Exception as e:
            with self.lock:
                self.state, self.error = 'error', str(e).strip()[-1500:]
        finally:
            if source.stopped:
                with self.lock:
                    if self.state != 'error':
                        self.state = 'stopped'

    # ---------------------------------------------------------------- packets
    def _ifname(self, p):
        if p.linktype == 276 and len(p.data) >= 8:          # Linux cooked v2: name the real interface
            idx = struct.unpack_from('>I', p.data, 4)[0]
            n = self.linux_names.get(idx)
            if n is None:
                self.linux_names = linux_ifnames()
                n = self.linux_names.get(idx, 'if%d' % idx)
            return n
        return p.ifname

    def _add(self, p):
        key = (p.ifname, p.linktype)
        blocks = []
        with self.lock:
            if key not in self.ifindex:
                self.ifindex[key] = len(self.ifaces)
                self.ifaces.append(key)
                b = pcapio.idb(p.linktype, p.ifname)
                blocks.append(b)
                if self.rec:
                    self._rec_write(b)
            ifid = self.ifindex[key]
            blk = pcapio.epb(ifid, p.ts_ns, p.data, p.orig_len)
            blocks.append(blk)
            self.ring.append((p.ts_ns, blk))
            self.ring_size += len(blk)
            self.packets += 1
            self.bytes += p.orig_len
            name = self._ifname(p)
            st = self.per_if.setdefault(name, [0, 0])
            st[0] += 1
            st[1] += p.orig_len
            lim = p.ts_ns - self.ring_seconds * 1_000_000_000
            while self.ring and (self.ring_size > self.ring_bytes or self.ring[0][0] < lim):
                self.ring_size -= len(self.ring.popleft()[1])
            if self.record_dir:
                self._rec_write(blk)
            subs = list(self.subs)
        for q in subs:
            for b in blocks:
                try:
                    q.put_nowait(b)
                except queue.Full:
                    self.dropped_subs += 1

    def header(self):
        with self.lock:
            return pcapio.shb(self.app) + b''.join(pcapio.idb(lt, n) for n, lt in self.ifaces)

    def window(self, seconds=60, max_bytes=32 << 20):
        """The last `seconds` of traffic as a pcapng file (newest data wins when max_bytes is hit)."""
        with self.lock:
            hdr = pcapio.shb(self.app) + b''.join(pcapio.idb(lt, n) for n, lt in self.ifaces)
            if not self.ring:
                return hdr, 0
            lim = time.time_ns() - int(seconds * 1e9)
            out, size = [], 0
            for ts, blk in reversed(self.ring):
                if ts < lim or size + len(blk) > max_bytes:
                    break
                out.append(blk)
                size += len(blk)
        out.reverse()
        return hdr + b''.join(out), len(out)

    def subscribe(self, maxsize=20000):
        q = queue.Queue(maxsize)
        with self.lock:
            q.put_nowait(pcapio.shb(self.app) + b''.join(pcapio.idb(lt, n) for n, lt in self.ifaces))
            self.subs.append(q)
        return q

    def unsubscribe(self, q):
        with self.lock:
            if q in self.subs:
                self.subs.remove(q)

    def status(self):
        now = time.time()
        with self.lock:
            self.rate.append((now, self.packets, self.bytes))
            r0 = next((r for r in self.rate if now - r[0] <= 5.5), self.rate[0])
            dt = max(0.5, now - r0[0])
            span = (self.ring[-1][0] - self.ring[0][0]) / 1e9 if len(self.ring) > 1 else 0
            return {
                'state': self.state, 'error': self.error, 'tool': self.tool, 'started': self.started,
                'packets': self.packets, 'bytes': self.bytes,
                'pps': round((self.packets - r0[1]) / dt, 1), 'bps': round((self.bytes - r0[2]) * 8 / dt),
                'interfaces': sorted(({'name': k, 'packets': v[0], 'bytes': v[1]} for k, v in self.per_if.items()), key=lambda x: -x['bytes']),
                'window': {'seconds': round(span, 1), 'bytes': self.ring_size, 'packets': len(self.ring), 'max_seconds': self.ring_seconds},
                'subscribers': len(self.subs),
                'recording': {'on': bool(self.record_dir), 'dir': str(self.record_dir) if self.record_dir else None, 'files': len(self.rec_files)},
            }

    # ---------------------------------------------------------------- recording
    def set_recording(self, folder):
        with self.lock:
            self._rec_close()
            self.record_dir = Path(folder) if folder else None
            if self.record_dir:
                self.record_dir.mkdir(parents=True, exist_ok=True)

    def _rec_write(self, blk):
        if not self.rec or self.rec_size >= self.rec_max:
            self._rec_close()
            path = self.record_dir / time.strftime('capsight-live-%Y%m%d-%H%M%S.pcapng')
            self.rec = open(path, 'wb')
            hdr = pcapio.shb(self.app) + b''.join(pcapio.idb(lt, n) for n, lt in self.ifaces)
            self.rec.write(hdr)
            self.rec_size = len(hdr)
            self.rec_files.append(path)
            while len(self.rec_files) > self.rec_keep:
                try:
                    self.rec_files.popleft().unlink()
                except OSError:
                    pass
            if blk.startswith(struct.pack('<I', 1)):       # its IDB is already in the header
                return
        self.rec.write(blk)
        self.rec_size += len(blk)

    def _rec_close(self):
        if self.rec:
            try:
                self.rec.close()
            except Exception:
                pass
            self.rec = None


def linux_ifnames():
    out = {}
    try:
        for d in os.listdir('/sys/class/net'):
            try:
                out[int(open('/sys/class/net/%s/ifindex' % d).read())] = d
            except (OSError, ValueError):
                pass
    except OSError:
        pass
    return out
