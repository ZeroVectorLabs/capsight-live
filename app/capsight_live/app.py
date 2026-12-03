"""Ties the pieces together: dependency checks, the capture daemon, the two services and their settings."""
import json, os, shutil, subprocess, sys, threading, time
from . import capture, deps, paths, services
from .version import VERSION

CONFIG = 'config.json'


class App:
    def __init__(self, ui_port=None, stream_port=None, record=None, capture_filter='', interactive=True):
        self.cfg = self._load()
        self.engine = capture.Engine('Capsight Live ' + VERSION, ring_seconds=int(self.cfg.get('window_seconds', 900)))
        self.key = services.new_key()
        self.want_ui = ui_port or self.cfg.get('ui_port') or services.DEFAULT_UI_PORT
        self.want_stream = stream_port or self.cfg.get('stream_port') or services.DEFAULT_STREAM_PORT
        self.ui_port = self.stream_port = None
        self.filter = capture_filter or self.cfg.get('filter', '')
        self.interactive = interactive
        self.checks, self.update = [], None
        self.stopping = False
        self.servers = []
        self._html = None
        self.elevation = None
        if record is not None:
            self.cfg['record'] = record
        self.replay = None

    # ---------------------------------------------------------------- settings
    def _load(self):
        try:
            return json.loads((paths.config_dir() / CONFIG).read_text(encoding='utf-8'))
        except Exception:
            return {}

    def save(self):
        try:
            (paths.config_dir() / CONFIG).write_text(json.dumps(self.cfg, indent=2), encoding='utf-8')
        except Exception:
            pass

    # ---------------------------------------------------------------- step 1
    def check_deps(self, check_updates=True):
        self.checks = deps.check(self.interactive, check_updates)
        return self.checks

    # ---------------------------------------------------------------- step 2
    def start_services(self):
        self.stream_port = services.free_port(int(self.want_stream))
        self.servers.append(services.start_server(services.StreamHandler, self, self.stream_port))
        ui = int(self.want_ui)
        if ui == self.stream_port:
            ui += 1
        self.ui_port = services.free_port(ui)
        self.servers.append(services.start_server(services.UIHandler, self, self.ui_port))
        self.cfg.update(ui_port=self.ui_port, stream_port=self.stream_port)
        self.save()
        if self.cfg.get('record'):
            self.set_recording(True)

    def ui_origins(self):
        return {'http://127.0.0.1:%d' % self.ui_port, 'http://localhost:%d' % self.ui_port}

    def url(self):
        return 'http://127.0.0.1:%d/#key=%s' % (self.ui_port, self.key)

    def elevation_plan(self, tool):
        """How the capture tool gets the rights it needs, without running the whole app as root."""
        os_ = capture.OS
        if os_ == 'windows' or capture.is_admin():
            return None
        if os_ == 'linux' and capture.linux_can_capture_unprivileged(tool):
            return None
        if os_ == 'macos' and capture.macos_bpf_ok():
            return None
        if shutil.which('sudo') and deps.run(['sudo', '-n', 'true'], 10)[0] == 0:
            return 'sudo'
        if os_ == 'linux' and capture.has_display() and shutil.which('pkexec'):
            return 'pkexec'
        tty = bool(sys.stdin and sys.stdin.isatty())
        if os_ == 'macos':
            return 'sudo-tty' if tty and not self.interactive_gui else 'osascript'
        if tty:
            return 'sudo-tty'
        return 'none'

    interactive_gui = False

    def start_capture(self, wait=6.0):
        """Start capturing on every interface. Returns an error message, or None."""
        if self.replay:
            self.engine.start(capture.ReplaySource(self.replay, speed=1.0, loop=True))
            return None
        tool = capture.find_tool()
        if not tool:
            return 'No capture tool installed (%s).' % ('dumpcap from Wireshark' if capture.OS == 'windows' else 'tcpdump')
        filt = capture.build_filter([self.ui_port, self.stream_port], self.filter)
        ifaces = None
        if capture.OS == 'windows':
            ifaces, err = capture.windows_interfaces(tool)
            if not ifaces:
                return 'dumpcap found no interfaces to capture on. Is Npcap installed? ' + err
        plan = self.elevation_plan(tool)
        if plan == 'none':
            return 'Capturing needs administrator rights. Start Capsight with sudo, or give tcpdump the capture capability (see the dependency check).'
        self.elevation = plan
        self.engine.start(capture.ToolSource(tool, filt, plan, ifaces))
        t0 = time.time()
        while time.time() - t0 < wait:
            st = self.engine.state
            if st in ('running', 'error'):
                break
            time.sleep(0.1)
        return self.engine.error if self.engine.state == 'error' else None

    def set_recording(self, on):
        self.cfg['record'] = bool(on)
        self.save()
        self.engine.set_recording(paths.captures_dir() if on else None)

    # ---------------------------------------------------------------- web UI
    def ui_html(self):
        if self._html is None:
            self._html = paths.resource('build/ui/index.html').read_text(encoding='utf-8')
        cfg = {'version': VERSION, 'os': capture.OS, 'stream': 'http://127.0.0.1:%d' % self.stream_port}
        tag = '<script>window.CAPSIGHT_APP=%s</script>' % json.dumps(cfg)
        return self._html.replace('</head>', tag + '</head>', 1)

    def info(self):
        return {'version': VERSION, 'os': capture.OS, 'ui_port': self.ui_port, 'stream_port': self.stream_port, 'elevation': self.elevation,
                'filter': self.filter, 'deps': [c.as_dict() for c in self.checks], 'update': self.update}

    def shutdown(self):
        self.stopping = True
        try:
            self.engine.stop()
        except Exception:
            pass
        for s in self.servers:
            try:
                s.shutdown()
                s.server_close()
            except Exception:
                pass
