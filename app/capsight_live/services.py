"""The two local services: the streaming service (live pcapng stream, rolling-window snapshots, status and
control) and the web server (the Capsight UI). Both listen on 127.0.0.1 only, check the Host header against
DNS rebinding, and the streaming service needs the per-run access key and only answers the UI's origin."""
import hmac, json, queue, secrets, socket, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs
from .version import VERSION

PORT_RANGE = (49152, 65535)          # IANA dynamic/private ports: never registered to a service
DEFAULT_UI_PORT = 52310
DEFAULT_STREAM_PORT = 52311


def free_port(preferred):
    for p in [preferred] + [preferred + i for i in range(1, 60)]:
        if not (PORT_RANGE[0] <= p <= PORT_RANGE[1]):
            continue
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            s.bind(('127.0.0.1', p))
            return p
        except OSError:
            continue
        finally:
            s.close()
    s = socket.socket(); s.bind(('127.0.0.1', 0)); p = s.getsockname()[1]; s.close()
    return p


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class Base(BaseHTTPRequestHandler):
    server_version = 'CapsightLive/' + VERSION
    protocol_version = 'HTTP/1.0'

    def log_message(self, *a):
        pass

    def host_ok(self):
        port = self.server.server_address[1]
        return (self.headers.get('Host') or '') in ('127.0.0.1:%d' % port, 'localhost:%d' % port, '[::1]:%d' % port)

    def send(self, code, body=b'', ctype='application/json', extra=None):
        if isinstance(body, (dict, list)):
            body = json.dumps(body).encode()
        elif isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != 'HEAD':
            self.wfile.write(body)


class StreamHandler(Base):
    """GET /api/ping · /api/status · /api/window?sec=60 · /api/stream ; POST /api/capture {action} · /api/record {on}"""
    app = None

    def cors(self):
        o = self.headers.get('Origin')
        return {'Access-Control-Allow-Origin': o, 'Vary': 'Origin', 'Access-Control-Allow-Headers': 'Content-Type, X-Capsight-Key',
                'Access-Control-Allow-Methods': 'GET, POST, OPTIONS', 'Access-Control-Expose-Headers': 'X-Capsight-Packets'} if o in self.app.ui_origins() else {}

    def authed(self, q):
        key = self.headers.get('X-Capsight-Key') or (q.get('key') or [''])[0]
        return hmac.compare_digest(key.encode(), self.app.key.encode())

    def guard(self):
        u = urlparse(self.path)
        q = parse_qs(u.query)
        if not self.host_ok():
            self.send(421, {'error': 'Wrong host.'}); return None
        o = self.headers.get('Origin')
        if o and o not in self.app.ui_origins():
            self.send(403, {'error': 'Only the Capsight UI may use this service.'}); return None
        if u.path != '/api/ping' and not self.authed(q):
            self.send(401, {'error': 'Missing or wrong access key. Open Capsight Live from its window.'}, extra=self.cors()); return None
        return u, q

    def do_OPTIONS(self):
        if not self.host_ok():
            return self.send(421)
        self.send(204, b'', 'text/plain', self.cors())

    def do_GET(self):
        g = self.guard()
        if not g:
            return
        u, q = g
        eng = self.app.engine
        if u.path == '/api/ping':
            return self.send(200, {'app': 'capsight-live', 'version': VERSION}, extra=self.cors())
        if u.path == '/api/status':
            st = eng.status()
            st.update(self.app.info())
            return self.send(200, st, extra=self.cors())
        if u.path == '/api/window':
            sec = min(max(float((q.get('sec') or ['60'])[0] or 60), 1), eng.ring_seconds)
            mx = min(int((q.get('max') or [str(32 << 20)])[0]), 256 << 20)
            data, n = eng.window(sec, mx)
            name = time.strftime('capsight-live-%Y%m%d-%H%M%S.pcapng')
            return self.send(200, data, 'application/octet-stream', {**self.cors(), 'X-Capsight-Packets': str(n), 'Content-Disposition': 'attachment; filename="%s"' % name})
        if u.path == '/api/stream':
            return self.stream()
        self.send(404, {'error': 'Not found'}, extra=self.cors())

    def stream(self):
        """Live pcapng over HTTP until the client goes away. Works with curl, Wireshark (-k -i -) and fetch()."""
        eng = self.app.engine
        q = eng.subscribe()
        self.send_response(200)
        self.send_header('Content-Type', 'application/vnd.tcpdump.pcap')
        self.send_header('Cache-Control', 'no-store')
        for k, v in self.cors().items():
            self.send_header(k, v)
        self.end_headers()
        try:
            while not self.app.stopping:
                try:
                    first = q.get(timeout=1.0)
                except queue.Empty:
                    continue
                parts = [first]
                try:
                    while len(parts) < 512:
                        parts.append(q.get_nowait())
                except queue.Empty:
                    pass
                self.wfile.write(b''.join(parts))
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass
        finally:
            eng.unsubscribe(q)

    def do_POST(self):
        g = self.guard()
        if not g:
            return
        u, _ = g
        try:
            body = json.loads(self.rfile.read(min(int(self.headers.get('Content-Length') or 0), 65536)) or b'{}')
        except ValueError:
            return self.send(400, {'error': 'Bad JSON'}, extra=self.cors())
        if u.path == '/api/capture':
            a = body.get('action')
            if a == 'start':
                err = self.app.start_capture()
                return self.send(200 if not err else 409, {'ok': not err, 'error': err}, extra=self.cors())
            if a == 'stop':
                self.app.engine.stop()
                return self.send(200, {'ok': True}, extra=self.cors())
        if u.path == '/api/record':
            self.app.set_recording(bool(body.get('on')))
            return self.send(200, {'ok': True}, extra=self.cors())
        self.send(404, {'error': 'Not found'}, extra=self.cors())


class UIHandler(Base):
    """Serves the Capsight web UI with the streaming service's address filled in."""
    app = None

    def do_GET(self):
        if not self.host_ok():
            return self.send(421, 'Wrong host', 'text/plain')
        path = urlparse(self.path).path
        if path in ('/', '/index.html'):
            return self.send(200, self.app.ui_html(), 'text/html; charset=utf-8',
                             {'Content-Security-Policy': "default-src 'self' 'unsafe-inline' data: blob:; connect-src 'self' http://127.0.0.1:%d; img-src 'self' data: blob:; frame-ancestors 'none'" % self.app.stream_port,
                              'Referrer-Policy': 'no-referrer'})
        if path == '/favicon.ico':
            return self.send(204, b'', 'image/x-icon')
        self.send(404, 'Not found', 'text/plain')

    do_HEAD = do_GET


def start_server(handler_cls, app, port):
    h = type(handler_cls.__name__, (handler_cls,), {'app': app})
    srv = Server(('127.0.0.1', port), h)
    t = threading.Thread(target=srv.serve_forever, kwargs={'poll_interval': 0.3}, daemon=True)
    t.start()
    return srv


def new_key():
    return secrets.token_urlsafe(24)
