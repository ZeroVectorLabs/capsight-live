import hashlib, json, os, sys, tempfile, threading, unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'app'))
from capsight_live import updater, paths


class FakeGitHub:
    """A local stand-in for the GitHub releases API and its download URLs."""
    def __init__(self, tag, payload, good_sum=True):
        me = self
        self.payload = payload
        name = updater.asset_name()
        digest = hashlib.sha256(payload if good_sum else b'other').hexdigest()

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a): pass
            def do_GET(self):
                base = 'http://127.0.0.1:%d' % me.port
                body = {'/latest': json.dumps({'tag_name': tag, 'html_url': base + '/rel', 'body': 'notes',
                                               'assets': [{'name': name, 'browser_download_url': base + '/bin'},
                                                          {'name': 'SHA256SUMS', 'browser_download_url': base + '/sums'}]}).encode(),
                        '/bin': me.payload, '/sums': ('%s  %s\n%s  other-file\n' % (digest, name, '0' * 64)).encode()}.get(self.path)
                self.send_response(200 if body is not None else 404)
                self.send_header('Content-Length', str(len(body or b'')))
                self.end_headers()
                self.wfile.write(body or b'')
        self.srv = ThreadingHTTPServer(('127.0.0.1', 0), H)
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        updater.API = 'http://127.0.0.1:%d/latest' % self.port

    def close(self):
        self.srv.shutdown()


class Updater(unittest.TestCase):
    def setUp(self):
        self.api, self.frozen, self.exe = updater.API, paths.FROZEN, sys.executable
        self.d = tempfile.mkdtemp()
        self.bin = os.path.join(self.d, 'capsight-live')
        open(self.bin, 'wb').write(b'old')
        paths.FROZEN = True
        sys.executable = self.bin

    def tearDown(self):
        updater.API, paths.FROZEN, sys.executable = self.api, self.frozen, self.exe

    def test_versions(self):
        self.assertGreater(updater.vtuple('v1.10.0'), updater.vtuple('1.9.9'))
        self.assertEqual(updater.vtuple('v2.0.0'), (2, 0, 0))

    def test_no_update_when_current(self):
        gh = FakeGitHub('v0.0.1', b'x')
        self.assertIsNone(updater.latest(3))
        gh.close()

    def test_update_verified_and_installed(self):
        gh = FakeGitHub('v99.0.0', b'new build')
        info = updater.latest(3)
        self.assertEqual(info['version'], '99.0.0')
        self.assertTrue(updater.can_self_update(info))
        exe = updater.download_and_install(info)
        self.assertEqual(open(exe, 'rb').read(), b'new build')
        gh.close()

    def test_bad_checksum_changes_nothing(self):
        gh = FakeGitHub('v99.0.0', b'tampered', good_sum=False)
        with self.assertRaises(RuntimeError):
            updater.download_and_install(updater.latest(3))
        self.assertEqual(open(self.bin, 'rb').read(), b'old')
        self.assertEqual([f for f in os.listdir(self.d) if f.startswith('.capsight')], [])
        gh.close()


if __name__ == '__main__':
    unittest.main()
