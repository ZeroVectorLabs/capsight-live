"""capsight-live: live network traffic analysis.

Start-up chain: 1) check dependencies, install or update them;  2) start the background services (capture
daemon, streaming service, web server);  3) open a small window with a button that opens Capsight in your
browser. With no display (a server, an SSH session) or --headless, the same chain runs in the terminal.
"""
import argparse, json, os, signal, sys, threading, time, urllib.request, webbrowser
from . import app as appmod, capture, deps, paths, pcapio, services, updater
from .version import VERSION, NAME

SAMPLE = 'vendor/capsight/samples/attack_scenario.pcap'

TICK, CROSS, WARN = ('OK ', 'X  ', '!  ') if os.name == 'nt' else ('✓ ', '✗ ', '! ')


def say(*a):
    try:
        print(*a, flush=True)
    except Exception:
        pass


def ask(q, yes):
    if yes:
        return True
    if not (sys.stdin and sys.stdin.isatty()):
        return False
    try:
        return input(q + ' [y/N] ').strip().lower() in ('y', 'yes')
    except EOFError:
        return False


def console(a, args):
    say('%s %s · live network traffic analysis\n' % (NAME, VERSION))
    if not args.no_update_check:
        info = updater.latest()
        a.update = info
        if info:
            say(NAME + ' %s is available (you have %s): %s' % (info['version'], VERSION, info['url']))
            if updater.can_self_update(info) and ask('Update now?', args.yes):
                exe = updater.download_and_install(info, None)
                say('Updated. Restarting…')
                updater.restart(exe, sys.argv[1:])
                return 0
    say('1. Checking dependencies')
    for c in a.check_deps(not args.no_dep_updates):
        say('   ' + (TICK if c.ok else CROSS if c.required else WARN) + c.label + ': ' + c.detail)
        if not c.ok and c.fix and ask('   %s?' % c.fix_label, args.yes):
            try:
                c.fix()
                say('   ' + TICK + 'done')
            except Exception as e:
                say('   ' + CROSS + str(e))
        elif not c.ok and c.manual:
            say('     To fix: ' + c.manual)
    a.check_deps(False)
    say('2. Starting background services')
    a.start_services()
    say('   ' + TICK + 'Streaming service on 127.0.0.1:%d' % a.stream_port)
    say('   ' + TICK + 'Web server on http://127.0.0.1:%d' % a.ui_port)
    if deps.ready(a.checks) or a.replay:
        err = a.start_capture()
        say('   ' + (CROSS + 'Capture daemon: ' + err if err else TICK + 'Capture daemon: capturing on all interfaces' + (' (demo replay)' if a.replay else '')))
    else:
        say('   ' + CROSS + 'Capture daemon not started: fix the dependencies above, then restart Capsight.')
    say('3. Open Capsight Live in your browser:\n   ' + a.url() + '\n')
    if args.open:
        webbrowser.open(a.url())
    say('Press Ctrl+C to stop.')
    stop = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            signal.signal(sig, lambda *_: stop.set())
        except Exception:
            pass
    last = 0
    while not stop.wait(1):
        st = a.engine.status()
        if time.time() - last >= 30 and not args.quiet:
            last = time.time()
            say('   %s · %d packets · %.0f pkt/s · %d interfaces' % (st['state'], st['packets'], st['pps'], len(st['interfaces'])) + ('' if not st['error'] else ' · ' + st['error'][:200]))
    a.shutdown()
    return 0


def http(url, headers=None, timeout=10, data=None):
    req = urllib.request.Request(url, headers=headers or {}, data=data)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read(), dict(r.headers)
    except urllib.error.HTTPError as e:
        return e.code, e.read(), dict(e.headers)


def self_test(args):
    """Run in CI on every OS: the whole chain without a window, against a replayed capture or the real tool."""
    res, ok = {}, True
    a = appmod.App(ui_port=services.free_port(56100), stream_port=services.free_port(56200), interactive=False)
    res['deps'] = [c.as_dict() for c in a.check_deps(False)]
    a.start_services()
    if args.real:
        err = a.start_capture(wait=15)
        res['capture_error'] = err
        def traffic():
            for u in ('https://example.com/', 'https://www.wikipedia.org/', 'https://github.com/'):
                try:
                    urllib.request.urlopen(u, timeout=5).read(2000)
                except Exception:
                    pass
        for _ in range(4):
            traffic()
            if a.engine.packets > 20:
                break
            time.sleep(1)
    else:
        a.replay = str(paths.resource(SAMPLE))
        a.engine.start(capture.ReplaySource(a.replay, speed=50, loop=False))
    t0 = time.time()
    while a.engine.packets < 50 and time.time() - t0 < 20:
        time.sleep(0.2)
    base, H = 'http://127.0.0.1:%d' % a.stream_port, {'X-Capsight-Key': a.key}
    code, body, _ = http('http://127.0.0.1:%d/' % a.ui_port)
    res['ui'] = code == 200 and b'CAPSIGHT_APP' in body and b'<title>' in body
    code, body, _ = http(base + '/api/status', H)
    st = json.loads(body) if code == 200 else {}
    res['status'] = {k: st.get(k) for k in ('state', 'packets', 'tool', 'error')}
    res['interfaces'] = [i['name'] for i in st.get('interfaces', [])][:12]
    code, body, hdr = http(base + '/api/window?sec=600', H)
    pk = pcapio.StreamReader().feed(body) if code == 200 else []
    lts = sorted({p.linktype for p in pk})
    res['window'] = {'packets': len(pk), 'linktypes': lts, 'bytes': len(body)}
    res['window_ok'] = len(pk) > 0 and set(lts) <= {0, 1, 12, 14, 101, 108, 113, 228, 229, 276}
    # live stream: read for two seconds
    import socket
    s = socket.create_connection(('127.0.0.1', a.stream_port), 5)
    s.sendall(('GET /api/stream?key=%s HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n\r\n' % (a.key, a.stream_port)).encode())
    s.settimeout(2.5)
    got = b''
    try:
        t0 = time.time()
        while time.time() - t0 < 2:
            b = s.recv(65536)
            if not b:
                break
            got += b
    except socket.timeout:
        pass
    s.close()
    bodyst = got.split(b'\r\n\r\n', 1)[1] if b'\r\n\r\n' in got else b''
    res['stream_ok'] = got.startswith(b'HTTP/1.0 200') and bodyst[:4] == b'\x0a\x0d\x0d\x0a'
    res['security'] = {
        'no_key': http(base + '/api/status')[0] == 401,
        'bad_host': http(base + '/api/status', {**H, 'Host': 'evil.example:%d' % a.stream_port})[0] == 421,
        'bad_origin': http(base + '/api/status', {**H, 'Origin': 'https://evil.example'})[0] == 403,
        'ui_origin': http(base + '/api/status', {**H, 'Origin': 'http://127.0.0.1:%d' % a.ui_port})[2].get('Access-Control-Allow-Origin') == 'http://127.0.0.1:%d' % a.ui_port,
    }
    res['update_check'] = 'reachable' if updater.latest(8) is not None else 'no newer release (or offline)'
    res['asset'] = updater.asset_name()
    a.shutdown()
    ok = res['ui'] and res['window_ok'] and res['stream_ok'] and all(res['security'].values()) and (not args.real or not res.get('capture_error'))
    res['passed'] = ok
    say(json.dumps(res, indent=2))
    say('SELF-TEST ' + ('PASSED' if ok else 'FAILED'))
    if args.report:
        with open(args.report, 'w', encoding='utf-8') as f:
            json.dump(res, f, indent=2)
    return 0 if ok else 1


def main(argv=None):
    ap = argparse.ArgumentParser(prog='capsight-live', description='Capsight Live: live network traffic analysis.')
    ap.add_argument('--version', action='version', version=NAME + ' ' + VERSION)
    ap.add_argument('--headless', action='store_true', help='no window: run the start-up chain and services in the terminal')
    ap.add_argument('--open', action='store_true', help='open the browser when the services are up (headless mode)')
    ap.add_argument('--ui-port', type=int, help='web UI port (default %d, in the unregistered range 49152-65535)' % services.DEFAULT_UI_PORT)
    ap.add_argument('--stream-port', type=int, help='streaming service port (default %d)' % services.DEFAULT_STREAM_PORT)
    ap.add_argument('--filter', default='', help='extra capture filter (tcpdump syntax), e.g. "not port 22"')
    ap.add_argument('--record', action='store_true', default=None, help='also record to rotating files in ~/Capsight/Live')
    ap.add_argument('--demo', action='store_true', help='replay the sample attack instead of capturing (no privileges needed)')
    ap.add_argument('--yes', '-y', action='store_true', help='answer yes to install, update and upgrade prompts')
    ap.add_argument('--no-update-check', action='store_true', help="don't check GitHub for a newer Capsight Live")
    ap.add_argument('--no-dep-updates', action='store_true', help="don't check for capture-tool updates")
    ap.add_argument('--quiet', action='store_true')
    ap.add_argument('--log', help='write messages to this file (headless mode; on Windows the app has no console)')
    ap.add_argument('--report', help=argparse.SUPPRESS)
    ap.add_argument('--self-test', action='store_true', help=argparse.SUPPRESS)
    ap.add_argument('--real', action='store_true', help=argparse.SUPPRESS)
    ap.add_argument('--gui-smoke', action='store_true', help=argparse.SUPPRESS)
    args = ap.parse_args(argv)
    if args.log or (sys.stdout is None and (args.headless or args.self_test)):
        f = open(args.log or (paths.config_dir() / 'capsight-live.log'), 'a', encoding='utf-8', buffering=1)
        sys.stdout = sys.stderr = f
    if args.self_test:
        return self_test(args)
    if args.gui_smoke:            # CI: the bundled Tk opens a window, with its logo, and closes
        import tkinter as tk
        r = tk.Tk()
        tk.PhotoImage(file=str(paths.resource('vendor/capsight/assets/logo-64.png')))
        r.update()
        r.destroy()
        say('GUI OK (Tk %s)' % tk.TkVersion)
        return 0
    updater.cleanup_old()
    use_gui = not args.headless and capture.has_display()
    if use_gui:
        try:
            from . import gui
        except Exception as e:      # no Tk on this system: fall back to the terminal
            use_gui = False
            say('(No window available: %s. Running in the terminal.)' % e)
    a = appmod.App(args.ui_port, args.stream_port, args.record, args.filter, interactive=True)
    if args.demo:
        a.replay = str(paths.resource(SAMPLE))
    if use_gui:
        a.interactive_gui = True
        return gui.run(a, args)
    return console(a, args)


if __name__ == '__main__':
    sys.exit(main())
