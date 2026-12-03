"""The small launcher window: welcome, the start-up chain as it runs, service status, and a button that
opens Capsight in the default browser. Closing the window stops capture and the services."""
import os, queue, sys, threading, time, webbrowser
import tkinter as tk
from tkinter import ttk, messagebox
from . import capture, deps, paths, updater
from .version import VERSION, NAME

BG, PANEL, TEXT, MUTED, LINE = '#f6f8fb', '#ffffff', '#0f172a', '#5b6474', '#e3e8ef'
BLUE, GREEN, RED, AMBER = '#2563eb', '#16a34a', '#dc2626', '#d97706'
FONT = 'Segoe UI' if sys.platform == 'win32' else 'Helvetica Neue' if sys.platform == 'darwin' else 'DejaVu Sans'


class Window:
    def __init__(self, app, args):
        self.app, self.args = app, args
        self.q = queue.Queue()
        self.root = tk.Tk()
        self.root.title('Capsight Live')
        self.root.configure(bg=BG)
        self.root.minsize(560, 520)
        self.root.protocol('WM_DELETE_WINDOW', self.quit)
        try:
            self.logo = tk.PhotoImage(file=str(paths.resource('vendor/capsight/assets/logo-64.png')))
            self.root.iconphoto(True, self.logo)
        except Exception:
            self.logo = None
        self.dep_rows = {}
        self.build()
        threading.Thread(target=self.chain, daemon=True).start()
        if not args.no_update_check:
            threading.Thread(target=self.check_update, daemon=True).start()
        self.root.after(100, self.pump)
        self.root.after(1000, self.tick)

    # ---------------------------------------------------------------- layout
    def label(self, parent, text='', size=10, color=TEXT, bold=False, **kw):
        return tk.Label(parent, text=text, bg=kw.pop('bg', parent['bg']), fg=color, font=(FONT, size, 'bold' if bold else 'normal'), anchor='w', justify='left', **kw)

    def section(self, num, title):
        f = tk.Frame(self.body, bg=PANEL, highlightthickness=1, highlightbackground=LINE, padx=16, pady=12)
        f.pack(fill='x', pady=(0, 10))
        h = tk.Frame(f, bg=PANEL)
        h.pack(fill='x')
        self.label(h, num, 11, BLUE, True).pack(side='left')
        self.label(h, ' ' + title, 11, TEXT, True).pack(side='left')
        st = self.label(h, '', 9, MUTED)
        st.pack(side='right')
        inner = tk.Frame(f, bg=PANEL)
        inner.pack(fill='x', pady=(8, 0))
        return inner, st

    def build(self):
        top = tk.Frame(self.root, bg=BG, padx=22, pady=18)
        top.pack(fill='x')
        if self.logo:
            tk.Label(top, image=self.logo, bg=BG).pack(side='left', padx=(0, 14))
        t = tk.Frame(top, bg=BG)
        t.pack(side='left', fill='x', expand=True)
        self.label(t, 'Welcome to Capsight Live', 17, TEXT, True).pack(anchor='w')
        self.label(t, 'Live network traffic analysis on this computer.  Version ' + VERSION, 10, MUTED).pack(anchor='w', pady=(2, 0))
        self.banner = tk.Frame(self.root, bg='#eef4ff', padx=16, pady=10)
        self.banner_text = self.label(self.banner, '', 10, TEXT, bg='#eef4ff', wraplength=380)
        self.banner_text.pack(side='left', fill='x', expand=True)
        self.banner_btn = ttk.Button(self.banner, text='Update now', command=self.do_update)
        self.banner_btn.pack(side='right')
        self.body = tk.Frame(self.root, bg=BG, padx=22)
        self.body.pack(fill='both', expand=True)
        self.deps_box, self.deps_st = self.section('1', 'Dependencies')
        self.label(self.deps_box, 'Checking…', 10, MUTED).pack(anchor='w')
        self.svc_box, self.svc_st = self.section('2', 'Background services')
        self.svc = {}
        for k, name in (('capture', 'Capture daemon'), ('stream', 'Streaming service'), ('web', 'Web server')):
            r = tk.Frame(self.svc_box, bg=PANEL)
            r.pack(fill='x', pady=2)
            dot = tk.Label(r, text='●', fg=LINE, bg=PANEL, font=(FONT, 11))
            dot.pack(side='left')
            self.label(r, name, 10, TEXT, True, width=17).pack(side='left', padx=(6, 0))
            txt = self.label(r, 'waiting', 10, MUTED)
            txt.pack(side='left', fill='x', expand=True)
            self.svc[k] = (dot, txt)
        self.cap_btn = ttk.Button(self.svc[('capture')][1].master, text='Stop', width=7, command=self.toggle_capture, state='disabled')
        self.cap_btn.pack(side='right')
        open_box, _ = self.section('3', 'Open Capsight Live')
        self.open_btn = tk.Button(open_box, text='Open Capsight Live in your browser', command=self.open_browser, state='disabled', bg=BLUE, fg='white',
                                  activebackground='#1d4ed8', activeforeground='white', disabledforeground='#c7d2fe', relief='flat', font=(FONT, 11, 'bold'), padx=18, pady=8, cursor='hand2')
        self.open_btn.pack(side='left')
        self.copy_btn = ttk.Button(open_box, text='Copy address', command=self.copy, state='disabled')
        self.copy_btn.pack(side='left', padx=10)
        foot = tk.Frame(self.root, bg=BG, padx=22, pady=12)
        foot.pack(fill='x', side='bottom')
        self.label(foot, 'Closing this window stops capture. Everything stays on this computer.', 9, MUTED).pack(side='left')
        ttk.Button(foot, text='Quit', command=self.quit).pack(side='right')

    # ---------------------------------------------------------------- the start-up chain
    def chain(self):
        a = self.app
        self.post('deps_status', 'checking…')
        checks = a.check_deps(not self.args.no_dep_updates)
        self.post('deps', checks)
        self.post('svc', ('stream', 'starting', AMBER))
        self.post('svc', ('web', 'starting', AMBER))
        try:
            a.start_services()
        except Exception as e:
            self.post('svc', ('web', 'could not start: %s' % e, RED))
            return
        self.post('svc', ('stream', '127.0.0.1:%d · live pcapng stream and snapshots' % a.stream_port, GREEN))
        self.post('svc', ('web', 'http://127.0.0.1:%d' % a.ui_port, GREEN))
        self.post('ready', None)
        self.start_capture()

    def start_capture(self):
        a = self.app
        if not (deps.ready(a.checks) or a.replay):
            self.post('svc', ('capture', 'not started: fix the dependencies above', RED))
            return
        self.post('svc', ('capture', 'starting (you may be asked for your password)…', AMBER))
        err = a.start_capture()
        if err:
            self.post('svc', ('capture', err.splitlines()[-1][:160], RED))
            if capture.OS == 'windows' and not capture.is_admin() and ('admin' in err.lower() or 'denied' in err.lower()):
                self.post('admin', err)
        self.post('capbtn', None)

    def post(self, kind, val):
        self.q.put((kind, val))

    def pump(self):
        try:
            while True:
                kind, v = self.q.get_nowait()
                getattr(self, 'on_' + kind)(v)
        except queue.Empty:
            pass
        self.root.after(100, self.pump)

    def on_deps_status(self, v):
        self.deps_st.config(text=v)

    def on_deps(self, checks):
        for w in self.deps_box.winfo_children():
            w.destroy()
        for c in checks:
            r = tk.Frame(self.deps_box, bg=PANEL)
            r.pack(fill='x', pady=2)
            mark, col = ('✓', GREEN) if c.ok else (('✗', RED) if c.required else ('!', AMBER))
            tk.Label(r, text=mark, fg=col, bg=PANEL, font=(FONT, 11, 'bold'), width=2).pack(side='left', anchor='n')
            col2 = tk.Frame(r, bg=PANEL)
            col2.pack(side='left', fill='x', expand=True)
            self.label(col2, c.label, 10, TEXT, True).pack(anchor='w')
            self.label(col2, c.detail, 9, MUTED, wraplength=360).pack(anchor='w')
            if not c.ok and c.manual and not c.fix:
                self.label(col2, c.manual, 9, TEXT, wraplength=360).pack(anchor='w')
            if not c.ok and c.fix:
                ttk.Button(r, text=c.fix_label, command=lambda c=c: self.fix(c)).pack(side='right', anchor='n')
        bad = [c for c in checks if not c.ok and c.required]
        self.deps_st.config(text='all set' if not bad else '%d to fix' % len(bad), fg=GREEN if not bad else RED)

    def fix(self, c):
        self.deps_st.config(text='working on it…', fg=AMBER)

        def work():
            try:
                c.fix()
                err = None
            except Exception as e:
                err = str(e)
            checks = self.app.check_deps(False)
            self.post('deps', checks)
            if err:
                self.post('error', ('Could not finish: ' + c.fix_label, err))
            elif self.app.engine.state != 'running':
                self.start_capture()
        threading.Thread(target=work, daemon=True).start()

    def on_svc(self, v):
        k, text, col = v
        dot, lbl = self.svc[k]
        dot.config(fg=col)
        lbl.config(text=text, fg=TEXT if col == GREEN else (RED if col == RED else MUTED))

    def on_ready(self, _):
        self.open_btn.config(state='normal')
        self.copy_btn.config(state='normal')
        self.svc_st.config(text='running', fg=GREEN)

    def on_capbtn(self, _):
        self.cap_btn.config(state='normal')

    def on_error(self, v):
        messagebox.showerror(*v, parent=self.root)

    def on_admin(self, err):
        if messagebox.askyesno('Administrator rights needed', 'Npcap on this computer only lets administrators capture.\n\nRestart Capsight Live as administrator?', parent=self.root):
            import ctypes
            exe = sys.executable
            params = ' '.join('"%s"' % x for x in (sys.argv[1:] if getattr(sys, 'frozen', False) else sys.argv))
            ctypes.windll.shell32.ShellExecuteW(None, 'runas', exe, params, None, 1)
            self.quit()

    def tick(self):
        a = self.app
        st = a.engine.status()
        if self.cap_btn['state'] == 'normal':
            self.cap_btn.config(text='Stop' if st['state'] in ('running', 'starting') else 'Start')
        if st['state'] == 'running':
            n = len(st['interfaces'])
            self.on_svc(('capture', '%s on %d interface%s · %s pkt/s · %s packets' % ('Replaying the demo' if a.replay else 'Capturing', n, '' if n == 1 else 's', f"{st['pps']:,.0f}", f"{st['packets']:,}"), GREEN))
        elif st['state'] == 'starting' and a.ui_port:
            self.on_svc(('capture', 'waiting for the first packets…', AMBER))
        elif st['state'] == 'error':
            self.on_svc(('capture', (st['error'] or 'stopped').splitlines()[-1][:160], RED))
        elif st['state'] == 'stopped' and self.cap_btn['state'] == 'normal':
            self.on_svc(('capture', 'stopped', MUTED))
        self.root.after(1000, self.tick)

    def toggle_capture(self):
        if self.app.engine.state in ('running', 'starting'):
            self.app.engine.stop()
        else:
            self.cap_btn.config(state='disabled')
            threading.Thread(target=self.start_capture, daemon=True).start()

    # ---------------------------------------------------------------- browser
    def open_browser(self):
        webbrowser.open(self.app.url())

    def copy(self):
        self.root.clipboard_clear()
        self.root.clipboard_append(self.app.url())
        self.copy_btn.config(text='Copied')
        self.root.after(1500, lambda: self.copy_btn.config(text='Copy address'))

    # ---------------------------------------------------------------- updates
    def check_update(self):
        info = updater.latest()
        self.app.update = info
        if info:
            self.post('update', info)

    def on_update(self, info):
        self.banner_text.config(text=NAME + ' %s is available (you have %s).' % (info['version'], VERSION))
        self.banner.pack(fill='x', padx=22, pady=(0, 10), before=self.body)
        if not updater.can_self_update(info):
            self.banner_btn.config(text='Get it', command=lambda: webbrowser.open(info['url']))
        if messagebox.askyesno('Update available', NAME + ' %s is available. You have %s.\n\nUpdate now? Capsight checks the download against the release\'s SHA-256 checksums and restarts.' % (info['version'], VERSION), parent=self.root):
            self.do_update()

    def do_update(self):
        info = self.app.update
        if not updater.can_self_update(info):
            webbrowser.open(info['url'])
            return
        self.banner_btn.config(state='disabled')

        def work():
            try:
                exe = updater.download_and_install(info, lambda f: self.post('upd_progress', f))
                self.post('upd_done', exe)
            except Exception as e:
                self.post('error', ('Update failed', str(e)))
                self.post('upd_progress', None)
        threading.Thread(target=work, daemon=True).start()

    def on_upd_progress(self, f):
        if f is None:
            self.banner_btn.config(state='normal')
            return
        self.banner_text.config(text='Downloading ' + NAME + ' %s… %d%%' % (self.app.update['version'], f * 100))

    def on_upd_done(self, exe):
        self.app.shutdown()
        updater.restart(exe, sys.argv[1:])
        self.root.destroy()

    def quit(self):
        self.app.shutdown()
        self.root.destroy()


def run(app, args):
    w = Window(app, args)
    w.root.mainloop()
    return 0
