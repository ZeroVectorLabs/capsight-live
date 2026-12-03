# Capsight Live on Linux

| | |
|---|---|
| Executables | `capsight-live-linux-x64`, `capsight-live-linux-arm64` |
| Built on | Ubuntu 22.04 (glibc 2.35): runs on Ubuntu 22.04+, Debian 12+, Fedora 36+, RHEL 9+ and similar |
| Capture tool | `tcpdump -i any` from your distribution |
| Window | Tk; without a display (server, SSH) the app runs in the terminal |

## Run

```bash
chmod +x capsight-live-linux-x64
./capsight-live-linux-x64            # window; asks for your password (pkexec) when capture starts
sudo ./capsight-live-linux-x64       # or run it as root: no password prompts
./capsight-live-linux-x64 --headless --open   # no window
```

## Dependencies the app checks and installs

- **tcpdump**: installed or updated on request with your package manager (`apt-get`, `dnf`, `yum`,
  `zypper`, `pacman` or `apk`). Packages are signed by your distribution and checked by the package manager.
  Elevation is through `sudo` or the desktop's `pkexec` dialog.
- **Capture permission**: root, or tcpdump with `cap_net_raw`. Otherwise only tcpdump is started elevated
  (pkexec or sudo); the app and its web server keep your normal rights. To capture without a password every
  time: `sudo setcap cap_net_raw,cap_net_admin=eip $(readlink -f $(which tcpdump))`.

`-i any` captures every interface (Linux "cooked" SLL2 frames); the app names each packet's real interface.
