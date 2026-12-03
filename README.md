<p align="center"><img src="vendor/capsight/assets/logo-128.png" alt="" width="96"></p>

<h1 align="center">Capsight Live</h1>

<p align="center">Live network traffic analysis on your own computer, for Windows, Linux and macOS.<br>
Capsight's attack detection, running on every interface as the traffic happens.</p>

## Download

Get the executable for your computer from the [latest release](https://github.com/ZeroVectorLabs/capsight-live/releases/latest):

| OS | x64 | arm64 |
|---|---|---|
| Windows 10/11 | `capsight-live-windows-x64.exe` | `capsight-live-windows-arm64.exe` |
| Linux (glibc 2.35+) | `capsight-live-linux-x64` | `capsight-live-linux-arm64` |
| macOS 12+ | `capsight-live-macos-x64` (Intel) | `capsight-live-macos-arm64` (Apple silicon) |

Each release lists `SHA256SUMS`, and every file has a build-provenance attestation from GitHub Actions:

```bash
sha256sum -c SHA256SUMS --ignore-missing
gh attestation verify capsight-live-linux-x64 --repo ZeroVectorLabs/capsight-live
```

How to start it on each system: [Windows](platforms/windows/README.md) · [Linux](platforms/linux/README.md) · [macOS](platforms/macos/README.md).

## What happens when you start it

1. **Dependencies.** It checks what live capture needs and offers to install or update anything missing, from
   your system's own signed source: tcpdump from your Linux distribution, Apple's built-in tcpdump on macOS,
   and Wireshark's dumpcap and the Npcap driver through winget on Windows. It also checks GitHub for a newer
   Capsight Live and asks before updating.
2. **Background services.**
   - The **capture daemon** records every interface. Only the capture tool gets administrator rights, through
     your system's password prompt.
   - The **streaming service** serves the live stream, snapshots of the last minutes, and status.
   - The **web server** serves the Capsight UI.
   
   Both servers listen on `127.0.0.1` only, on high unregistered ports (52310 and 52311 by default, in the
   49152–65535 range). They check every request's host, and the streaming service needs a new access key
   each run.
3. **A small window** shows the status of each step and an **Open Capsight Live in your browser** button.
   Without a display (a server, an SSH session) the same steps run in the terminal: `--headless`.

## The live page

- **Live counters**: packets, packets per second, throughput and per-interface totals, with a five-minute
  traffic chart.
- **Live detections**: Capsight's engine reads the newest slice of traffic every few seconds. Every detection
  stays listed with when it was first seen, and an **attack-tactics radar** fills in as stages of an attack
  appear.
- **Protocols and busiest hosts** in the analysed window.
- **Save** or **Analyse in full** the last 1, 5 or 15 minutes. Analysing opens all of Capsight's views (attack
  flow, statistics, artifacts, packets, report) on that slice.
- **Pause / Resume**, and **Record to disk**: rotating pcapng files in `~/Capsight/Live`.

Opening a capture file is still there, on the start page.

Other tools can read the same live stream with the access key shown in the app:

```bash
curl -sN "http://127.0.0.1:52311/api/stream?key=KEY" | wireshark -k -i -
curl -s  "http://127.0.0.1:52311/api/window?sec=300&key=KEY" -o last-5-minutes.pcapng
```

## Options

```
capsight-live [--headless] [--open] [--demo] [--record] [--filter "not port 22"]
              [--ui-port N] [--stream-port N] [--yes] [--no-update-check] [--log FILE]
```

`--demo` replays Capsight's sample attack instead of capturing, so you can try it without admin rights.

## How it's built

```
app/capsight_live/   the app: Python standard library only
  main.py            start-up chain, terminal mode, self-test
  deps.py            per-OS dependency checks, installs and updates
  capture.py         capture daemon: tcpdump / dumpcap, rolling window, recording
  pcapio.py          streaming pcap/pcapng reader, PKTAP unwrapping, pcapng writer
  services.py        streaming service and web server
  gui.py             the window (Tk)
  updater.py         release check and verified self-update
web/live.js, live.css  the live page, layered on Capsight's UI
vendor/capsight/     Capsight (git submodule, pinned to a commit): UI and detection engine
platforms/<os>/      per-OS build settings (platform.json) and notes; requirements-build.txt (hash-pinned)
tools/               build_ui.py, build_app.py, check_versions.py, pin_build_deps.py
tests/               unit tests and the pipeline self-test
```

Every pull request builds all six executables on GitHub-hosted Windows, Linux and macOS runners and runs each
one's self-test. On Linux and macOS the test also captures real traffic with tcpdump. See
[CONTRIBUTING.md](CONTRIBUTING.md); the repository's working rules are in [CLAUDE.md](CLAUDE.md).

## License

MIT. Capsight Live includes [Capsight](https://github.com/ZeroVectorLabs/capsight) (MIT).
