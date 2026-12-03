# Changelog

## 1.0.0 (2026-12-03)

First release: Capsight's analysis, live on your own computer.

- One executable per OS and architecture: Windows, Linux and macOS, each for x64 and arm64.
- Start-up chain: checks dependencies and installs or updates them from each OS's own signed source; starts
  the capture daemon (every interface), the streaming service and the web server on high unregistered ports,
  local only, with a per-run access key; then a small window with an **Open Capsight Live in your browser**
  button.
- Live page first: packets, rate and throughput, per-interface counters, a 5-minute traffic chart, live
  detections from Capsight's engine with first-seen times, an attack-tactics radar, protocols and busiest
  hosts; save or fully analyse the last 1, 5 or 15 minutes. Opening a capture file stays on the start page.
- Streaming service: live pcapng at `/api/stream` (works with `curl … | wireshark -k -i -`), rolling-window
  snapshots at `/api/window`, status and capture control; optional rotating recording to `~/Capsight/Live`.
- Checks GitHub for a newer release at every start and asks before updating; the download must match the
  release's SHA-256 checksums.
