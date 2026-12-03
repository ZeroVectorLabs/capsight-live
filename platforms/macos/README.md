# Capsight Live on macOS

| | |
|---|---|
| Executables | `capsight-live-macos-arm64` (Apple silicon), `capsight-live-macos-x64` (Intel) |
| Requires | macOS 12 or newer |
| Capture tool | Apple's built-in `/usr/sbin/tcpdump -i pktap,all` |
| Window | Tk |

## Run

The executable is ad-hoc signed but not notarised, so clear the download quarantine once:

```bash
chmod +x capsight-live-macos-arm64
xattr -d com.apple.quarantine capsight-live-macos-arm64
./capsight-live-macos-arm64          # window; macOS asks for your administrator password when capture starts
sudo ./capsight-live-macos-arm64 --headless --open    # or from Terminal as root
```

## Dependencies the app checks

- **tcpdump**: part of macOS, signed by Apple and updated with macOS. Nothing to install.
- **Capture permission**: root or read access to `/dev/bpf*` (for example Wireshark's ChmodBPF). Otherwise
  macOS shows its password dialog and only tcpdump runs as root, writing into a private pipe the app reads.

`pktap,all` captures every interface, loopback and VPN tunnels included. The app unwraps Apple's PKTAP header
into each packet's real interface and link type, so Capsight sees ordinary Ethernet, loopback and tunnel frames.
