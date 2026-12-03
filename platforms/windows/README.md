# Capsight Live on Windows

| | |
|---|---|
| Executables | `capsight-live-windows-x64.exe`, `capsight-live-windows-arm64.exe` |
| Requires | Windows 10 (1809+) or 11, with winget for one-click installs |
| Capture tool | Wireshark's `dumpcap` on the Npcap driver, one `-i` per interface |
| Window | Tk (windowed app; headless output goes to `--log` or `%APPDATA%\Capsight Live\capsight-live.log`) |

## Run

Double-click `capsight-live-windows-x64.exe`. The executable is not code-signed yet, so SmartScreen may ask:
**More info → Run anyway**.

## Dependencies the app checks and installs

- **Wireshark (for dumpcap)**: installed or updated on request with
  `winget install --id WiresharkFoundation.Wireshark -e`. winget checks the installer against the SHA-256 in
  its reviewed manifest; the installer is Authenticode-signed by the Wireshark Foundation.
- **Npcap**: the capture driver, installed on request with `winget install --id Insecure.Npcap -e`. Its
  installer opens and asks a few questions; Npcap's free licence doesn't allow bundling or a silent install.
- **Rights**: none with a default Npcap install. If Npcap was installed for administrators only, the app offers
  to restart as administrator.

Bluetooth, USB and other extcap pseudo-interfaces are skipped; every network adapter and the Npcap loopback
adapter are captured.
