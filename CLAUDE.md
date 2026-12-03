# Working rules for this repository

These are the owner's standing instructions. Follow them on every change.

1. **Every change ships to all three operating systems.** Windows, Linux and macOS each have a folder in
   `platforms/` (`platform.json` + `README.md`). A change to the app, its dependencies, its capture command or
   its behaviour must be applied and documented for all three, and work on every architecture listed in their
   `platform.json` (x64 and arm64). One version for everything: `app/capsight_live/version.py`, each
   `platforms/<os>/platform.json` and the newest `CHANGELOG.md` entry move together
   (`python3 tools/check_versions.py` enforces it in CI).
2. **Only verified dependencies and packages.**
   - The executables use the Python standard library only. Do not add runtime Python packages.
   - Build tools are pinned with SHA-256 hashes for every wheel (`platforms/requirements-build.txt`,
     installed with `pip install --require-hashes`; regenerate with `tools/pin_build_deps.py`).
   - GitHub Actions are pinned to full commit SHAs, with the version in a comment.
   - Capture tools come from each OS's own signed source: tcpdump from the Linux distribution's package
     manager, Apple's built-in tcpdump on macOS, Wireshark's dumpcap and Npcap through winget on Windows.
   - Capsight's web UI comes from the `vendor/capsight` submodule, pinned to a commit.
   - Releases publish `SHA256SUMS` and a build-provenance attestation; the updater refuses anything that
     doesn't match the checksum.
3. **Live traffic first.** The app's main job is the live view; analysing a capture file stays available as an
   option.
4. **The start-up chain stays in this order**: check and install/update dependencies → start the background
   services (capture daemon, streaming service, web server on a high unregistered port, 49152–65535, local
   only) → the small window (welcome, service status, button that opens the browser at the UI port).
5. CI must build and self-test every target in `platforms/*/platform.json` before a change merges.
