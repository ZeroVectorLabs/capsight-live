# Contributing

Read [CLAUDE.md](CLAUDE.md) first: its rules apply to every change, by people and by tools alike. In short,
every change goes to Windows, Linux and macOS together, with one version, and only verified dependencies.

## Develop

```bash
git clone --recurse-submodules https://github.com/ZeroVectorLabs/capsight-live
cd capsight-live
python3 tools/build_ui.py                      # web UI: Capsight (submodule) + web/live.js
python3 -m unittest discover -s tests          # unit and pipeline tests
cd app && sudo python3 -m capsight_live        # run from source (sudo or a capture capability needed to capture)
python3 -m capsight_live --demo                # replay the sample attack, no privileges needed
```

## Build an executable

```bash
python3 -m venv .venv && .venv/bin/pip install --require-hashes -r platforms/requirements-build.txt
.venv/bin/python tools/build_ui.py && .venv/bin/python tools/build_app.py   # -> dist/capsight-live-<os>-<arch>
./dist/capsight-live-<os>-<arch> --self-test
```

CI builds all six targets on GitHub-hosted Windows, Linux and macOS machines (x64 and arm64) and runs the
self-test on each; on Linux and macOS it also captures real traffic with tcpdump.

## Release

1. Bump the version in `app/capsight_live/version.py` and all three `platforms/*/platform.json`, and add a
   `CHANGELOG.md` entry (`python3 tools/check_versions.py` must pass).
2. Merge to `main`. When `main` carries a version with no release yet, the workflow builds every target, tags `vX.Y.Z`, publishes them with
   `SHA256SUMS` and build-provenance attestations, and every running copy offers the update at its next start.

## Update Capsight's UI

The UI is the `vendor/capsight` submodule. Move it to a newer Capsight commit, rebuild and test:

```bash
git -C vendor/capsight fetch origin && git -C vendor/capsight checkout <commit>
python3 tools/build_ui.py && python3 -m unittest discover -s tests
```
