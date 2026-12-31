# OpenCode Infinite plugin

The OpenCode Infinite recovery engine as an installable OpenCode plugin. When a free-tier model
answers `provider.free-limit`, the plugin changes the exit IP, checks the new route and retries the
same request inside the running session — in normal OpenCode, for the CLI/TUI, the server and
OpenCode Desktop. No patched fork.

> **UnliGO hardened fork.** This repository is a hardened fork of
> [opencode-infinite](https://gitlab.com/jekooo/opencode-infinite). It keeps the built-in WARP
> tunnel as the primary route, uses Psiphon as the automatic fallback when WARP is rate-limited,
> and disables Tor, Lantern, Auto JB and DeepAI. Prebuilt binaries are not committed; stage or
> build them with `plugin/install.ps1`.

Rotates through the built-in WARP tunnel, Tor or public proxies, and exposes
`/infinite status | start | stop | new-ip | auto | warp | tor | proxy | direct | forget`.

## Install

Windows x64, Linux and macOS (see the platform matrix in [`plugin/README.md`](plugin/README.md#platform-support)).
On Linux/macOS the release zip carries no prebuilt Unix sidecar yet, so `install.sh`
builds it with cargo:

```sh
sh plugin/install.sh --run
```

Windows x64, no Rust toolchain needed:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -Command "iwr https://gitlab.com/jekooo/opencode-infinite/-/raw/main/plugin/install-release.ps1 -UseBasicParsing -OutFile $env:TEMP\install-oc-infinite-plugin.ps1; & $env:TEMP\install-oc-infinite-plugin.ps1 -Run"
```

From a clone of this repo:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\plugin\install-release.ps1 -Run
```

Full documentation — modes, commands, Desktop GUI, settings, known limits: [`plugin/README.md`](plugin/README.md).
Latest release: [plugin-v0.8.0](https://gitlab.com/jekooo/opencode-infinite/-/releases/plugin-v0.8.0).

## Layout

| Path | What it is |
|---|---|
| `plugin/` | the plugin package: server/TUI/Desktop halves (`src/`, `gui/`), Rust sidecar with the vendored engine (`sidecar/`), installers, tests |
| `agents/` | `AGENTS.md` presets the plugin installer ships |
| `plugin-update.json`, `plugin-update.json.sig` | the signed auto-update manifest the plugin checks from `main` |

## Desktop app (frozen)

The Rune and Electron desktop apps are frozen on the [`desktop`](https://gitlab.com/jekooo/opencode-infinite/-/tree/desktop)
branch (last desktop release: v2.67.0). `main` carries the plugin only; new work goes there.

## License

GPL-3.0-only.
