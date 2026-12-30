# OpenCode Infinite plugin

The full OpenCode Infinite engine, UI and feature set as an installable OpenCode plugin for the
CLI/TUI, the server and OpenCode Desktop. No patched fork: install the plugin and OpenCode keeps
its own UI plus every Infinite surface.

```text
infinite-sidecar.exe (Rust, plugin/sidecar)
  built from the vendored infinite-core + infinite-tokens engine
  control API 127.0.0.1:18130   <- plugin server, TUI and Desktop GUI
  gate proxy  127.0.0.1:18120   <- HTTP_PROXY / HTTPS_PROXY / ALL_PROXY

server half (src/index.ts)
  retry hook: provider.free-limit -> rotate (when auto is on) -> same request retries
  events: session.step.failed / session.execution.failed rotate early and auto-resume
          (synthetic "continue" marker, no visible user bubble)
  /infinite command for modes, IP, diagnostics and Auto JB

TUI half (src/tui.tsx)
  footer status, right-sidebar Infinite panel (mode/exit/proxy/auto-rotate/burned/tokens),
  composer pill, status dialog, tokens dialog, settings menu, mode picker, commands and /infinite

Desktop GUI half (gui/plugin.toml + gui/init.js, CommonJS Psychoscript)
  bottom bar, status dialog/panel, token readout + usage dashboard dialog, composer pill, titlebar item,
  settings dialog (Basic, Advanced, Personalization, Providers, AGENTS.md), commands,
  Win+H voice dictation
```

## Install

### Platform support

| Surface | Windows | Linux | macOS |
|---|---|---|---|
| Server / TUI (CLI) | tested live | tested live (CI + install smoke) | not tested live (no runner yet; CI job prepared) |
| OpenCode Desktop GUI | tested live | updater via `/bin/sh` through the host Process service; panel untested live | same as Linux |
| Sidecar (Rust) | prebuilt `.exe` in the release zip | `cargo build --release --locked`, or CI artifact | `cargo build` (unverified live) |
| Installer | `install.ps1` / `install-release.ps1` | `install.sh` / `install-release.sh` | same scripts |
| Updater | fixed PowerShell job | fixed POSIX `sh` job (same signed manifest + SHA-256 check) | same shell job |
| Dictation (Win+H) | yes | no (Windows-only by design) | no |
| Psiphon helper | staged (pinned, verified) | not staged: pinned helper is Windows-only, mode reports it missing | same |
| DeepAI native addon | prebuilt `.node` ships in the zip | prebuilt is Windows-only; JS fallback shape is used | same |

Unix install layout (one convention): `${XDG_DATA_HOME:-~/.local/share}/opencode-infinite-plugin`;
state stays at `~/.config/opencode-infinite-plugin` (XDG), matching the sidecar. Windows is
unchanged: `%LOCALAPPDATA%\Programs\opencode-infinite-plugin`, state in `%APPDATA%`.

### From a release (Windows x64, no Rust toolchain needed)

The release archive `opencode-infinite-plugin-<version>.zip` ships the plugin sources, the
prebuilt `infinite-sidecar.exe`, the DeepAI native addon, and the helper binaries (`tor.exe`,
`psiphon-tunnel-core.exe`). The bootstrap installer resolves the
latest `plugin-v*` release, checks the archive's SHA-256 against `SHA256SUMS` at the release tag,
extracts to `%LOCALAPPDATA%\Programs\opencode-infinite-plugin` and runs
`plugin\install.ps1 -SkipBuild`:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -Command "iwr https://gitlab.com/jekooo/opencode-infinite/-/raw/main/plugin/install-release.ps1 -UseBasicParsing -OutFile $env:TEMP\install-oc-infinite-plugin.ps1; & $env:TEMP\install-oc-infinite-plugin.ps1 -Run"
```

Or download `opencode-infinite-plugin-<version>.zip` from the
[plugin v0.8.0 release](https://gitlab.com/jekooo/opencode-infinite/-/releases/plugin-v0.8.0),
extract it and run:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\plugin\install.ps1 -Run
```

### Linux / macOS

The release zip is packaged on Windows and carries no Unix sidecar yet, so the Unix
bootstrap extracts it to `${XDG_DATA_HOME:-~/.local/share}/opencode-infinite-plugin`,
verifies the SHA-256 against `SHA256SUMS` at the tag, and then builds the sidecar with
cargo (`plugin/install.sh`); without cargo it stops with a clear error. From a clone:

```sh
sh plugin/install.sh --run        # add --smoke to check the sidecar control API first
curl -fsSL https://gitlab.com/jekooo/opencode-infinite/-/raw/main/plugin/install-release.sh -o /tmp/oc-infinite-install.sh && sh /tmp/oc-infinite-install.sh --run
```

The prebuilt sidecar is already newer than the shipped sources, so `install.ps1` skips the Cargo
build (pass `-SkipBuild` to force it). Both scripts keep the bundled `tor.exe`,
`psiphon-tunnel-core.exe` and the Auto JB `agents\*.md` presets beside the
sidecar; when a helper is missing (source installs), Tor is copied from an installed
OpenCode Rune or downloaded checksum-verified, and Psiphon is downloaded from its pinned release.
The WARP tunnel is built into the sidecar; no external WARP binary is needed.
The scripts add the plugin folder to
`%USERPROFILE%\.config\opencode\opencode.json` without touching other settings, and with `-Run`
start `opencode`.

Options:

- `-Smoke` checks the sidecar control API before launching.
- `-SkipBuild` uses an existing `plugin\sidecar\bin\infinite-sidecar.exe`.
- `-SkipRegister` only builds and stages the binaries.

`install-release.ps1` also accepts `-Version <x.y.z>` and `-InstallDir <path>`; the default install
folder is `%LOCALAPPDATA%\Programs\opencode-infinite-plugin`.

### Updates

The settings sidebar shows the installed plugin version under the navigation groups. When a newer
release is announced by the signed `plugin-update.json` manifest on `main`, an **Update available**
control appears to its right. The manifest is verified against the RSA-3072 public key compiled into
`gui/update.js`; a missing or invalid signature hides the control. Clicking it opens a **Plugin
update** dialog with the release notes from the GitLab releases API; its Install button starts a
fixed updater job — PowerShell on Windows, POSIX `sh` on Linux/macOS — that downloads the archive
from the pinned GitLab package URL, verifies its SHA-256 against the signed manifest, stages the
release in `versions\<version>` under the install folder (`%LOCALAPPDATA%\Programs\opencode-infinite-plugin`
on Windows, `${XDG_DATA_HOME:-~/.local/share}/opencode-infinite-plugin` on Unix), and runs the bundled
installer (`install.ps1 -SkipBuild` / `install.sh [--skip-build]`) to switch the `opencode.json`
registration. Restart OpenCode when the job finishes to load the new version. The private signing
key is maintained offline and is not part of this repository; see `scripts/sign-update.mjs` and
[docs/build.md](../docs/build.md#plugin-release).

The TUI/CLI half offers the same flow without Desktop: at startup and every 6 hours it checks the
same signed manifest in the background (silently, off the 4 s status poll), and the right-sidebar
Infinite panel shows `update <version> available — /infinite update` only when a newer verified
release exists. `/infinite update` (or the **Infinite: check for updates** palette command) reports
"up to date" when there is nothing new, or opens a dialog with the GitLab release notes and an
Install action that launches the same fixed PowerShell job (download → SHA-256 vs signed manifest →
stage in `versions\<version>` → `install.ps1 -SkipBuild`). Verification lives in `src/update.ts`
(node:crypto, same embedded RSA-3072 key and URLs as `gui/update.js`; keep the two in sync).
Restart OpenCode after installing, exactly as with Desktop.

> **Upgrading from ≤ 0.8.0 after a signing-key rotation:** those builds verify manifests against the
> previous key, so the in-app updater will never offer a manifest signed with the new key (it just
> stays silent — "up to date" — which is the safe failure). Update manually **once** with
> `install-release.ps1` (Windows) or `install-release.sh` (Linux/macOS); from that release on, signed
> in-app updates work again.

### From a clone of this repository (builds the sidecar with Cargo)

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\plugin\install.ps1 -Run
```

The script builds `plugin\sidecar` with Cargo (`cargo build --release --locked`) and stages it as
`plugin\sidecar\bin\infinite-sidecar.exe` before the shared staging and registration steps above.

The config backup is written once as `opencode.json.bak-opencode-infinite`.

## Modes

- `AUTO`: first working route across WARP, public proxies, Tor and the other configured routes;
  moving on when a route runs out of clean exits. Default on a fresh state.
- `WARP`: Cloudflare WARP tunnel built into OpenCode.
- `TOR`: private Tor daemon on loopback (`SocksPort 19050`, `ControlPort 19051`).
- `PROXY`: your proxy list, or the public list when empty; optional Change-IP URL.
- `SOCKS`: your SOCKS5 servers through a local bridge.
- `MULLVAD`, `WINDSCRIBE`: installed app server switchers.
- `PSIPHON`, `LANTERN`, `URNETWORK`: bundled route adapters.
- `NONE`: direct connection, no proxy.

## `/infinite` commands

| Command | Effect |
|---|---|
| `/infinite` or `/infinite status` | mode, route, exit IP, proxy, options, gate/control ports |
| `/infinite new-ip` | rotate the current route to a fresh exit IP |
| `/infinite check` | probe the live exit IP |
| `/infinite on` / `auto` | switch to AUTO |
| `/infinite off` / `direct` / `none` | switch to NONE |
| `/infinite warp` / `tor` / `proxy` / `socks` | switch to that mode |
| `/infinite mullvad` / `windscribe` / `psiphon` / `lantern` / `urnetwork` | switch to that mode |
| `/infinite forget` | forget used exit IPs |
| `/infinite diagnostics` | print the engine log |
| `/infinite agents [on\|off]` | Auto JB status or toggle |
| `/infinite tokens` | token totals per IP, limit events, recovery times and exit health (dialog) |
| `/infinite dictate` | voice typing (Win+H), Windows only |
| `/infinite settings` | settings menu: mode and option toggles (no proxy-list or AGENTS.md editors in the TUI) |
| `/infinite update` | check the signed manifest; offer Install when a newer verified release exists (restart OpenCode afterwards) |
| `/infinite dashboard` | dashboard summary of tokens, limit timeline and per-exit success rates |
| `/infinite export` | JSON export of token totals, connection history, limit events and exit stats |

## Desktop settings dialog

The Infinite settings open in their own modal dialog (`Settings` button, composer pill, titlebar
commands, `/infinite-settings`), not in OpenCode's Settings page. All fork tabs live there:

- **Basic**: Advanced mode (show every connection mode), Auto-rotate, Exit country, Reinforced
  WARP, Auto-rotate attempts 15-50, Rotate until it works, Goal auto-resume, Recent connection
  changes, Restore defaults, Status detail, Voice dictation.
- **Advanced**: Reinforced WARP, Fail closed, chain proxies via WARP, proxy list, Change-IP URL,
  SOCKS5 servers, forget used exits, VPN locations.
- **Personalization**: look settings persisted through the plugin Store (colors, fonts, zoom,
  sounds, window opacity/size, background path/opacity/blur/fit, rainbow target, export/import).
  Host-owned fields are also written to OpenCode Rune's `infinite-look.json` through the sidecar
  `/look` endpoint. Stock Rune 2.67.0 reads that file at launch only: close and reopen Rune to
  apply a change made here (Rune's own Personalization dialog applies its own edits immediately).
- **Providers**: DeepAI key + login, OmniRoute URL/key, ensure, refresh, status.
- **AGENTS.md**: Auto JB on/off, bundled and saved presets, instruction editor, save/reset/preset
  save/delete.

## Wallpaper on Desktop and in Kitty

In **Settings -> Infinite -> Personalize -> Wallpaper · Desktop**, choose a local PNG or JPEG
file (up to 11 MiB) with **Choose image…**. The native file picker saves the path to the shared
look file (`%APPDATA%\rune-opencode\infinite\infinite-look.json`, stable channel
`%APPDATA%\rune-opencode.stable\infinite\infinite-look.json`) and turns the Desktop overlay on at
20%. Drag the opacity slider (0-60%) to change the overlay strength, **Cover**/**Fit** to
change how the desktop overlay scales, and **Clear** to remove the image and hide the overlay.
The settings preview always shows the whole image, and choosing a new image starts the overlay
on **Fit**. The overlay is painted
above the interface via the `window.overlay` slot, so it works on top of any host theme; keep the
opacity low so the interface stays readable. The sidecar must support
`GET /look/wallpaper-data`.

The plugin also writes the host-owned look fields, so OpenCode Rune's own wallpaper still reads
them at launch. If Rune's Personalization tab edits the same fields, the last writer wins; pick
one place to manage the wallpaper. Official `ai.opencode.desktop` builds expose the same overlay
slot, so the plugin preview works there without a host wallpaper renderer.

From the plugin directory with Node 18+, run `node src/wallpaper.mjs check` to resolve the shared
PNG path, or `node src/wallpaper.mjs kitty --shared` to open OpenCode in a new Kitty window (the
Kitty launcher requires a PNG path). You can substitute an absolute PNG path for `--shared`. This
requires `kitty` and `opencode` on `PATH`; use a transparent TUI theme so the terminal background
is visible. Closing the window discards the terminal overrides and no terminal config files are
edited.

## Sidecar control API (127.0.0.1:18130)

Every request needs `Authorization: Bearer <token>`. The sidecar creates `control.token` (32 random
bytes as 64 lowercase hex characters) in its state directory on first start. The server plugin reads
the file and hands the token to the Desktop GUI over the `opencode.infinite` RPC (`control`), because
a Psychoscript GUI half has no filesystem access; the TUI and `install.ps1 -Smoke` read the file.
The same RPC's `usage` method returns the last 30 days of requests and tokens (stacked by model)
aggregated read-only from local `opencode.db` history for the Desktop Usage dialog.

| Method | Path | Purpose |
|---|---|---|
| GET | `/status` | mode, active route, exit IP, proxy, rotating/recovering, burned count, options |
| GET/POST | `/options` | read or replace the full saved option set (POST merges omitted keys to defaults) |
| GET | `/env` | service env (proxy vars + Auto JB config content) |
| GET | `/tokens` | token stats (`allTime`, `ipTokens`, `ip`, `ipCount`), open limit events, recovery timings and per-exit success rates; totals reconcile from `opencode.db` every 15 s |
| GET | `/dashboard` | dashboard summary: token totals, limit events timeline, recovery timings and per-exit success rates |
| GET | `/export` | JSON export of token totals, last 100 connection changes, limit events and per-exit stats |
| GET | `/history` | last 100 connection changes |
| POST | `/defaults` | restore default options |
| POST | `/rotate`, `/new-ip` | find and apply a fresh exit IP |
| POST | `/mode?mode=...` | switch mode (AUTO calls auto-connect) |
| POST | `/clear-burned` | forget used exit IPs |
| POST | `/check-ip` | live exit IP check |
| GET | `/diagnostics` | engine log + route tails |
| POST | `/prepare`, `/cancel` | boot tunnel start, cancel running rotation |
| POST | `/auto-route?on=1\|0`, `/auto-connect` | Auto routing controls |
| POST | `/force-unlock`, GET `/lock-holder` | rotation lock controls |
| GET/POST | `/providers*` | provider status, ensure, save, DeepAI login |
| GET/POST | `/agents-md*` | Auto JB state, content, presets, enabled toggle |
| GET/POST | `/look` | read or merge/update OpenCode Rune's host `infinite-look.json` (clamped, unknown keys preserved) |
| POST | `/stop` | stop helper processes and the sidecar |

## State and logs

`%APPDATA%\opencode-infinite-plugin\` on Windows (`~/.config/opencode-infinite-plugin/`
elsewhere, `INFINITE_STATE_DIR` overrides all three paths for tests):

- `infinite.json`: options and spent exits
- `infinite-tokens.json`: token totals reconciled from `opencode.db`
- `infinite-history.json`: last 10 connection changes
- `state.json`, `warp.*`, `tor/`: route state, WARP profile/config/log, Tor config/data

## Build manually

```powershell
cd plugin\sidecar
cargo build --release --locked
copy target\release\infinite-sidecar.exe bin\
```

Environment overrides: `INFINITE_SIDECAR` (binary path), `INFINITE_STATE_DIR` (isolated state),
`INFINITE_TOR`.

## Runtime refresh

The sidecar runs inside the host process, so the plugin re-syncs `/env` before each prompt, after
mode, rotation and Auto JB commands, and on the 10 s watchdog; unload or sidecar loss restores the
original process values. The host reads `OPENCODE_CONFIG_CONTENT` only at server start, so Auto JB
instructions are also carried into model requests through the session `context` hook, and skipped
when the host instruction loader already includes the same file.

## Known limits of the plugin API

- Desktop exposes `window.overlay` but no native wallpaper layer. Video and blur require the fork.
  The plugin's overlay is limited to PNG/JPEG images up to 11 MiB at 0-60% opacity.
- `Theme` is read-only and there is no global zoom or host-window opacity setter: theme choice,
  zoom percent and native window opacity are stored/summarized rather than applied host-wide.
- Token totals come from `opencode.db`; the per-IP bucket needs the fork host's SSE usage stream,
  which the plugin API does not expose, so `ipTokens` stays empty in the plugin build.
- Auto-resume of paused `/goal` chats is owned by the fork engine; the plugin's auto-resume runs
  on `session.execution.failed` after a successful rotation (when Auto-rotate is on). A synthetic
  `continue` (`ctx.session.synthetic`, `metadata.autoResume = true`) wakes the session without an
  extra user bubble. Rotation always skips the new-IP probe (about 3 to 4 s instead of about 7 s);
  if the new IP is already limited the next failure rotates again, and the retry hook still retries
  the same request immediately when the host invokes it. Trailing `continue` turns that failed
  without returning content are reverted back to the first barren `continue` before the next resume;
  a `continue` that produced output is never reverted. The engine waits for the session to go idle
  and retries `revert/stage` on HTTP 409 so cleanup is not skipped while the session is active.
- Win+H dictation is triggered through `Process.RunAsync` (`keybd_event`), so it needs Windows.

## License

GPL-3.0-only, matching the engine it bundles.
