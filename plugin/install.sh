#!/bin/sh
# Installs the OpenCode Infinite plugin from this folder (Linux/macOS):
#
#   1. builds the Rust sidecar into plugin/sidecar/bin (uses cargo), unless
#      --skip-build is given and a prebuilt infinite-sidecar is already staged,
#   2. stages wireproxy (per-OS/arch, verified) and tor (system, Rune bundle or
#      the Tor Project expert bundle, verified) beside it; psiphon is skipped
#      with a warning on Unix (the pinned helper is Windows-only),
#   3. copies the agents/ presets next to the sidecar,
#   4. registers this plugin folder in opencode.json without touching any
#      other setting (backup: opencode.json.bak-<timestamp>),
#   5. with --smoke, checks the local sidecar control API; with --run, starts
#      opencode afterwards.
#
# Usage:
#   sh plugin/install.sh [--run] [--smoke] [--skip-build] [--skip-register]
#
# Unix install layout (one convention, also used by install-release.sh and the
# shell updater): ${XDG_DATA_HOME:-~/.local/share}/opencode-infinite-plugin.
set -eu

plugin_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
sidecar_dir="$plugin_dir/sidecar"
bin_dir="$sidecar_dir/bin"

run=0
smoke=0
skip_build=0
skip_register=0
for arg in "$@"; do
    case "$arg" in
        --run) run=1 ;;
        --smoke) smoke=1 ;;
        --skip-build) skip_build=1 ;;
        --skip-register) skip_register=1 ;;
        *) echo "unknown argument: $arg" >&2; exit 2 ;;
    esac
done

os=$(uname -s)
arch_raw=$(uname -m)
case "$os" in
    Linux) ;;
    Darwin) ;;
    *) echo "install.sh supports Linux and macOS only (got: $os); use install.ps1 on Windows" >&2; exit 1 ;;
esac
case "$arch_raw" in
    x86_64|amd64) arch=x64 ;;
    arm64|aarch64) arch=arm64 ;;
    *) echo "unsupported architecture: $arch_raw" >&2; exit 1 ;;
esac

mkdir -p "$bin_dir"

step() { printf '==> %s\n' "$1"; }
warn() { printf 'WARNING: %s\n' "$1" >&2; }

first_existing() {
    for candidate in "$@"; do
        if [ -n "$candidate" ] && [ -f "$candidate" ]; then
            printf '%s\n' "$candidate"
            return 0
        fi
    done
    return 1
}

sha256_of() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | cut -d' ' -f1
    else
        shasum -a 256 "$1" | cut -d' ' -f1
    fi
}

download() {
    # download <url> <dest>
    curl -fsSL --retry 3 -o "$2" "$1"
}

tmpdir_work=$(mktemp -d "${TMPDIR:-/tmp}/oc-infinite-install-XXXXXX")
trap 'rm -rf "$tmpdir_work"' EXIT

# --- wireproxy -------------------------------------------------------------
# The engine looks for these names (warp.rs warp_tunnel_path), so the staged
# file must carry exactly this name: wireproxy-linux-<arch> / -darwin-<arch>.
install_wireproxy() {
    if [ "$os" = "Linux" ]; then
        target="$bin_dir/wireproxy-linux-$arch"
        gh_arch="$arch"
        [ "$arch" = "x64" ] && gh_arch=amd64
        asset="wireproxy_linux_${gh_arch}.tar.gz"
        want="370e00bd2167960d1ecd1c3c1439715bbaa94a0a110a2040468670c9af6021b6"
        [ "$arch" = "x64" ] && want="e88c1d090740373fc606c1bafd81d9a5eadc642cce5667616e20e9d7a444f51c"
    else
        target="$bin_dir/wireproxy-darwin-$arch"
        gh_arch="$arch"
        [ "$arch" = "x64" ] && gh_arch=amd64
        asset="wireproxy_darwin_${gh_arch}.tar.gz"
        [ "$arch" = "arm64" ] && want="28d34342c48c309b628d9c06ab4efc05b82fba49821f360605c02139c02547a5"
        [ "$arch" = "x64" ] && want="5d89742a0f381d9508d3ad828a0d300dceee24fa49015427eaff42a23f7a50bd"
    fi
    if [ -x "$target" ]; then return 0; fi

    found=$(first_existing \
        "$(command -v wireproxy 2>/dev/null || true)" \
        "$HOME/.local/share/rune-opencode-portable" \
        "$HOME/Library/Application Support/OpenCode Rune/resources/bin/wireproxy" \
        "$HOME/.local/share/OpenCode Rune/resources/bin/wireproxy" \
        "/Applications/OpenCode Rune.app/Contents/Resources/bin/wireproxy" || true)
    if [ -n "$found" ]; then
        step "Staging wireproxy from $found"
        cp "$found" "$target"
        chmod +x "$target"
        return 0
    fi

    step "Downloading wireproxy 1.1.3 (verified)"
    url="https://github.com/windtf/wireproxy/releases/download/v1.1.3/$asset"
    archive="$tmpdir_work/$asset"
    download "$url" "$archive"
    have=$(sha256_of "$archive")
    if [ "$have" != "$want" ]; then
        echo "wireproxy archive checksum mismatch: $have (want $want)" >&2
        exit 1
    fi
    tar -xzf "$archive" -C "$bin_dir" wireproxy
    mv "$bin_dir/wireproxy" "$target"
    chmod +x "$target"
}

# --- tor -------------------------------------------------------------------
install_tor() {
    target="$bin_dir/tor"
    if [ -x "$target" ]; then return 0; fi

    found=$(first_existing \
        "$(command -v tor 2>/dev/null || true)" \
        "$HOME/.local/share/rune-opencode-portable/resources/tor/Tor/tor" \
        "$HOME/.local/share/rune-opencode-portable" \
        "$HOME/Library/Application Support/OpenCode Rune/resources/tor/Tor/tor" \
        "/Applications/OpenCode Rune.app/Contents/Resources/tor/Tor/tor" || true)
    if [ -n "$found" ]; then
        step "Staging Tor from $found"
        cp "$found" "$target"
        chmod +x "$target"
        return 0
    fi

    # Tor Project expert bundles: macOS/Apple Silicon has no published bundle
    # under torballs for aarch64 in every release; fall through with a clear
    # message instead of guessing an asset name.
    case "$os-$arch" in
        Linux-x64) bundle_arch=x86_64 ;;
        Linux-arm64) bundle_arch=aarch64 ;;
        Darwin-x64) bundle_arch=x86_64 ;;
        Darwin-arm64)
            step "No Tor expert bundle for macOS arm64; install Tor from your package manager (brew install tor) and re-run"
            warn "tor not staged; the Tor mode needs a tor binary on PATH or in sidecar/bin"
            return 0
            ;;
        *) warn "no Tor expert bundle mapping for $os-$arch; skipping Tor staging"; return 0 ;;
    esac
    case "$os" in
        Linux) os_tag=linux ;;
        Darwin) os_tag=macos ;;
    esac

    step 'Downloading the latest Tor Expert Bundle (checksum from sha256sums-signed-build.txt)'
    index=$(curl -fsSL --max-time 60 https://dist.torproject.org/torbrowser/)
    latest=$(printf '%s\n' "$index" | grep -oE '[0-9]+\.[0-9]+(\.[0-9]+)?/' | tr -d '/' | sort -V | tail -n 1)
    [ -n "$latest" ] || { echo "could not read the Tor Expert Bundle version list" >&2; exit 1; }
    name="tor-expert-bundle-${os_tag}-${bundle_arch}-${latest}.tar.gz"
    base="https://dist.torproject.org/torbrowser/$latest"
    sums=$(curl -fsSL --max-time 60 "$base/sha256sums-signed-build.txt")
    want=$(printf '%s\n' "$sums" | grep -i "^[0-9a-f]\{64\}  *${name}\$" | cut -d' ' -f1 | tr '[:upper:]' '[:lower:]')
    [ -n "$want" ] || { echo "no published checksum for $name" >&2; exit 1; }
    archive="$tmpdir_work/$name"
    download "$base/$name" "$archive"
    have=$(sha256_of "$archive")
    [ "$have" = "$want" ] || { echo "Tor archive checksum mismatch: $have" >&2; exit 1; }
    mkdir -p "$tmpdir_work/tor"
    tar -xzf "$archive" -C "$tmpdir_work/tor"
    inner=$(find "$tmpdir_work/tor" -name tor -type f | head -n 1)
    [ -n "$inner" ] || { echo "tor binary not found inside the expert bundle" >&2; exit 1; }
    cp "$inner" "$target"
    chmod +x "$target"
}

# --- psiphon ---------------------------------------------------------------
# The pinned helper (Psiphon-Labs windows build) is Windows-only. On Unix the
# PSIPHON mode simply has no helper; say so instead of failing silently.
install_psiphon() {
    if [ ! -e "$bin_dir/psiphon-tunnel-core" ]; then
        warn "psiphon-tunnel-core is Windows-only and is not staged on $os; the PSIPHON mode will report it missing"
    fi
}

# --- agents ----------------------------------------------------------------
install_agents() {
    source_dir=$(dirname -- "$plugin_dir")/agents
    target="$bin_dir/agents"
    [ -d "$source_dir" ] || return 0
    mkdir -p "$target"
    changed=0
    for file in "$source_dir"/*.md; do
        [ -f "$file" ] || continue
        base=$(basename -- "$file")
        dest="$target/$base"
        if [ ! -f "$dest" ] || ! cmp -s "$file" "$dest"; then
            cp "$file" "$dest"
            changed=1
        fi
    done
    # The installer owns this agents directory; drop presets removed upstream.
    for stale in "$target"/*.md; do
        [ -f "$stale" ] || continue
        [ -f "$source_dir/$(basename -- "$stale")" ] || { rm -f "$stale"; changed=1; }
    done
    [ "$changed" = "1" ] && step "Staged Auto JB presets in $target"
    return 0
}

# --- native addon ----------------------------------------------------------
# deepai_machine_rs.node is a prebuilt Windows addon. Rebuilding it needs
# infinite-core at ../../../opencode-app/crates/infinite-core, which main does
# not carry, so on Unix this is a warning, never a silent success.
check_native_addon() {
    addon="$plugin_dir/native/deepai-machine-rs/deepai_machine_rs.node"
    if [ ! -f "$addon" ]; then
        warn "DeepAI native addon not found (expected $addon); DeepAI machine attestation will fall back to the JS shape"
    else
        warn "DeepAI native addon is the prebuilt Windows build; it will not load on $os — machine attestation falls back to the JS shape"
    fi
}

# --- sidecar build ---------------------------------------------------------
build_sidecar() {
    binary="$bin_dir/infinite-sidecar"
    if [ "$skip_build" = "1" ]; then
        if [ ! -x "$binary" ]; then
            echo "prebuilt infinite-sidecar missing in $bin_dir and --skip-build was given; build with cargo or use install-release.sh on a release that carries one for this OS" >&2
            exit 1
        fi
        step "Using prebuilt sidecar in $bin_dir (--skip-build)"
        return 0
    fi
    if ! command -v cargo >/dev/null 2>&1; then
        echo "cargo not found. Install Rust (https://rustup.rs), or place a prebuilt infinite-sidecar for this OS in $bin_dir and use --skip-build." >&2
        exit 1
    fi
    step 'Building the Rust sidecar (cargo build --release --locked)'
    cargo build --release --locked --manifest-path "$sidecar_dir/Cargo.toml"
    cp "$sidecar_dir/target/release/infinite-sidecar" "$binary"
    chmod +x "$binary"
}

# --- registration ----------------------------------------------------------
register_plugin() {
    config="${OPENCODE_CONFIG:-$HOME/.config/opencode/opencode.json}"
    config_dir=$(dirname -- "$config")
    mkdir -p "$config_dir"
    plugin_path=$(printf '%s' "$plugin_dir" | tr '\\' '/')
    if [ -f "$config" ]; then
        cp "$config" "$config.bak-$(date +%Y%m%d%H%M%S)"
    fi
    PLUGIN_PATH="$plugin_path" CONFIG_PATH="$config" python3 - <<'PY'
import json, os, re, sys

config = os.environ["CONFIG_PATH"]
target = os.environ["PLUGIN_PATH"].rstrip("/")

def is_infinite(entry):
    if not isinstance(entry, str):
        return False
    norm = entry.replace("\\", "/").rstrip("/")
    if re.search(r"/opencode-infinite-plugin/(plugin|versions/[^/]+/plugin)$", norm, re.I):
        return True
    toml = os.path.join(entry, "gui", "plugin.toml")
    try:
        with open(toml, encoding="utf-8") as fh:
            return bool(re.search(r'(?m)^\s*id\s*=\s*"opencode-infinite"\s*$', fh.read()))
    except OSError:
        return False

cfg = {}
if os.path.exists(config):
    with open(config, encoding="utf-8") as fh:
        cfg = json.load(fh)
entries = cfg.get("plugins") or []
kept = []
have = False
for entry in entries:
    if isinstance(entry, str):
        norm = entry.replace("\\", "/").rstrip("/")
        if norm.lower() == target.lower():
            if not have:
                kept.append(target)
                have = True
            continue
        if is_infinite(entry):
            continue
    kept.append(entry)
if not have:
    kept.append(target)
cfg["plugins"] = kept
with open(config, "w", encoding="utf-8") as fh:
    json.dump(cfg, fh, separators=(",", ":"))
print("registered" if not have else "already-registered")
PY
}

# --- smoke -----------------------------------------------------------------
free_port() {
    python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()'
}

invoke_smoke() {
    step 'Smoke test: starting sidecar with a temporary state directory'
    smoke_dir=$(mktemp -d "${TMPDIR:-/tmp}/oc-infinite-smoke-XXXXXX")
    port=$(free_port)
    INFINITE_STATE_DIR="$smoke_dir" INFINITE_HOST_LOOK_DIR="$smoke_dir" INFINITE_CONTROL_PORT="$port" \
        "$bin_dir/infinite-sidecar" >"$smoke_dir/sidecar.log" 2>&1 &
    pid=$!
    trap 'kill "$pid" 2>/dev/null || true; rm -rf "$smoke_dir"' EXIT
    control="http://127.0.0.1:$port"
    token=""
    for _ in $(seq 1 40); do
        if [ -f "$smoke_dir/control.token" ]; then
            token=$(tr -d '[:space:]' < "$smoke_dir/control.token")
            break
        fi
        sleep 0.25
    done
    status=""
    for _ in $(seq 1 40); do
        status=$(curl -fsS -H "Authorization: Bearer $token" "$control/status" 2>/dev/null || true)
        [ -n "$status" ] && break
        sleep 0.25
    done
    if [ -z "$status" ]; then
        echo "smoke test failed; sidecar log:" >&2
        cat "$smoke_dir/sidecar.log" >&2 || true
        exit 1
    fi
    # Anti-stale-binary guard (mirrors install.ps1): a legacy sidecar answers /status without
    # this marker, and a rebuild that silently kept an old target/ artifact would pass while
    # the plugin refuses to talk to it at runtime. Fail here, where the fix is obvious.
    case "$status" in
        *'"controlProtocol":2'*|*'"controlProtocol": 2'*) ;;
        *)
            echo "error: stale sidecar binary: $control/status does not report controlProtocol 2." >&2
            echo "Rebuild without --skip-build, or replace $bin_dir/infinite-sidecar with the current release build." >&2
            exit 1
            ;;
    esac
    step "Smoke test OK: $status"
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
    rm -rf "$smoke_dir"
    trap 'rm -rf "$tmpdir_work"' EXIT
}

build_sidecar
install_wireproxy
install_tor
install_psiphon
install_agents
check_native_addon
if [ "$skip_register" = "0" ]; then
    register_plugin
fi
if [ "$smoke" = "1" ]; then
    invoke_smoke
fi

printf '\nPlugin ready: %s\n' "$plugin_dir"
printf 'In OpenCode, run /infinite status or /infinite new-ip inside a chat.\n'
printf 'Restart OpenCode if it was already running before this install.\n'

if [ "$run" = "1" ]; then
    command -v opencode >/dev/null 2>&1 || { echo "opencode CLI not found on PATH" >&2; exit 1; }
    step 'Starting opencode'
    exec opencode
fi
