#!/bin/sh
# Installs the OpenCode Infinite plugin from a published release (Linux/macOS):
#
#   1. resolves the latest plugin-v* release (or uses --version),
#   2. downloads opencode-infinite-plugin-<version>.zip from the GitLab package registry,
#   3. checks its SHA-256 against SHA256SUMS at the release tag,
#   4. extracts plugin/ and agents/ into the per-user install folder
#      (${XDG_DATA_HOME:-~/.local/share}/opencode-infinite-plugin, matching
#      the shell updater and the sidecar state conventions),
#   5. runs plugin/install.sh --skip-build when the archive carries a prebuilt
#      sidecar for this OS/arch, and plugin/install.sh (cargo build) otherwise.
#
# The published archives are built on Windows today: they carry
# infinite-sidecar.exe and no Unix sidecar, so on Linux/macOS step 5 compiles
# the sidecar with cargo. That needs a Rust toolchain; without one the script
# stops with a clear error instead of installing a broken plugin.
#
# Usage:
#   sh plugin/install-release.sh [--version x.y.z] [--install-dir DIR]
#                                [--run] [--smoke] [--skip-register]
set -eu

project_id=88367491
api="https://gitlab.com/api/v4/projects/$project_id"
raw_base='https://gitlab.com/jekooo/opencode-infinite/-/raw'

version=''
install_dir=''
run=0
smoke=0
skip_register=0
while [ $# -gt 0 ]; do
    case "$1" in
        --version) version=$2; shift 2 ;;
        --install-dir) install_dir=$2; shift 2 ;;
        --run) run=1; shift ;;
        --smoke) smoke=1; shift ;;
        --skip-register) skip_register=1; shift ;;
        *) echo "unknown argument: $1" >&2; exit 2 ;;
    esac
done

step() { printf '==> %s\n' "$1"; }

os=$(uname -s)
case "$os" in
    Linux|Darwin) ;;
    *) echo "install-release.sh supports Linux and macOS only (got: $os); use install-release.ps1 on Windows" >&2; exit 1 ;;
esac

command -v curl >/dev/null 2>&1 || { echo "curl is required" >&2; exit 1; }
command -v unzip >/dev/null 2>&1 || { echo "unzip is required" >&2; exit 1; }
command -v python3 >/dev/null 2>&1 || { echo "python3 is required (used to edit opencode.json)" >&2; exit 1; }

if [ -z "$version" ]; then
    step 'Resolving the latest plugin release'
    releases=$(curl -fsSL --max-time 60 "$api/releases?per_page=100")
    version=$(printf '%s' "$releases" | python3 -c '
import json, re, sys
for release in json.load(sys.stdin):
    m = re.match(r"^plugin-v(.+)$", release.get("tag_name", ""))
    if m:
        print(m.group(1))
        break
')
    [ -n "$version" ] || { echo "no plugin-v* release found; pass --version" >&2; exit 1; }
fi
tag="plugin-v$version"

if [ -z "$install_dir" ]; then
    if [ -n "${XDG_DATA_HOME:-}" ]; then
        install_dir="$XDG_DATA_HOME/opencode-infinite-plugin"
    else
        install_dir="$HOME/.local/share/opencode-infinite-plugin"
    fi
fi

zip_name="opencode-infinite-plugin-$version.zip"
zip_url="$api/packages/generic/opencode-infinite-plugin/$version/$zip_name"
sums_url="$raw_base/$tag/SHA256SUMS"

work_dir=$(mktemp -d "${TMPDIR:-/tmp}/oc-infinite-release-XXXXXX")
trap 'rm -rf "$work_dir"' EXIT
zip_path="$work_dir/$zip_name"

step "Downloading $zip_name"
curl -fsSL --retry 3 -o "$zip_path" "$zip_url"

step "Verifying SHA-256 against SHA256SUMS at $tag"
sums=$(curl -fsSL --max-time 60 "$sums_url")
want=$(printf '%s\n' "$sums" | grep -iE "^[0-9a-f]{64}[[:space:]]+${zip_name}\$" | cut -d' ' -f1 | tr '[:upper:]' '[:lower:]' | head -n 1)
[ -n "$want" ] || { echo "no checksum for $zip_name in SHA256SUMS at $tag" >&2; exit 1; }
if command -v sha256sum >/dev/null 2>&1; then
    have=$(sha256sum "$zip_path" | cut -d' ' -f1)
else
    have=$(shasum -a 256 "$zip_path" | cut -d' ' -f1)
fi
if [ "$have" != "$want" ]; then
    echo "checksum mismatch for $zip_name: $have (want $want)" >&2
    exit 1
fi
step 'Checksum OK'

mkdir -p "$install_dir"
step "Extracting into $install_dir"
unzip -qo "$zip_path" -d "$install_dir"

installer="$install_dir/plugin/install.sh"
[ -f "$installer" ] || { echo "installer missing after extract: $installer" >&2; exit 1; }

# The zip is packaged by scripts/package-release.mjs. It carries a prebuilt
# sidecar only for the packaging OS (Windows today: infinite-sidecar.exe).
# Stage with --skip-build only when this OS's binary is present; otherwise let
# install.sh build with cargo (and fail clearly if cargo is absent).
args=''
if [ -x "$install_dir/plugin/sidecar/bin/infinite-sidecar" ]; then
    args='--skip-build'
fi
[ "$run" = "1" ] && args="$args --run"
[ "$smoke" = "1" ] && args="$args --smoke"
[ "$skip_register" = "1" ] && args="$args --skip-register"

step "Running $installer $args"
# shellcheck disable=SC2086
sh "$installer" $args
