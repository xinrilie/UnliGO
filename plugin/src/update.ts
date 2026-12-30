// Signed plugin updater for the TUI/CLI half (Node/Bun).
// Trust anchor: the same RSA-3072 public key compiled into gui/update.js. plugin-update.json on
// GitLab main is trusted only with a valid PKCS#1 v1.5 SHA-256 signature from the offline release
// key. Nothing fetched from the network is executed: the fixed updater script below (PowerShell
// on Windows, POSIX sh on Linux/macOS) downloads the release archive, hashes it against the
// signed manifest and only then runs the installer from inside that verified archive.
//
// CROSS-REFERENCE: this is a faithful port of plugin/gui/update.js (Desktop Psychoscript half).
// The two files must stay in sync on the trust anchor (PUBLIC_MODULUS_HEX / PUBLIC_EXPONENT),
// the pinned GitLab URLs, the manifest schema, and buildUpdateScript. If you change one, change
// the other, and keep test/update.test.ts green in both copies. The Desktop half cannot import
// node:crypto (Psychoscript), which is why the logic is duplicated rather than shared.

import { spawn } from "node:child_process"
import {
  constants as cryptoConstants,
  createHash,
  createPublicKey,
  verify as cryptoVerify,
} from "node:crypto"

// Installed plugin version. Mirrors plugin/package.json "version" and gui/update.js VERSION;
// bump all three together when publishing a release.
export const VERSION = "0.9.1"

const PROJECT_ID = "88367491"
export const MANIFEST_URL =
  "https://gitlab.com/api/v4/projects/" + PROJECT_ID + "/repository/files/plugin-update.json/raw?ref=main"
export const SIGNATURE_URL =
  "https://gitlab.com/api/v4/projects/" + PROJECT_ID + "/repository/files/plugin-update.json.sig/raw?ref=main"
export const ARCHIVE_BASE =
  "https://gitlab.com/api/v4/projects/" + PROJECT_ID + "/packages/generic/opencode-infinite-plugin"
export const RELEASES_URL = "https://gitlab.com/api/v4/projects/" + PROJECT_ID + "/releases/plugin-v"
export const RELEASE_WEB_BASE = "https://gitlab.com/jekooo/opencode-infinite/-/releases/plugin-v"

// Same trust anchor as gui/update.js — keep in sync (see header).
export const PUBLIC_MODULUS_HEX =
  "f4ae86ad8c26b2d3b39e5adb118bbbf7a97373695e6754b93f36a83d507282823" +
  "b1fc99cc41d82be1a63d03ac72d375a2691bfaf6c13393c6532a61cb64c27ec35" +
  "ca7e7929c10c6ec20d4dc28eb625eb2aa59f49fadeccb002096b78ee76b3b4968" +
  "7606740513b13a023b6badb16bfa67d8112f7c214e9776a66e08a56b5dd49e79a" +
  "ed6b02d1fefde57ff998da7a1273057692e8f3ac14c686e0a77a2c034583925b7" +
  "288234948c3b6957e431e351e62705b380aa59c81553ce5d0466a46801a548510fb" +
  "dcaf291f33022f0c8977e160cf15de8292320de126e2c3e41709a64a3d8be341fd" +
  "968cf036fd8098a845e261dc7f127ffcf9a24f1888a45aa6f85d2e67bc18e826f" +
  "460ac936b4aee910235407853c6a7c22c34101af2709cbf0ca4674aaccb3c2ab1" +
  "d8a0296f0d7f214aee8d7a1f31a81ff61b7ab5e4c11c0b473f9c2938479895fff" +
  "4146543b92f321d733d6a5894afadb3d4ef243e5666615f6da9d3e989bd6f7365" +
  "796bb22dba58e7edca92a43c367786316defec560d1fbe16d1"
export const PUBLIC_EXPONENT = 65537

export const MAX_MANIFEST_BYTES = 4096
export const MAX_SIGNATURE_BYTES = 2048
const MAX_ARCHIVE_BYTES = 128 * 1024 * 1024
const MAX_RELEASE_NOTES_BYTES = 64 * 1024

export type Manifest = {
  version: string
  archive: string
  sha256: string
  size: number
}

export type ManifestResult =
  | { ok: true; manifest: Manifest }
  | { ok: false; error: string }

export type UpdateCheck =
  | { ok: true; available: false; currentVersion: string; latestVersion: string }
  | {
      ok: true
      available: true
      currentVersion: string
      version: string
      latestVersion: string
      archiveName: string
      sha256: string
      size: number
    }
  | { ok: false; error: string }

export type ReleaseNotes = {
  version: string
  tag: string
  name: string
  releasedAt: string
  description: string
  url: string
}

export type ReleaseNotesResult =
  | { ok: true; notes: ReleaseNotes }
  | { ok: false; error: string }

export type FetchLike = (url: string, init?: RequestInit) => Promise<Response>

export function sha256Hex(data: Uint8Array | string): string {
  const bytes = typeof data === "string" ? new TextEncoder().encode(data) : data
  return createHash("sha256").update(bytes).digest("hex")
}

export function parseVersion(raw: unknown): [number, number, number] | null {
  const m = /^(\d{1,6})\.(\d{1,6})\.(\d{1,6})$/.exec(String(raw ?? "").trim())
  if (!m) return null
  return [Number(m[1]), Number(m[2]), Number(m[3])]
}

export function compareVersions(a: unknown, b: unknown): number | null {
  const pa = parseVersion(a)
  const pb = parseVersion(b)
  if (!pa || !pb) return null
  for (let i = 0; i < 3; i++) {
    if (pa[i] !== pb[i]) return pa[i]! > pb[i]! ? 1 : -1
  }
  return 0
}

function base64ToBytes(text: string): Uint8Array | null {
  const clean = String(text || "").replace(/\s+/g, "")
  if (!clean || clean.length % 4 !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(clean)) return null
  try {
    return new Uint8Array(Buffer.from(clean, "base64"))
  } catch {
    return null
  }
}

// Rebuild the RSA public key from the embedded modulus/exponent as a JWK and hand it to
// node:crypto. Equivalent trust to gui/update.js verifySignatureWithKey (PKCS#1 v1.5 + SHA-256).
let cachedPublicKey: ReturnType<typeof createPublicKey> | null = null
function publicKey() {
  if (cachedPublicKey) return cachedPublicKey
  const n = Buffer.from(PUBLIC_MODULUS_HEX, "hex").toString("base64url")
  const e = Buffer.from(BigInt(PUBLIC_EXPONENT).toString(16).padStart(6, "0"), "hex").toString("base64url")
  cachedPublicKey = createPublicKey({ key: { kty: "RSA", n, e }, format: "jwk" })
  return cachedPublicKey
}

export function verifySignatureWithKey(
  messageBytes: Uint8Array,
  signatureBytes: Uint8Array,
  modulusHex: string,
  exponent: number,
): boolean {
  try {
    const k = modulusHex.length / 2
    if (!signatureBytes || signatureBytes.length !== k) return false
    const n = Buffer.from(modulusHex, "hex").toString("base64url")
    const eBytes = Buffer.from(BigInt(exponent).toString(16).padStart(6, "0"), "hex")
    const key = createPublicKey({ key: { kty: "RSA", n, e: eBytes.toString("base64url") }, format: "jwk" })
    return cryptoVerify(
      "sha256",
      Buffer.from(messageBytes),
      { key, padding: cryptoConstants.RSA_PKCS1_PADDING },
      Buffer.from(signatureBytes),
    )
  } catch {
    return false
  }
}

export function verifySignature(messageBytes: Uint8Array, signatureBytes: Uint8Array): boolean {
  try {
    return cryptoVerify(
      "sha256",
      Buffer.from(messageBytes),
      { key: publicKey(), padding: cryptoConstants.RSA_PKCS1_PADDING },
      Buffer.from(signatureBytes),
    )
  } catch {
    return false
  }
}

export function parseManifest(text: string): ManifestResult {
  let data: unknown
  try {
    data = JSON.parse(text)
  } catch {
    return { ok: false, error: "manifest is not valid JSON" }
  }
  if (!data || typeof data !== "object" || Array.isArray(data)) {
    return { ok: false, error: "manifest is not an object" }
  }
  const d = data as Record<string, unknown>
  if (d.schema !== 1) return { ok: false, error: "unsupported manifest schema" }
  if (typeof d.version !== "string" || !parseVersion(d.version)) {
    return { ok: false, error: "manifest version is invalid" }
  }
  const archive = "opencode-infinite-plugin-" + d.version + ".zip"
  if (d.archive !== archive) return { ok: false, error: "manifest archive name is invalid" }
  if (typeof d.sha256 !== "string" || !/^[0-9a-f]{64}$/.test(d.sha256)) {
    return { ok: false, error: "manifest sha256 is invalid" }
  }
  if (
    typeof d.size !== "number" ||
    !Number.isInteger(d.size) ||
    d.size <= 0 ||
    d.size > MAX_ARCHIVE_BYTES
  ) {
    return { ok: false, error: "manifest size is invalid" }
  }
  return {
    ok: true,
    manifest: { version: d.version, archive, sha256: d.sha256, size: d.size },
  }
}

export function verifySignedManifest(manifestBytes: Uint8Array, signatureBytes: Uint8Array): ManifestResult {
  if (!manifestBytes || manifestBytes.length > MAX_MANIFEST_BYTES) {
    return { ok: false, error: "manifest is missing or too large" }
  }
  if (!signatureBytes || signatureBytes.length > MAX_SIGNATURE_BYTES) {
    return { ok: false, error: "manifest signature is missing or too large" }
  }
  let signatureText: string
  try {
    signatureText = new TextDecoder("utf-8").decode(signatureBytes)
  } catch {
    return { ok: false, error: "manifest signature is not text" }
  }
  const signature = base64ToBytes(signatureText)
  if (!signature || !verifySignature(manifestBytes, signature)) {
    return { ok: false, error: "manifest signature is invalid" }
  }
  let text: string
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(manifestBytes)
  } catch {
    return { ok: false, error: "manifest is not UTF-8" }
  }
  return parseManifest(text)
}

async function fetchBytes(fetchFn: FetchLike, url: string, maxBytes: number): Promise<Uint8Array> {
  const res = await fetchFn(url, {
    method: "GET",
    signal: AbortSignal.timeout(20_000),
  })
  if (!res) throw new Error("no response from GitLab")
  if (!res.ok || res.status < 200 || res.status >= 300) throw new Error("GitLab answered HTTP " + res.status)
  const buf = new Uint8Array(await res.arrayBuffer())
  if (buf.length > maxBytes) throw new Error("response is too large")
  return buf
}

// Fetch the signed manifest from the pinned GitLab project and compare its version with the
// version compiled into this plugin. Any failure returns ok:false and never offers an update.
export async function checkForUpdate(
  fetchFn: FetchLike = fetch,
  currentVersion: string = VERSION,
): Promise<UpdateCheck> {
  const current = String(currentVersion || VERSION)
  if (!parseVersion(current)) return { ok: false, error: "current plugin version is invalid" }
  try {
    const [manifestBytes, signatureBytes] = await Promise.all([
      fetchBytes(fetchFn, MANIFEST_URL, MAX_MANIFEST_BYTES),
      fetchBytes(fetchFn, SIGNATURE_URL, MAX_SIGNATURE_BYTES),
    ])
    const verified = verifySignedManifest(manifestBytes, signatureBytes)
    if (!verified.ok) return { ok: false, error: verified.error }
    const manifest = verified.manifest
    const cmp = compareVersions(manifest.version, current)
    if (cmp === null) return { ok: false, error: "version comparison failed" }
    if (cmp <= 0) {
      return { ok: true, available: false, currentVersion: current, latestVersion: manifest.version }
    }
    return {
      ok: true,
      available: true,
      currentVersion: current,
      version: manifest.version,
      latestVersion: manifest.version,
      archiveName: manifest.archive,
      sha256: manifest.sha256,
      size: manifest.size,
    }
  } catch (error) {
    return { ok: false, error: String(error instanceof Error ? error.message : error) }
  }
}

export function releaseTag(version: string): string {
  if (!parseVersion(version)) throw new Error("invalid release version")
  return "plugin-v" + version
}

export function releaseUrl(version: string): string {
  if (!parseVersion(version)) throw new Error("invalid release version")
  return RELEASE_WEB_BASE + version
}

export function parseReleaseNotes(text: string, version: string): ReleaseNotesResult {
  if (!parseVersion(version)) return { ok: false, error: "invalid release version" }
  let data: unknown
  try {
    data = JSON.parse(text)
  } catch {
    return { ok: false, error: "release notes are not valid JSON" }
  }
  if (!data || typeof data !== "object" || Array.isArray(data)) {
    return { ok: false, error: "release notes are not an object" }
  }
  const d = data as Record<string, unknown>
  const tag = releaseTag(version)
  if (d.tag_name !== tag) return { ok: false, error: "release notes tag does not match " + tag }
  const description = typeof d.description === "string" ? d.description.trim() : ""
  if (!description) return { ok: false, error: "release notes are empty" }
  return {
    ok: true,
    notes: {
      version,
      tag,
      name:
        typeof d.name === "string" && d.name.trim()
          ? d.name.trim()
          : "OpenCode Infinite plugin v" + version,
      releasedAt: typeof d.released_at === "string" ? d.released_at : "",
      description,
      url: releaseUrl(version),
    },
  }
}

// Fetch the GitLab release description shown on plugin-v<version>'s release page. The text is
// display-only markdown with no install authority; installation still requires the signed manifest.
export async function fetchReleaseNotes(
  fetchFn: FetchLike = fetch,
  version: string,
): Promise<ReleaseNotesResult> {
  if (!parseVersion(version)) return { ok: false, error: "invalid release version" }
  try {
    const bytes = await fetchBytes(fetchFn, RELEASES_URL + version, MAX_RELEASE_NOTES_BYTES)
    let text: string
    try {
      text = new TextDecoder("utf-8", { fatal: true }).decode(bytes)
    } catch {
      return { ok: false, error: "release notes are not UTF-8" }
    }
    return parseReleaseNotes(text, version)
  } catch (error) {
    return { ok: false, error: String(error instanceof Error ? error.message : error) }
  }
}

// The fixed PowerShell command. Only the validated version and SHA-256 from the signed
// manifest are inserted; the URL is rebuilt from the pinned project and version. The archive
// must hash to the signed value before extraction. Each version is staged in its own folder
// and the installer switches the opencode.json registration to it, so a running OpenCode keeps
// using the previous version (and its locked native addon) until the user restarts.
//
// CROSS-REFERENCE: keep byte-identical to buildUpdateScript in gui/update.js (modulo the
// version/sha256/url interpolation). The rendered lines are asserted by tests in both copies.
export function buildUpdateScript(version: string, sha256: string): string {
  if (!parseVersion(version)) throw new Error("invalid update version")
  if (!/^[0-9a-f]{64}$/.test(String(sha256 || ""))) throw new Error("invalid update checksum")
  const url = ARCHIVE_BASE + "/" + version + "/opencode-infinite-plugin-" + version + ".zip"
  const lines = [
    "$ErrorActionPreference='Stop'",
    "$ProgressPreference='SilentlyContinue'",
    "try{[Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12}catch{}",
    "$version='" + version + "'",
    "$want='" + sha256 + "'",
    "$url='" + url + "'",
    "$root=[IO.Path]::GetFullPath((Join-Path $env:LOCALAPPDATA 'Programs\\opencode-infinite-plugin'))",
    "$zip=Join-Path $env:TEMP ('oc-infinite-'+$version+'-'+[guid]::NewGuid().ToString('N')+'.zip')",
    "$log=Join-Path $env:TEMP 'opencode-infinite-update.log'",
    "$pending=''",
    "function Note([string]$m){Write-Output $m;Add-Content -LiteralPath $log -Value $m -Encoding UTF8}",
    "function ActiveDirs([string]$root){",
    "  $config=$env:OPENCODE_CONFIG",
    "  if(-not $config){$config=Join-Path $env:USERPROFILE '.config\\opencode\\opencode.json'}",
    "  $out=@()",
    "  if(Test-Path -LiteralPath $config){",
    "    try{",
    "      $cfg=[IO.File]::ReadAllText($config)|ConvertFrom-Json",
    "      if($cfg.PSObject.Properties.Name -contains 'plugins' -and $null -ne $cfg.plugins){",
    "        foreach($e in @($cfg.plugins)){",
    "          if($e -is [string] -and $e.Trim()){",
    "            $p=$null",
    "            try{$p=[IO.Path]::GetFullPath(($e -replace '/','\\')).TrimEnd('\\')}catch{}",
    "            if($p -and $p.StartsWith($root.TrimEnd('\\')+'\\',[StringComparison]::OrdinalIgnoreCase)){$out+=$p}",
    "          }",
    "        }",
    "      }",
    "    }catch{}",
    "  }",
    "  return $out",
    "}",
    "function Test-InfiniteDir([string]$Path){",
    "  if(-not $Path){return $false}",
    "  $norm=($Path -replace '\\\\','/').TrimEnd('/')",
    "  if($norm -imatch '/opencode-infinite-plugin/(plugin|versions/[^/]+/plugin)$'){return $true}",
    "  $toml=[IO.Path]::Combine($Path,'gui','plugin.toml')",
    "  if(-not (Test-Path -LiteralPath $toml -PathType Leaf)){return $false}",
    "  try{return [bool]([regex]::IsMatch([IO.File]::ReadAllText($toml),'(?m)^\\s*id\\s*=\\s*\"opencode-infinite\"\\s*$'))}catch{return $false}",
    "}",
    "function Set-PluginRegistration([string]$Target){",
    "  $config=$env:OPENCODE_CONFIG",
    "  if(-not $config){$config=Join-Path $env:USERPROFILE '.config\\opencode\\opencode.json'}",
    "  if(-not (Test-Path -LiteralPath $config)){return}",
    "  try{$cfg=[IO.File]::ReadAllText($config)|ConvertFrom-Json}catch{return}",
    "  $entries=@()",
    "  if($cfg.PSObject.Properties.Name -contains 'plugins' -and $null -ne $cfg.plugins){$entries=@($cfg.plugins)}",
    "  $targetPath=($Target -replace '\\\\','/').TrimEnd('/')",
    "  $kept=@()",
    "  $have=$false",
    "  foreach($entry in $entries){",
    "    if($entry -is [string]){",
    "      $norm=($entry -replace '\\\\','/').TrimEnd('/')",
    "      if($norm -ieq $targetPath){if(-not $have){$have=$true;$kept+=$targetPath};continue}",
    "      if(Test-InfiniteDir $entry){continue}",
    "    }",
    "    $kept+=$entry",
    "  }",
    "  if(-not $have){$kept+=$targetPath}",
    "  if($cfg.PSObject.Properties.Name -contains 'plugins'){$cfg.plugins=$kept}else{$cfg|Add-Member -NotePropertyName plugins -NotePropertyValue $kept}",
    "  [IO.File]::WriteAllText($config,($cfg|ConvertTo-Json -Depth 100 -Compress),(New-Object System.Text.UTF8Encoding($false)))",
    "}",
    "Set-Content -LiteralPath $log -Value ('OpenCode Infinite update '+$version) -Encoding UTF8",
    "try{",
    "  Note 'Downloading the signed release archive...'",
    "  Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile $zip -TimeoutSec 600",
    "  $have=(Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLowerInvariant()",
    "  if($have -ne $want){throw ('archive SHA-256 mismatch: '+$have)}",
    "  Note 'Archive SHA-256 matches the signed manifest.'",
    "  $before=@(ActiveDirs $root)",
    "  $versions=Join-Path $root 'versions'",
    "  New-Item -ItemType Directory -Force -Path $versions|Out-Null",
    "  $stage=Join-Path $versions $version",
    "  $pending=Join-Path $versions ($version+'.tmp-'+[guid]::NewGuid().ToString('N'))",
    "  Note 'Extracting...'",
    "  Expand-Archive -LiteralPath $zip -DestinationPath $pending -Force",
    "  if(-not (Test-Path -LiteralPath (Join-Path $pending 'plugin\\install.ps1') -PathType Leaf)){throw 'installer missing after extract'}",
    "  if(Test-Path -LiteralPath $stage){",
    "    try{Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction Stop}",
    "    catch{",
    "      $n=2",
    "      while(Test-Path -LiteralPath (Join-Path $versions ($version+'-'+$n))){$n++}",
    "      $stage=Join-Path $versions ($version+'-'+$n)",
    "      Note ('Previous '+$version+' folder is in use; installing to '+$stage)",
    "    }",
    "  }",
    "  Move-Item -LiteralPath $pending -Destination $stage",
    "  $pending=''",
    "  Note 'Installing...'",
    "  & (Join-Path $stage 'plugin\\install.ps1') -SkipBuild",
    "  Set-PluginRegistration (Join-Path $stage 'plugin')",
    "  foreach($d in @(Get-ChildItem -LiteralPath $versions -Directory -ErrorAction SilentlyContinue)){",
    "    if($d.FullName -ieq $stage){continue}",
    "    $inUse=$false",
    "    foreach($p in $before){if($p -ieq $d.FullName -or $p.StartsWith($d.FullName+'\\',[StringComparison]::OrdinalIgnoreCase)){$inUse=$true}}",
    "    if(-not $inUse){try{Remove-Item -LiteralPath $d.FullName -Recurse -Force -ErrorAction Stop}catch{}}",
    "  }",
    "  $legacy=Join-Path $root 'plugin'",
    "  if(Test-Path -LiteralPath $legacy){",
    "    $inUse=$false",
    "    foreach($p in $before){if($p -ieq $legacy -or $p.StartsWith($legacy+'\\',[StringComparison]::OrdinalIgnoreCase)){$inUse=$true}}",
    "    if(-not $inUse){try{Remove-Item -LiteralPath $legacy -Recurse -Force -ErrorAction Stop}catch{}}",
    "  }",
    "  Note 'Updated. Restart OpenCode to load the new version.'",
    "  exit 0",
    "}catch{",
    "  Note ('Update failed: '+$_.Exception.Message)",
    "  exit 1",
    "}finally{",
    "  Remove-Item -LiteralPath $zip -Force -ErrorAction SilentlyContinue",
    "  if($pending){Remove-Item -LiteralPath $pending -Recurse -Force -ErrorAction SilentlyContinue}",
    "}",
  ]
  return lines.join("\r\n")
}

function utf16leBase64(text: string): string {
  return Buffer.from(text, "utf16le").toString("base64")
}

// Single-quote a value for POSIX sh. Only validated values (version, lowercase hex SHA-256,
// and the URL rebuilt from them) pass through here, but quoting costs nothing.
function shSingleQuoted(value: string): string {
  return "'" + value.replace(/'/g, "'\\''") + "'"
}

// The POSIX sh twin of buildUpdateScript, for Linux/macOS. Same trust boundary: only the
// validated version and SHA-256 from the signed manifest are inserted, the URL is rebuilt
// from the pinned project and version, and the archive must hash to the signed value before
// extraction. Each version is staged in its own folder and the registration is switched to
// it, so a running OpenCode keeps using the previous version until restart. The staged
// installer is install.sh -SkipBuild when the archive carries a prebuilt sidecar for this
// OS/arch, and install.sh (which builds with cargo) otherwise; both refuse to run on a
// mismatch. Mirrors buildShellUpdateScript in gui/update.js; keep the two in sync.
export function buildShellUpdateScript(version: string, sha256: string): string {
  if (!parseVersion(version)) throw new Error("invalid update version")
  if (!/^[0-9a-f]{64}$/.test(String(sha256 || ""))) throw new Error("invalid update checksum")
  const url = ARCHIVE_BASE + "/" + version + "/opencode-infinite-plugin-" + version + ".zip"
  const lines = [
    "#!/bin/sh",
    "set -eu",
    "version=" + shSingleQuoted(version),
    "want=" + shSingleQuoted(sha256),
    "url=" + shSingleQuoted(url),
    'root="${INFINITE_INSTALL_DIR:-$HOME/.local/share/opencode-infinite-plugin}"',
    'if [ -n "${XDG_DATA_HOME:-}" ]; then root="$XDG_DATA_HOME/opencode-infinite-plugin"; fi',
    'zip=$(mktemp "${TMPDIR:-/tmp}/oc-infinite-${version}-XXXXXX.zip")',
    'log="${TMPDIR:-/tmp}/opencode-infinite-update.log"',
    "pending=''",
    "note() { printf '%s\\n' \"$1\"; printf '%s\\n' \"$1\" >> \"$log\"; }",
    'trap \'rm -f "$zip"; if [ -n "$pending" ]; then rm -rf "$pending"; fi\' EXIT INT TERM',
    "printf '%s\\n' \"OpenCode Infinite update $version\" > \"$log\"",
    "note 'Downloading the signed release archive...'",
    'curl -fsSL --retry 3 -o "$zip" "$url"',
    "have=$(sha256sum \"$zip\" 2>/dev/null | cut -d' ' -f1)",
    'if [ -z "$have" ]; then have=$(shasum -a 256 "$zip" | cut -d" " -f1); fi',
    'if [ "$have" != "$want" ]; then note "Update failed: archive SHA-256 mismatch: $have"; exit 1; fi',
    "note 'Archive SHA-256 matches the signed manifest.'",
    'versions="$root/versions"',
    'mkdir -p "$versions"',
    'stage="$versions/$version"',
    'pending=$(mktemp -d "${TMPDIR:-/tmp}/oc-infinite-${version}-XXXXXX")',
    "note 'Extracting...'",
    'unzip -qo "$zip" -d "$pending"',
    'if [ ! -f "$pending/plugin/install.sh" ]; then note \'Update failed: installer missing after extract\'; exit 1; fi',
    'if [ -e "$stage" ]; then',
    "  rm -rf \"$stage\" 2>/dev/null || {",
    "    n=2",
    '    while [ -e "$versions/$version-$n" ]; do n=$((n+1)); done',
    '    stage="$versions/$version-$n"',
    "    note \"Previous $version folder is in use; installing to $stage\"",
    "  }",
    "fi",
    'mv "$pending" "$stage"',
    "pending=''",
    "note 'Installing...'",
    "if [ ! -x \"$stage/plugin/sidecar/bin/infinite-sidecar\" ]; then",
    '  if [ -f "$stage/plugin/sidecar/bin/infinite-sidecar.exe" ]; then note \'Update failed: release archive carries no sidecar for this OS; cannot build offline\'; exit 1; fi',
    "  sh \"$stage/plugin/install.sh\"",
    "else",
    '  sh "$stage/plugin/install.sh" --skip-build',
    "fi",
    'chmod +x "$stage/plugin/sidecar/bin/infinite-sidecar" 2>/dev/null || true',
    "note 'Updated. Restart OpenCode to load the new version.'",
    "exit 0",
  ]
  return lines.join("\n") + "\n"
}

// Launch the fixed updater job detached and hidden, exactly like Desktop's startUpdate:
// PowerShell on Windows, /bin/sh on Linux/macOS. Only call this after the user explicitly
// picks Install.
export function startUpdate(version: string, sha256: string): void {
  if (process.platform !== "win32") {
    const script = buildShellUpdateScript(version, sha256)
    const child = spawn("/bin/sh", ["-s"], { detached: true, stdio: ["pipe", "ignore", "ignore"] })
    child.on("error", () => {})
    child.stdin?.on("error", () => {})
    child.stdin?.end(script)
    child.unref()
    return
  }
  const script = buildUpdateScript(version, sha256)
  const encoded = utf16leBase64(script)
  const child = spawn(
    "powershell.exe",
    [
      "-NoLogo",
      "-NoProfile",
      "-NonInteractive",
      "-ExecutionPolicy",
      "Bypass",
      "-WindowStyle",
      "Hidden",
      "-EncodedCommand",
      encoded,
    ],
    { detached: true, stdio: "ignore", windowsHide: true },
  )
  child.on("error", () => {})
  child.unref()
}
