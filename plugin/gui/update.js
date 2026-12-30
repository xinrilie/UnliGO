// OpenCode Infinite plugin updater (Psychoscript, CommonJS).
// Trust anchor: an RSA-3072 public key compiled into this file. plugin-update.json on GitLab
// main is trusted only with a valid PKCS#1 v1.5 SHA-256 signature from the offline release key.
// Nothing fetched from the network is executed: the fixed updater command below (PowerShell
// on Windows, POSIX sh on Linux/macOS) downloads the release archive, hashes it against the
// signed manifest and only then runs the installer from inside that verified archive.
// CommonJS: required by gui/init.js and gui/settings.js.

const VERSION = "0.9.1";
const PROJECT_ID = "88367491";
const MANIFEST_URL = "https://gitlab.com/api/v4/projects/" + PROJECT_ID + "/repository/files/plugin-update.json/raw?ref=main";
const SIGNATURE_URL = "https://gitlab.com/api/v4/projects/" + PROJECT_ID + "/repository/files/plugin-update.json.sig/raw?ref=main";
const ARCHIVE_BASE = "https://gitlab.com/api/v4/projects/" + PROJECT_ID + "/packages/generic/opencode-infinite-plugin";
const RELEASES_URL = "https://gitlab.com/api/v4/projects/" + PROJECT_ID + "/releases/plugin-v";
const RELEASE_WEB_BASE = "https://gitlab.com/jekooo/opencode-infinite/-/releases/plugin-v";
const PUBLIC_MODULUS_HEX =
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
    "796bb22dba58e7edca92a43c367786316defec560d1fbe16d1";
const PUBLIC_EXPONENT = 65537;
const MAX_MANIFEST_BYTES = 4096;
const MAX_SIGNATURE_BYTES = 2048;
const MAX_ARCHIVE_BYTES = 128 * 1024 * 1024;
const MAX_RELEASE_NOTES_BYTES = 64 * 1024;

const K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

function rotr(x, n) {
    return ((x >>> n) | (x << (32 - n))) >>> 0;
}

function sha256(bytes) {
    const len = bytes.length;
    const padded = (((len + 8) >> 6) + 1) << 6;
    const data = new Uint8Array(padded);
    data.set(bytes);
    data[len] = 0x80;
    const bitHigh = Math.floor(len / 0x20000000);
    const bitLow = (len << 3) >>> 0;
    data[padded - 8] = (bitHigh >>> 24) & 255;
    data[padded - 7] = (bitHigh >>> 16) & 255;
    data[padded - 6] = (bitHigh >>> 8) & 255;
    data[padded - 5] = bitHigh & 255;
    data[padded - 4] = (bitLow >>> 24) & 255;
    data[padded - 3] = (bitLow >>> 16) & 255;
    data[padded - 2] = (bitLow >>> 8) & 255;
    data[padded - 1] = bitLow & 255;
    let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
    let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
    const w = new Array(64);
    for (let offset = 0; offset < padded; offset += 64) {
        for (let i = 0; i < 16; i++) {
            const j = offset + i * 4;
            w[i] = ((data[j] << 24) | (data[j + 1] << 16) | (data[j + 2] << 8) | data[j + 3]) >>> 0;
        }
        for (let i = 16; i < 64; i++) {
            const x = w[i - 15];
            const y = w[i - 2];
            const s0 = (rotr(x, 7) ^ rotr(x, 18) ^ (x >>> 3)) >>> 0;
            const s1 = (rotr(y, 17) ^ rotr(y, 19) ^ (y >>> 10)) >>> 0;
            w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
        }
        let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
        for (let i = 0; i < 64; i++) {
            const s1 = (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) >>> 0;
            const ch = ((e & f) ^ (~e & g)) >>> 0;
            const t1 = (h + s1 + ch + K[i] + w[i]) >>> 0;
            const s0 = (rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) >>> 0;
            const maj = ((a & b) ^ (a & c) ^ (b & c)) >>> 0;
            const t2 = (s0 + maj) >>> 0;
            h = g;
            g = f;
            f = e;
            e = (d + t1) >>> 0;
            d = c;
            c = b;
            b = a;
            a = (t1 + t2) >>> 0;
        }
        h0 = (h0 + a) >>> 0;
        h1 = (h1 + b) >>> 0;
        h2 = (h2 + c) >>> 0;
        h3 = (h3 + d) >>> 0;
        h4 = (h4 + e) >>> 0;
        h5 = (h5 + f) >>> 0;
        h6 = (h6 + g) >>> 0;
        h7 = (h7 + h) >>> 0;
    }
    const out = new Uint8Array(32);
    const hs = [h0, h1, h2, h3, h4, h5, h6, h7];
    for (let i = 0; i < 8; i++) {
        out[i * 4] = (hs[i] >>> 24) & 255;
        out[i * 4 + 1] = (hs[i] >>> 16) & 255;
        out[i * 4 + 2] = (hs[i] >>> 8) & 255;
        out[i * 4 + 3] = hs[i] & 255;
    }
    return out;
}

function sha256Hex(text) {
    const digest = sha256(new TextEncoder().encode(String(text)));
    let hex = "";
    for (let i = 0; i < digest.length; i++) {
        const b = digest[i];
        hex += (b < 16 ? "0" : "") + b.toString(16);
    }
    return hex;
}

function parseVersion(raw) {
    const m = /^(\d{1,6})\.(\d{1,6})\.(\d{1,6})$/.exec(String(raw || "").trim());
    if (!m) return null;
    return [Number(m[1]), Number(m[2]), Number(m[3])];
}

function compareVersions(a, b) {
    const pa = parseVersion(a);
    const pb = parseVersion(b);
    if (!pa || !pb) return null;
    for (let i = 0; i < 3; i++) {
        if (pa[i] !== pb[i]) return pa[i] > pb[i] ? 1 : -1;
    }
    return 0;
}

function base64ToBytes(text) {
    const clean = String(text || "").replace(/\s+/g, "");
    if (!clean || clean.length % 4 !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(clean)) return null;
    let bin;
    try {
        bin = atob(clean);
    } catch {
        return null;
    }
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
}

function bytesToBigInt(bytes) {
    let hex = "";
    for (let i = 0; i < bytes.length; i++) {
        const b = bytes[i];
        hex += (b < 16 ? "0" : "") + b.toString(16);
    }
    return hex ? BigInt("0x" + hex) : BigInt(0);
}

function bigIntToBytes(value, length) {
    const zero = BigInt(0);
    const mask = BigInt(255);
    const shift = BigInt(8);
    const out = new Uint8Array(length);
    let v = value;
    for (let i = length - 1; i >= 0; i--) {
        out[i] = Number(v & mask);
        v = v >> shift;
    }
    return v === zero ? out : null;
}

function modPow(base, exponent, modulus) {
    const zero = BigInt(0);
    const one = BigInt(1);
    let result = one;
    let b = base % modulus;
    let e = exponent;
    while (e > zero) {
        if ((e & one) === one) result = (result * b) % modulus;
        e = e >> one;
        b = (b * b) % modulus;
    }
    return result;
}

function verifySignatureWithKey(messageBytes, signatureBytes, modulusHex, exponent) {
    const k = modulusHex.length / 2;
    if (!signatureBytes || signatureBytes.length !== k) return false;
    const n = BigInt("0x" + modulusHex);
    const s = bytesToBigInt(signatureBytes);
    if (s >= n) return false;
    const decoded = bigIntToBytes(modPow(s, BigInt(exponent), n), k);
    if (!decoded) return false;
    if (decoded[0] !== 0 || decoded[1] !== 1) return false;
    let i = 2;
    while (i < decoded.length && decoded[i] === 0xff) i++;
    if (i < 10 || decoded[i] !== 0) return false;
    const digest = sha256(messageBytes);
    const prefix = new Uint8Array([
        0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
        0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20,
    ]);
    const tail = i + 1;
    if (decoded.length - tail !== prefix.length + digest.length) return false;
    for (let j = 0; j < prefix.length; j++) {
        if (decoded[tail + j] !== prefix[j]) return false;
    }
    for (let j = 0; j < digest.length; j++) {
        if (decoded[tail + prefix.length + j] !== digest[j]) return false;
    }
    return true;
}

function verifySignature(messageBytes, signatureBytes) {
    return verifySignatureWithKey(messageBytes, signatureBytes, PUBLIC_MODULUS_HEX, PUBLIC_EXPONENT);
}

function parseManifest(text) {
    let data;
    try {
        data = JSON.parse(text);
    } catch {
        return { ok: false, error: "manifest is not valid JSON" };
    }
    if (!data || typeof data !== "object" || Array.isArray(data)) {
        return { ok: false, error: "manifest is not an object" };
    }
    if (data.schema !== 1) return { ok: false, error: "unsupported manifest schema" };
    if (typeof data.version !== "string" || !parseVersion(data.version)) {
        return { ok: false, error: "manifest version is invalid" };
    }
    const archive = "opencode-infinite-plugin-" + data.version + ".zip";
    if (data.archive !== archive) return { ok: false, error: "manifest archive name is invalid" };
    if (typeof data.sha256 !== "string" || !/^[0-9a-f]{64}$/.test(data.sha256)) {
        return { ok: false, error: "manifest sha256 is invalid" };
    }
    if (!Number.isInteger(data.size) || data.size <= 0 || data.size > MAX_ARCHIVE_BYTES) {
        return { ok: false, error: "manifest size is invalid" };
    }
    return {
        ok: true,
        manifest: {
            version: data.version,
            archive,
            sha256: data.sha256,
            size: data.size,
        },
    };
}

function verifySignedManifest(manifestBytes, signatureBytes) {
    if (!manifestBytes || manifestBytes.length > MAX_MANIFEST_BYTES) {
        return { ok: false, error: "manifest is missing or too large" };
    }
    if (!signatureBytes || signatureBytes.length > MAX_SIGNATURE_BYTES) {
        return { ok: false, error: "manifest signature is missing or too large" };
    }
    let signatureText;
    try {
        signatureText = new TextDecoder("utf-8").decode(signatureBytes);
    } catch {
        return { ok: false, error: "manifest signature is not text" };
    }
    const signature = base64ToBytes(signatureText);
    if (!signature || !verifySignature(manifestBytes, signature)) {
        return { ok: false, error: "manifest signature is invalid" };
    }
    let text;
    try {
        text = new TextDecoder("utf-8").decode(manifestBytes);
    } catch {
        return { ok: false, error: "manifest is not UTF-8" };
    }
    return parseManifest(text);
}

async function fetchBytes(http, url, maxBytes) {
    if (!http || typeof http.FetchAsync !== "function") {
        throw new Error("host Http service is unavailable");
    }
    const res = await http.FetchAsync({
        url,
        method: "GET",
        timeout: 20,
        responseType: "bytes",
    });
    if (!res) throw new Error("no response from GitLab");
    if (res.error) throw new Error(String(res.error));
    const status = typeof res.status === "number" ? res.status : 0;
    if (!res.ok || status < 200 || status >= 300) throw new Error("GitLab answered HTTP " + status);
    let bytes;
    if (res.bytes && typeof res.bytes.length === "number") {
        bytes = new Uint8Array(res.bytes);
    } else if (typeof res.text === "string") {
        bytes = new TextEncoder().encode(res.text);
    } else {
        throw new Error("GitLab response had no body");
    }
    if (bytes.length > maxBytes) throw new Error("response is too large");
    return bytes;
}

// Fetch the signed manifest from the pinned GitLab project and compare its version with the
// version compiled into this plugin. Any failure returns ok:false and never offers an update.
async function checkForUpdate(http, currentVersion) {
    // Hardened build: self-update is disabled; never fetch the update manifest.
    void http;
    return { ok: true, available: false, currentVersion: String(currentVersion || VERSION) };
    const current = String(currentVersion || VERSION);
    if (!parseVersion(current)) return { ok: false, error: "current plugin version is invalid" };
    try {
        const fetched = await Promise.all([
            fetchBytes(http, MANIFEST_URL, MAX_MANIFEST_BYTES),
            fetchBytes(http, SIGNATURE_URL, MAX_SIGNATURE_BYTES),
        ]);
        const verified = verifySignedManifest(fetched[0], fetched[1]);
        if (!verified.ok) return { ok: false, error: verified.error };
        const manifest = verified.manifest;
        const cmp = compareVersions(manifest.version, current);
        if (cmp === null) return { ok: false, error: "version comparison failed" };
        if (cmp <= 0) {
            return {
                ok: true,
                available: false,
                currentVersion: current,
                latestVersion: manifest.version,
            };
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
        };
    } catch (error) {
        return { ok: false, error: String(error && error.message ? error.message : error) };
    }
}

function releaseTag(version) {
    if (!parseVersion(version)) throw new Error("invalid release version");
    return "plugin-v" + version;
}

function releaseUrl(version) {
    if (!parseVersion(version)) throw new Error("invalid release version");
    return RELEASE_WEB_BASE + version;
}

function parseReleaseNotes(text, version) {
    if (!parseVersion(version)) return { ok: false, error: "invalid release version" };
    let data;
    try {
        data = JSON.parse(text);
    } catch {
        return { ok: false, error: "release notes are not valid JSON" };
    }
    if (!data || typeof data !== "object" || Array.isArray(data)) {
        return { ok: false, error: "release notes are not an object" };
    }
    const tag = releaseTag(version);
    if (data.tag_name !== tag) return { ok: false, error: "release notes tag does not match " + tag };
    const description = typeof data.description === "string" ? data.description.trim() : "";
    if (!description) return { ok: false, error: "release notes are empty" };
    return {
        ok: true,
        notes: {
            version,
            tag,
            name: typeof data.name === "string" && data.name.trim() ? data.name.trim() : "OpenCode Infinite plugin v" + version,
            releasedAt: typeof data.released_at === "string" ? data.released_at : "",
            description,
            url: releaseUrl(version),
        },
    };
}

// Fetch the GitLab release description shown on plugin-v<version>'s release page. The text is
// display-only markdown with no install authority; installation still requires the signed manifest.
async function fetchReleaseNotes(http, version) {
    if (!parseVersion(version)) return { ok: false, error: "invalid release version" };
    try {
        const bytes = await fetchBytes(http, RELEASES_URL + version, MAX_RELEASE_NOTES_BYTES);
        let text;
        try {
            text = new TextDecoder("utf-8").decode(bytes);
        } catch {
            return { ok: false, error: "release notes are not UTF-8" };
        }
        return parseReleaseNotes(text, version);
    } catch (error) {
        return { ok: false, error: String(error && error.message ? error.message : error) };
    }
}

// The fixed PowerShell command. Only the validated version and SHA-256 from the signed
// manifest are inserted; the URL is rebuilt from the pinned project and version. The archive
// must hash to the signed value before extraction. Each version is staged in its own folder
// and the installer switches the opencode.json registration to it, so a running OpenCode keeps
// using the previous version (and its locked native addon) until the user restarts.
function buildUpdateScript(version, sha256) {
    if (!parseVersion(version)) throw new Error("invalid update version");
    if (!/^[0-9a-f]{64}$/.test(String(sha256 || ""))) throw new Error("invalid update checksum");
    const url = ARCHIVE_BASE + "/" + version + "/opencode-infinite-plugin-" + version + ".zip";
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
    ];
    return lines.join("\r\n");
}

// Single-quote a value for POSIX sh. Only validated values (version, lowercase hex SHA-256,
// and the URL rebuilt from them) pass through here, but quoting costs nothing.
function shSingleQuoted(value) {
    return "'" + String(value).replace(/'/g, "'\\''") + "'";
}

// The POSIX sh twin of buildUpdateScript, for Linux/macOS. Same trust boundary: only the
// validated version and SHA-256 from the signed manifest are inserted, the URL is rebuilt
// from the pinned project and version, and the archive must hash to the signed value before
// extraction. Each version is staged in its own folder and the registration is switched to
// it, so a running OpenCode keeps using the previous version until restart. The staged
// installer is install.sh --skip-build when the archive carries a prebuilt sidecar for this
// OS/arch, and install.sh (which builds with cargo) otherwise; both refuse to run on a
// mismatch. Mirrors buildShellUpdateScript in src/update.ts; keep the two in sync.
function buildShellUpdateScript(version, sha256) {
    if (!parseVersion(version)) throw new Error("invalid update version");
    if (!/^[0-9a-f]{64}$/.test(String(sha256 || ""))) throw new Error("invalid update checksum");
    const url = ARCHIVE_BASE + "/" + version + "/opencode-infinite-plugin-" + version + ".zip";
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
    ];
    return lines.join("\n") + "\n";
}

function utf16leBase64(text) {
    const bytes = new Uint8Array(text.length * 2);
    for (let i = 0; i < text.length; i++) {
        const code = text.charCodeAt(i);
        bytes[i * 2] = code & 255;
        bytes[i * 2 + 1] = (code >>> 8) & 255;
    }
    let bin = "";
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin);
}

function startUpdate(processService, version, sha256) {
    throw new Error("Self-update is disabled in this hardened build.");
    if (!processService || typeof processService.Spawn !== "function") {
        throw new Error("host Process service is unavailable");
    }
    // Linux/macOS Desktop: drive POSIX sh through the same Process service. The host
    // service decides what it can spawn; where it cannot launch a shell, Spawn throws and
    // the caller surfaces it (TUI/server updater in src/update.ts stays the fallback).
    const platform = typeof process !== "undefined" && process && process.platform ? process.platform : "";
    if (platform && platform !== "win32") {
        return processService.Spawn({
            program: "/bin/sh",
            args: ["-s"],
            stdin: buildShellUpdateScript(version, sha256),
            detached: true,
        });
    }
    const script = buildUpdateScript(version, sha256);
    const encoded = utf16leBase64(script);
    return processService.Spawn({
        program: "powershell.exe",
        args: [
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
        detached: true,
    });
}

module.exports = {
    VERSION,
    MANIFEST_URL,
    SIGNATURE_URL,
    ARCHIVE_BASE,
    RELEASES_URL,
    RELEASE_WEB_BASE,
    PUBLIC_MODULUS_HEX,
    PUBLIC_EXPONENT,
    sha256Hex,
    parseVersion,
    compareVersions,
    verifySignatureWithKey,
    verifySignedManifest,
    parseManifest,
    checkForUpdate,
    releaseTag,
    releaseUrl,
    parseReleaseNotes,
    fetchReleaseNotes,
    buildUpdateScript,
    buildShellUpdateScript,
    startUpdate,
};
