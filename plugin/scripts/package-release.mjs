// Packages a plugin release: zip -> SHA256SUMS -> signed plugin-update.json(.sig) -> optional GitLab publish.
// Usage: node plugin/scripts/package-release.mjs [--version x.y.z] [--key key.pem] [--out-dir dir] [--no-sign] [--allow-missing-binaries] [--publish] [--description text]
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, readdirSync, statSync, writeFileSync } from "node:fs";
import { deflateRawSync } from "node:zlib";
import { homedir } from "node:os";
import { basename, dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(here, "..", "..");
const pluginRoot = resolve(here, "..");
const PROJECT_ID = "88367491";
const API = (process.env.GITLAB_API_URL || "https://gitlab.com/api/v4").replace(/\/$/, "");

// layout of the published plugin-v0.8.0 zip: agents/ + plugin/, minus the Tor
// pluggable transports (dropped on purpose, see commit 7ee68995: tor_proxy.rs
// writes a torrc without ClientTransportPlugin/bridges, so they were never used).
const OBSOLETE_PREFIXES = ["plugin/sidecar/bin/tor/pluggable_transports/"];
const REQUIRED_BINARIES = [
    "plugin/sidecar/bin/infinite-sidecar.exe",
    "plugin/sidecar/bin/tor/tor.exe",
    "plugin/sidecar/bin/psiphon-tunnel-core.exe",
    "plugin/native/deepai-machine-rs/deepai_machine_rs.node",
];

const BOOL_FLAGS = new Set(["publish", "no-sign", "allow-missing-binaries"]);
function parseArgs(argv) {
    const out = {};
    for (let i = 0; i < argv.length; i++) {
        const arg = argv[i];
        if (!arg.startsWith("--")) continue;
        const key = arg.slice(2);
        if (BOOL_FLAGS.has(key)) { out[key] = true; continue; }
        const value = argv[i + 1];
        if (!value || value.startsWith("--")) throw new Error(`missing value for --${key}`);
        out[key] = value;
        i++;
    }
    return out;
}

// --- minimal deterministic zip writer (no deps, no zip64: releases are far below the limits) ---
const CRC_TABLE = Array.from({ length: 256 }, (_, n) => {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    return c >>> 0;
});
function crc32(buf) {
    let crc = 0xffffffff;
    for (const byte of buf) crc = CRC_TABLE[(crc ^ byte) & 0xff] ^ (crc >>> 8);
    return (crc ^ 0xffffffff) >>> 0;
}
// fixed DOS date (1980-01-01) so the same tree always produces the same zip bytes/sha256
const DOS_TIME = 0, DOS_DATE = 0x21;
function zipFiles(files) {
    const chunks = [], central = [];
    let offset = 0;
    for (const { name, data } of files) {
        const nameBytes = Buffer.from(name, "utf8");
        const compressed = deflateRawSync(data, { level: 9 });
        const crc = crc32(data);
        const local = Buffer.alloc(30);
        local.writeUInt32LE(0x04034b50, 0);
        local.writeUInt16LE(20, 4); // version needed
        local.writeUInt16LE(0x800, 6); // UTF-8 filename flag
        local.writeUInt16LE(8, 8); // deflate
        local.writeUInt16LE(DOS_TIME, 10);
        local.writeUInt16LE(DOS_DATE, 12);
        local.writeUInt32LE(crc, 14);
        local.writeUInt32LE(compressed.length, 18);
        local.writeUInt32LE(data.length, 22);
        local.writeUInt16LE(nameBytes.length, 26);
        chunks.push(local, nameBytes, compressed);

        const cd = Buffer.alloc(46);
        cd.writeUInt32LE(0x02014b50, 0);
        cd.writeUInt16LE(20, 4); // version made by
        cd.writeUInt16LE(20, 6); // version needed
        cd.writeUInt16LE(0x800, 8);
        cd.writeUInt16LE(8, 10);
        cd.writeUInt16LE(DOS_TIME, 12);
        cd.writeUInt16LE(DOS_DATE, 14);
        cd.writeUInt32LE(crc, 16);
        cd.writeUInt32LE(compressed.length, 20);
        cd.writeUInt32LE(data.length, 24);
        cd.writeUInt16LE(nameBytes.length, 28);
        cd.writeUInt32LE(offset, 42);
        central.push(cd, nameBytes);
        offset += local.length + nameBytes.length + compressed.length;
    }
    const centralSize = central.reduce((n, b) => n + b.length, 0);
    const end = Buffer.alloc(22);
    end.writeUInt32LE(0x06054b50, 0);
    end.writeUInt16LE(files.length, 8);
    end.writeUInt16LE(files.length, 10);
    end.writeUInt32LE(centralSize, 12);
    end.writeUInt32LE(offset, 16);
    return Buffer.concat([...chunks, ...central, end]);
}

function collectFiles() {
    const files = [];
    const walk = (dir) => {
        for (const entry of readdirSync(dir, { withFileTypes: true })) {
            const full = join(dir, entry.name);
            if (entry.isDirectory()) {
                if (entry.name !== "node_modules" && entry.name !== "target") walk(full);
            } else if (entry.isFile() && !entry.name.endsWith(".log")) {
                files.push(full);
            }
        }
    };
    walk(join(repoRoot, "agents"));
    walk(pluginRoot);
    return files
        .map((full) => full.slice(repoRoot.length + 1).split("\\").join("/"))
        .filter((rel) => !OBSOLETE_PREFIXES.some((p) => rel.startsWith(p)))
        .sort();
}

async function gitlab(method, path, body) {
    const token = process.env.GITLAB_TOKEN;
    if (!token) throw new Error("GITLAB_TOKEN is not set (needed for --publish)");
    const res = await fetch(`${API}/projects/${PROJECT_ID}${path}`, {
        method,
        headers: { "PRIVATE-TOKEN": token, ...(typeof body === "string" ? { "Content-Type": "application/json" } : {}) },
        body,
    });
    if (!res.ok) throw new Error(`GitLab ${method} ${path} failed: ${res.status} ${await res.text()}`);
    return res;
}

async function main() {
    const args = parseArgs(process.argv.slice(2));
    const pkg = JSON.parse(readFileSync(join(pluginRoot, "package.json"), "utf8"));
    const version = String(args.version || pkg.version || "").trim();
    if (!/^\d+\.\d+\.\d+$/.test(version)) throw new Error(`invalid version: ${version}`);
    const archive = `opencode-infinite-plugin-${version}.zip`;
    const outDir = resolve(args["out-dir"] || repoRoot);
    mkdirSync(outDir, { recursive: true });

    const missing = REQUIRED_BINARIES.filter((rel) => !existsSync(join(repoRoot, rel)));
    if (missing.length) {
        const list = missing.map((m) => `  - ${m}`).join("\n");
        if (!args["allow-missing-binaries"]) {
            throw new Error(
                `missing required binaries:\n${list}\n` +
                `they are git-ignored build/staging artifacts: run plugin/install.ps1 (builds the sidecar, ` +
                `stages tor/psiphon; WARP is built into the sidecar) and build the native addon first, or pass --allow-missing-binaries to pack anyway.`,
            );
        }
        console.error(`warning: packing without:\n${list}`);
    }

    const files = collectFiles().map((rel) => ({ name: rel, data: readFileSync(join(repoRoot, rel)) }));
    const zip = zipFiles(files);
    const zipPath = join(outDir, archive);
    writeFileSync(zipPath, zip);
    const sha256 = createHash("sha256").update(zip).digest("hex");
    console.log(`packed ${archive} v${version}: ${files.length} files, ${zip.length} bytes`);
    console.log(`  sha256: ${sha256}`);

    // SHA256SUMS in outDir: replace this archive's line, keep any others
    const sumsPath = join(outDir, "SHA256SUMS");
    const sums = existsSync(sumsPath) ? readFileSync(sumsPath, "utf8").split(/\r?\n/).filter(Boolean) : [];
    const line = `${sha256}  ${archive}`;
    const idx = sums.findIndex((l) => l.trimEnd().endsWith(`  ${archive}`));
    if (idx >= 0) sums[idx] = line; else sums.push(line);
    writeFileSync(sumsPath, `${sums.join("\n")}\n`);
    console.log(`  wrote:  ${sumsPath}`);

    if (!args["no-sign"]) {
        const keyCandidates = [
            args.key,
            process.env.OPENCODE_INFINITE_RELEASE_KEY,
            join(homedir(), ".config", "opencode-infinite-release-key.pem"),
            join(homedir(), ".config", "opencode-infinite", "plugin-release-key.pem"),
        ].filter(Boolean);
        const keyPath = keyCandidates.find((p) => existsSync(resolve(p)));
        if (!keyPath) {
            throw new Error(
                `no release key found (looked in: ${keyCandidates.map((p) => resolve(p)).join(", ")}); ` +
                `pass --key, set OPENCODE_INFINITE_RELEASE_KEY, or pass --no-sign to skip signing on purpose. Archive and SHA256SUMS were written, plugin-update.json was NOT touched.`,
            );
        }
        execFileSync("node", [
            join(pluginRoot, "scripts", "sign-update.mjs"),
            "--zip", zipPath,
            "--version", version,
            "--key", resolve(keyPath),
            "--out", join(outDir, "plugin-update.json"),
        ], { stdio: "inherit" });
    }

    if (args.publish) {
        const url = `${API}/projects/${PROJECT_ID}/packages/generic/opencode-infinite-plugin/${version}/${archive}`;
        await gitlab("PUT", `/packages/generic/opencode-infinite-plugin/${version}/${archive}`, zip);
        console.log(`uploaded ${archive} to the package registry`);
        const body = JSON.stringify({
            tag_name: `plugin-v${version}`,
            name: `OpenCode Infinite plugin v${version}`,
            description: args.description || `OpenCode Infinite plugin v${version}.\n\nsha256: ${sha256}`,
            assets: { links: [{ name: archive, url: url.replace(`${API}/`, "https://gitlab.com/api/v4/"), link_type: "package" }] },
        });
        await gitlab("POST", "/releases", body);
        console.log(`created release plugin-v${version}`);
    }
}

main().catch((err) => { console.error(err.message || err); process.exit(1); });
