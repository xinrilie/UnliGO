#!/usr/bin/env node
// Signs the plugin update manifest with the offline release key.
//
// Usage:
//   node plugin/scripts/sign-update.mjs --zip <opencode-infinite-plugin-x.y.z.zip> [--version x.y.z]
//
// The private key is read from --key <pem>, OPENCODE_INFINITE_RELEASE_KEY (path), or
// ~/.config/opencode-infinite/plugin-release-key.pem. It must never be committed to this repo.
// Writes plugin-update.json and plugin-update.json.sig at the repository root.

import { createHash, createPrivateKey, createPublicKey, sign } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { basename, dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(here, "..", "..");
const pluginRoot = resolve(here, "..");

function parseArgs(argv) {
    const out = {};
    for (let i = 0; i < argv.length; i++) {
        const arg = argv[i];
        if (!arg.startsWith("--")) continue;
        const key = arg.slice(2);
        const value = argv[i + 1];
        if (!value || value.startsWith("--")) throw new Error(`missing value for --${key}`);
        out[key] = value;
        i++;
    }
    return out;
}

const args = parseArgs(process.argv.slice(2));
if (!args.zip) {
    console.error("usage: node plugin/scripts/sign-update.mjs --zip <archive.zip> [--version x.y.z] [--key key.pem] [--out plugin-update.json]");
    process.exit(2);
}

const pkg = JSON.parse(readFileSync(join(pluginRoot, "package.json"), "utf8"));
const version = String(args.version || pkg.version || "").trim();
if (!/^\d+\.\d+\.\d+$/.test(version)) throw new Error(`invalid version: ${version}`);
const updaterSource = readFileSync(join(pluginRoot, "gui", "update.js"), "utf8");
const updaterVersion = /^const VERSION = "(\d+\.\d+\.\d+)";$/m.exec(updaterSource)?.[1];
if (updaterVersion !== version) {
    throw new Error(
        `version mismatch: plugin/gui/update.js has ${updaterVersion || "no VERSION"}, package.json has ${version}; bump both before signing`,
    );
}
const tomlVersion = /^version = "(\d+\.\d+\.\d+)"$/m.exec(readFileSync(join(pluginRoot, "gui", "plugin.toml"), "utf8"))?.[1];
if (tomlVersion !== version) {
    throw new Error(`version mismatch: plugin/gui/plugin.toml has ${tomlVersion || "no version"}, package.json has ${version}`);
}
const archive = `opencode-infinite-plugin-${version}.zip`;
const zipPath = resolve(args.zip);
if (!existsSync(zipPath)) throw new Error(`archive not found: ${zipPath}`);
if (basename(zipPath) !== archive) throw new Error(`archive must be named ${archive}, got ${basename(zipPath)}`);
const zip = readFileSync(zipPath);
const sha256 = createHash("sha256").update(zip).digest("hex");

const manifest = {
    schema: 1,
    version,
    archive,
    sha256,
    size: zip.length,
};
const manifestBytes = Buffer.from(`${JSON.stringify(manifest, null, 2)}\n`, "utf8");

const keyPath = resolve(
    args.key ||
        process.env.OPENCODE_INFINITE_RELEASE_KEY ||
        join(homedir(), ".config", "opencode-infinite", "plugin-release-key.pem"),
);
if (!existsSync(keyPath)) throw new Error(`release key not found: ${keyPath} (pass --key or OPENCODE_INFINITE_RELEASE_KEY)`);
const privateKey = createPrivateKey(readFileSync(keyPath, "utf8"));
if (privateKey.asymmetricKeyType !== "rsa" || (privateKey.asymmetricKeyDetails?.modulusLength || 0) < 3072) {
    throw new Error("release key must be an RSA key of at least 3072 bits");
}
const modulusBlock = /const PUBLIC_MODULUS_HEX =\s*([\s\S]*?);/.exec(updaterSource);
const embeddedModulus = modulusBlock
    ? [...modulusBlock[1].matchAll(/"([0-9a-f]+)"/g)].map((m) => m[1]).join("")
    : "";
const publicJwk = createPublicKey(privateKey).export({ format: "jwk" });
const keyModulus = Buffer.from(publicJwk.n, "base64url").toString("hex");
if (!embeddedModulus || keyModulus !== embeddedModulus) {
    throw new Error("release key does not match PUBLIC_MODULUS_HEX in plugin/gui/update.js");
}
if (publicJwk.e !== "AQAB") throw new Error("release key must use public exponent 65537");
const signature = sign("sha256", manifestBytes, privateKey).toString("base64") + "\n";

const outPath = resolve(args.out || join(repoRoot, "plugin-update.json"));
const sigPath = `${outPath}.sig`;
writeFileSync(outPath, manifestBytes);
writeFileSync(sigPath, signature, "utf8");
console.log(`signed ${archive} v${version}`);
console.log(`  sha256: ${sha256}`);
console.log(`  size:   ${zip.length}`);
console.log(`  wrote:  ${outPath}`);
console.log(`  wrote:  ${sigPath}`);
