import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { resolve } from "node:path";

const require = createRequire(import.meta.url);
const update = require("../gui/update.js");

const root = resolve(import.meta.dir, "..", "..");
const manifestBytes = new Uint8Array(readFileSync(resolve(root, "plugin-update.json")));
const signatureBytes = new Uint8Array(readFileSync(resolve(root, "plugin-update.json.sig")));

describe("plugin updater", () => {
    test("sha256 matches Node vectors", () => {
        expect(update.sha256Hex("")).toBe("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        expect(update.sha256Hex("abc")).toBe("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        expect(update.sha256Hex("a".repeat(1000))).toBe("41edece42d63e8d9bf515a9ba6932e1c20cbc9f5a5d134645adb5db1b9737ea3");
    });

    test("version comparison", () => {
        expect(update.compareVersions("0.7.3", "0.7.2")).toBe(1);
        expect(update.compareVersions("0.7.2", "0.7.2")).toBe(0);
        expect(update.compareVersions("0.6.9", "0.7.2")).toBe(-1);
        expect(update.parseVersion("v0.7.2")).toBeNull();
        expect(update.parseVersion("0.7.2.1")).toBeNull();
    });

    test("verifies the signed repository manifest and rejects tampering", () => {
        const verified = update.verifySignedManifest(manifestBytes, signatureBytes);
        expect(verified.ok).toBe(true);
        // The fixture is the last published signed release; a local version bump is only
        // signed on publish, so the manifest version can lag update.VERSION.
        expect(verified.manifest.version).toMatch(/^\d+\.\d+\.\d+$/);
        expect(verified.manifest.archive).toBe(`opencode-infinite-plugin-${verified.manifest.version}.zip`);

        const tamperedManifest = new Uint8Array(manifestBytes);
        tamperedManifest[10] ^= 1;
        expect(update.verifySignedManifest(tamperedManifest, signatureBytes).ok).toBe(false);

        const tamperedSignature = new Uint8Array(signatureBytes);
        tamperedSignature[0] = tamperedSignature[0] === 65 ? 66 : 65;
        expect(update.verifySignedManifest(manifestBytes, tamperedSignature).ok).toBe(false);
        expect(update.verifySignedManifest(manifestBytes, new Uint8Array(0)).ok).toBe(false);
    });

    test("update check offers only a newer verified manifest", async () => {
        const http = {
            async FetchAsync(request: { url: string }) {
                if (request.url === update.MANIFEST_URL) return { ok: true, status: 200, bytes: manifestBytes };
                if (request.url === update.SIGNATURE_URL) return { ok: true, status: 200, bytes: signatureBytes };
                return { ok: false, status: 404 };
            },
        };
    const same = await update.checkForUpdate(http, verifiedVersion());
    expect(same.ok).toBe(true);
    expect(same.available).toBe(false);

        const older = await update.checkForUpdate(http, "0.0.1");
        expect(older.ok).toBe(true);
        expect(older.available).toBe(true);
        expect(older.available && older.sha256).toBe(verifiedSha());

        const badHttp = {
            async FetchAsync(request: { url: string }) {
                if (request.url === update.MANIFEST_URL) return { ok: true, status: 200, bytes: manifestBytes };
                return { ok: true, status: 200, bytes: new Uint8Array(Buffer.from("AAAA")) };
            },
        };
        const bad = await update.checkForUpdate(badHttp, "0.0.1");
        expect(bad.ok).toBe(false);
    });

    test("release notes are validated and fetched for the matching tag", async () => {
        expect(update.releaseTag("0.8.0")).toBe("plugin-v0.8.0");
        expect(update.releaseUrl("0.8.0")).toBe("https://gitlab.com/jekooo/opencode-infinite/-/releases/plugin-v0.8.0");
        expect(() => update.releaseTag("bad")).toThrow();
        expect(() => update.releaseUrl("0.8.0.1")).toThrow();

        const body = JSON.stringify({
            tag_name: "plugin-v0.8.0",
            name: "OpenCode Infinite plugin v0.8.0",
            released_at: "2026-12-27T18:00:00.000Z",
            description: "## What's in 0.8.0\n- usage dashboard",
        });
        const parsed = update.parseReleaseNotes(body, "0.8.0");
        expect(parsed.ok).toBe(true);
        expect(parsed.notes.tag).toBe("plugin-v0.8.0");
        expect(parsed.notes.description).toContain("usage dashboard");
        expect(parsed.notes.url).toBe("https://gitlab.com/jekooo/opencode-infinite/-/releases/plugin-v0.8.0");

        expect(update.parseReleaseNotes('{"tag_name":"plugin-v0.8.1","description":"x"}', "0.8.0").ok).toBe(false);
        expect(update.parseReleaseNotes('{"tag_name":"plugin-v0.8.0","description":"  "}', "0.8.0").ok).toBe(false);
        expect(update.parseReleaseNotes("not json", "0.8.0").ok).toBe(false);
        expect(update.parseReleaseNotes(body, "bad").ok).toBe(false);

        const seen: string[] = [];
        const http = {
            async FetchAsync(request: { url: string }) {
                seen.push(request.url);
                return { ok: true, status: 200, text: body };
            },
        };
        const fetched = await update.fetchReleaseNotes(http, "0.8.0");
        expect(fetched.ok).toBe(true);
        expect(fetched.notes.name).toBe("OpenCode Infinite plugin v0.8.0");
        expect(fetched.notes.description).toContain("What's in 0.8.0");
        expect(seen).toEqual([update.RELEASES_URL + "0.8.0"]);
        expect((await update.fetchReleaseNotes({}, "bad")).ok).toBe(false);
    });

    test("update script embeds only validated version and checksum", () => {
        const hash = "a".repeat(64);
        const script = update.buildUpdateScript("0.7.3", hash);
        expect(script).toContain("$version='0.7.3'");
        expect(script).toContain(`$want='${hash}'`);
        expect(script).toContain("opencode-infinite-plugin-0.7.3.zip");
        expect(script).toContain("-SkipBuild");
        expect(script).toContain("Set-PluginRegistration (Join-Path $stage 'plugin')");
        expect(script).toContain("Previous '+$version+' folder is in use; installing to '+$stage");
        expect(script).not.toContain("install-release.ps1");
        expect(() => update.buildUpdateScript("0.7.3'; calc", hash)).toThrow();
        expect(() => update.buildUpdateScript("0.7.3", "not-a-hash")).toThrow();
    });

    test("shell update script embeds only validated version and checksum", () => {
        const hash = "a".repeat(64);
        const script = update.buildShellUpdateScript("0.7.3", hash);
        expect(script.startsWith("#!/bin/sh")).toBe(true);
        expect(script).toContain(`version='0.7.3'`);
        expect(script).toContain(`want='${hash}'`);
        expect(script).toContain("opencode-infinite-plugin-0.7.3.zip");
        expect(script).toContain("install.sh");
        expect(script).toContain("--skip-build");
        expect(script).toContain("sha256sum");
        expect(script).toContain("opencode-infinite-plugin");
        expect(script).not.toContain("install.ps1");
        expect(script).not.toContain("powershell");
        expect(() => update.buildShellUpdateScript("0.7.3'; calc", hash)).toThrow();
        expect(() => update.buildShellUpdateScript("0.7.3", "not-a-hash")).toThrow();
        expect(() => update.buildShellUpdateScript("0.7.3", "A".repeat(64))).toThrow();
    });
});

function verifiedSha(): string {
  const verified = update.verifySignedManifest(manifestBytes, signatureBytes);
  return verified.manifest.sha256;
}

function verifiedVersion(): string {
  const verified = update.verifySignedManifest(manifestBytes, signatureBytes);
  return verified.manifest.version;
}
