import { describe, expect, test } from "bun:test"
import { readFileSync } from "node:fs"
import { resolve } from "node:path"
import {
  MANIFEST_URL,
  PUBLIC_EXPONENT,
  PUBLIC_MODULUS_HEX,
  SIGNATURE_URL,
  VERSION,
  buildUpdateScript,
  checkForUpdate,
  compareVersions,
  fetchReleaseNotes,
  parseManifest,
  parseReleaseNotes,
  parseVersion,
  sha256Hex,
  verifySignatureWithKey,
  verifySignedManifest,
  type FetchLike,
} from "../src/update"
import { panelLines } from "../src/panellines"

// Port parity with gui/update.js (Desktop test/update.test.ts). The signed manifest in the repo
// root is the fixture: verification must accept it and reject any tampering.

const root = resolve(import.meta.dir, "..", "..")
const manifestBytes = new Uint8Array(readFileSync(resolve(root, "plugin-update.json")))
const signatureBytes = new Uint8Array(readFileSync(resolve(root, "plugin-update.json.sig")))

const fakeGitLab: FetchLike = async (url) => {
  if (url === MANIFEST_URL) return new Response(manifestBytes, { status: 200 })
  if (url === SIGNATURE_URL) return new Response(signatureBytes, { status: 200 })
  return new Response("nope", { status: 404 })
}

describe("tui updater (src/update.ts)", () => {
  test("sha256 matches known vectors", () => {
    expect(sha256Hex("")).toBe("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
    expect(sha256Hex("abc")).toBe("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    expect(sha256Hex("a".repeat(1000))).toBe("41edece42d63e8d9bf515a9ba6932e1c20cbc9f5a5d134645adb5db1b9737ea3")
  })

  test("version comparison", () => {
    expect(compareVersions("0.7.3", "0.7.2")).toBe(1)
    expect(compareVersions("0.7.2", "0.7.2")).toBe(0)
    expect(compareVersions("0.6.9", "0.7.2")).toBe(-1)
    expect(compareVersions("v0.7.2", "0.7.2")).toBeNull()
    expect(parseVersion("0.7.2.1")).toBeNull()
    expect(parseVersion("v0.7.2")).toBeNull()
  })

  test("verifies the signed repository manifest and rejects tampering", () => {
 const verified = verifySignedManifest(manifestBytes, signatureBytes)
 expect(verified.ok).toBe(true)
 if (!verified.ok) return
 // The fixture is the last published signed release; a local bump is signed only on
 // publish, so the manifest version can lag VERSION.
 expect(verified.manifest.version).toMatch(/^\d+\.\d+\.\d+$/)
 expect(verified.manifest.archive).toBe(`opencode-infinite-plugin-${verified.manifest.version}.zip`)
    // The embedded trust anchor must be the real RSA-3072 key (768 hex chars, exponent 65537).
    expect(PUBLIC_MODULUS_HEX.length).toBe(768)
    expect(PUBLIC_EXPONENT).toBe(65537)

    const tamperedManifest = new Uint8Array(manifestBytes)
    tamperedManifest[10] ^= 1
    expect(verifySignedManifest(tamperedManifest, signatureBytes).ok).toBe(false)

    const tamperedSignature = new Uint8Array(signatureBytes)
    tamperedSignature[0] = tamperedSignature[0] === 65 ? 66 : 65
    expect(verifySignedManifest(manifestBytes, tamperedSignature).ok).toBe(false)
    expect(verifySignedManifest(manifestBytes, new Uint8Array(0)).ok).toBe(false)

    // Direct key verification path agrees with the manifest-level check.
    const sig = Buffer.from(new TextDecoder().decode(signatureBytes).replace(/\s+/g, ""), "base64")
    expect(verifySignatureWithKey(manifestBytes, sig, PUBLIC_MODULUS_HEX, PUBLIC_EXPONENT)).toBe(true)
    expect(verifySignatureWithKey(tamperedManifest, sig, PUBLIC_MODULUS_HEX, PUBLIC_EXPONENT)).toBe(false)
  })

  test("parseManifest validates the schema-1 fields", () => {
    const good = JSON.stringify({
      schema: 1,
      version: "0.8.0",
      archive: "opencode-infinite-plugin-0.8.0.zip",
      sha256: "a".repeat(64),
      size: 123,
    })
    expect(parseManifest(good).ok).toBe(true)
    expect(parseManifest("not json").ok).toBe(false)
    expect(parseManifest(JSON.stringify({ schema: 2 })).ok).toBe(false)
    expect(
      parseManifest(
        JSON.stringify({ schema: 1, version: "0.8.0", archive: "evil.zip", sha256: "a".repeat(64), size: 1 }),
      ).ok,
    ).toBe(false)
    expect(
      parseManifest(
        JSON.stringify({ schema: 1, version: "0.8.0", archive: "opencode-infinite-plugin-0.8.0.zip", sha256: "zz", size: 1 }),
      ).ok,
    ).toBe(false)
  })

  test("update check offers only a newer verified manifest", async () => {
    const verified = verifySignedManifest(manifestBytes, signatureBytes)
    if (!verified.ok) throw new Error("fixture manifest must verify")
    const same = await checkForUpdate(fakeGitLab, verified.manifest.version)
    expect(same.ok).toBe(true)
    if (same.ok) expect(same.available).toBe(false)

    const older = await checkForUpdate(fakeGitLab, "0.7.0")
    expect(older.ok).toBe(true)
    if (older.ok && older.available) {
      expect(older.version).toBe(verified.manifest.version)
      expect(older.sha256).toMatch(/^[0-9a-f]{64}$/)
    } else {
      throw new Error("expected an available update for an older current version")
    }

    const bad = await checkForUpdate(async () => new Response("nope", { status: 404 }), VERSION)
    expect(bad.ok).toBe(false)
  })

  test("release notes are validated and fetched for the matching tag", async () => {
    const payload = JSON.stringify({
      tag_name: "plugin-v0.9.0",
      name: "OpenCode Infinite plugin v0.9.0",
      released_at: "2026-01-01T00:00:00Z",
      description: "Notes",
    })
    const parsed = parseReleaseNotes(payload, "0.9.0")
    expect(parsed.ok).toBe(true)
    if (parsed.ok) {
      expect(parsed.notes.tag).toBe("plugin-v0.9.0")
      expect(parsed.notes.url).toContain("plugin-v0.9.0")
    }
    expect(parseReleaseNotes(payload, "0.8.0").ok).toBe(false)
    expect(parseReleaseNotes("not json", "0.9.0").ok).toBe(false)

    const fetched = await fetchReleaseNotes(
      async () => new Response(payload, { status: 200 }),
      "0.9.0",
    )
    expect(fetched.ok).toBe(true)
  })

  test("update script embeds only validated version and checksum", () => {
    const verified = verifySignedManifest(manifestBytes, signatureBytes)
    if (!verified.ok) throw new Error("fixture manifest must verify")
    const hash = verified.manifest.sha256
    const script = buildUpdateScript("0.7.3", hash)
    expect(script).toContain("$version='0.7.3'")
    expect(script).toContain(`$want='${hash}'`)
    expect(script).toContain("packages/generic/opencode-infinite-plugin/0.7.3/opencode-infinite-plugin-0.7.3.zip")
    expect(script).toContain("-SkipBuild")
    expect(script).toContain("Set-PluginRegistration (Join-Path $stage 'plugin')")
    expect(script).toContain("Previous '+$version+' folder is in use; installing to '+$stage")
    expect(script).not.toContain("install-release.ps1")
    expect(() => buildUpdateScript("0.7.3'; calc", hash)).toThrow()
    expect(() => buildUpdateScript("0.7.3", "not-a-hash")).toThrow()
  })

  test("panelLines stays quiet without an update and announces one when available", () => {
    const status = {
      ok: true,
      mode: "AUTO",
      active: "WARP",
      ip: "1.2.3.4",
      proxy: null,
      rotating: false,
      recovering: false,
      burned: 2,
      warp: true,
      warp_direct: true,
      tor: false,
      options: { auto: true, attempts: 30 },
    }
    expect(panelLines(status).join("\n")).not.toContain("update")
    expect(panelLines(status, undefined, { available: true, version: "0.9.0" }).join("\n")).toContain(
      "update 0.9.0 available",
    )
    expect(panelLines(status, undefined, { available: true, version: "0.9.0" }).join("\n")).toContain("/infinite update")
    expect(panelLines(status, undefined, { available: false, version: "0.9.0" }).join("\n")).not.toContain("update")
    expect(panelLines(null, undefined, { available: true, version: "0.9.0" }).join("\n")).toContain(
      "update 0.9.0 available",
    )
  })
})
