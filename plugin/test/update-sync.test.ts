// Sync guard: src/update.ts (TUI/CLI, node:crypto) and gui/update.js (Desktop, Psychoscript)
// are deliberate duplicates of the same signed updater. Nothing structural stops them from
// diverging: each half could keep passing its own tests while verifying against a different
// trust anchor or building a different install script. This test makes any divergence a red
// build by comparing every shared constant by value and both script builders by exact output.

import { describe, expect, test } from "bun:test"
import { readFileSync } from "node:fs"
import { createRequire } from "node:module"
import { resolve } from "node:path"
import * as tui from "../src/update"

const require = createRequire(import.meta.url)
const gui = require("../gui/update.js")

const pluginDir = resolve(import.meta.dir, "..")
const guiSource = readFileSync(resolve(pluginDir, "gui", "update.js"), "utf8")
const tuiSource = readFileSync(resolve(pluginDir, "src", "update.ts"), "utf8")
const pkg = JSON.parse(readFileSync(resolve(pluginDir, "package.json"), "utf8")) as {
  version: string
}

const PINNED_PROJECT_ID = "88367491"
const PROBE_VERSION = "9.9.9"
const PROBE_SHA256 = "b".repeat(64)

function pinnedProjectId(source: string): string {
  const match = /PROJECT_ID\s*=\s*"(\d+)"/.exec(source)
  if (!match) throw new Error("PROJECT_ID pin not found")
  return match[1]
}

describe("updater sync guard (src/update.ts vs gui/update.js)", () => {
  test("trust anchor and pinned URLs are identical in both copies", () => {
    expect(tui.PUBLIC_MODULUS_HEX).toBe(gui.PUBLIC_MODULUS_HEX)
    expect(tui.PUBLIC_MODULUS_HEX).toMatch(/^[0-9a-f]{768}$/)
    expect(tui.PUBLIC_EXPONENT).toBe(gui.PUBLIC_EXPONENT)
    expect(tui.MANIFEST_URL).toBe(gui.MANIFEST_URL)
    expect(tui.SIGNATURE_URL).toBe(gui.SIGNATURE_URL)
    expect(tui.ARCHIVE_BASE).toBe(gui.ARCHIVE_BASE)
    expect(tui.RELEASES_URL).toBe(gui.RELEASES_URL)
    expect(tui.RELEASE_WEB_BASE).toBe(gui.RELEASE_WEB_BASE)
  })

  test("the GitLab project pin is the same literal in both sources and in every URL", () => {
    expect(pinnedProjectId(tuiSource)).toBe(PINNED_PROJECT_ID)
    expect(pinnedProjectId(guiSource)).toBe(PINNED_PROJECT_ID)
    for (const url of [tui.MANIFEST_URL, tui.SIGNATURE_URL, tui.ARCHIVE_BASE, tui.RELEASES_URL]) {
      expect(url).toContain(`/projects/${PINNED_PROJECT_ID}/`)
    }
    expect(tui.MANIFEST_URL).toContain("plugin-update.json/raw?ref=main")
    expect(tui.SIGNATURE_URL).toContain("plugin-update.json.sig/raw?ref=main")
  })

  test("VERSION matches package.json in both copies", () => {
    expect(tui.VERSION).toBe(pkg.version)
    expect(gui.VERSION).toBe(pkg.version)
  })

  test("buildUpdateScript produces the identical PowerShell script from the same inputs", () => {
    expect(gui.buildUpdateScript(PROBE_VERSION, PROBE_SHA256)).toBe(
      tui.buildUpdateScript(PROBE_VERSION, PROBE_SHA256),
    )
    // The probe values really land in the template (not a same-empty-string accident).
    const script = tui.buildUpdateScript(PROBE_VERSION, PROBE_SHA256)
    expect(script).toContain(`opencode-infinite-plugin-${PROBE_VERSION}.zip`)
    expect(script).toContain(PROBE_SHA256)
    expect(script).toContain("install.ps1")
  })

  test("buildShellUpdateScript produces the identical POSIX script from the same inputs", () => {
    expect(gui.buildShellUpdateScript(PROBE_VERSION, PROBE_SHA256)).toBe(
      tui.buildShellUpdateScript(PROBE_VERSION, PROBE_SHA256),
    )
    const script = tui.buildShellUpdateScript(PROBE_VERSION, PROBE_SHA256)
    expect(script).toContain(`version='${PROBE_VERSION}'`)
    expect(script).toContain(`want='${PROBE_SHA256}'`)
    expect(script).toContain("install.sh")
  })

  test("both copies reject the same invalid builder inputs", () => {
    for (const build of [gui.buildUpdateScript, tui.buildUpdateScript]) {
      expect(() => build("9.9.9'; calc", PROBE_SHA256)).toThrow()
      expect(() => build(PROBE_VERSION, "not-a-hash")).toThrow()
    }
    for (const build of [gui.buildShellUpdateScript, tui.buildShellUpdateScript]) {
      expect(() => build("9.9.9'; calc", PROBE_SHA256)).toThrow()
      expect(() => build(PROBE_VERSION, "A".repeat(64))).toThrow()
    }
  })
})
