import { describe, expect, test } from "bun:test"
import { panelLines, tokensText } from "../src/panellines"

describe("tui panel helpers", () => {
  test("panelLines shows the essentials and totals", () => {
    const lines = panelLines(
      {
        ok: true,
        mode: "AUTO",
        active: "WARP",
        ip: "1.2.3.4",
        proxy: null,
        rotating: false,
        recovering: false,
        burned: 2,
        warp: true,
        tor: false,
        options: { auto: true, attempts: 30 },
      },
      12_500_000,
    )
    expect(lines[0]).toContain("mode: AUTO")
    expect(lines.join("\n")).toContain("exit: 1.2.3.4")
    expect(lines.join("\n")).toContain("proxy: (direct)")
    expect(lines.join("\n")).toContain("tokens: 12.50M")
    expect(lines.join("\n")).toContain("burned exits: 2")
  })

  test("panelLines handles a down sidecar", () => {
    expect(panelLines(null)).toEqual(["sidecar down"])
  })

  test("tokensText formats totals, per-exit and events", () => {
    const text = tokensText({
      ok: true,
      allTime: { total: 2_000_000, input: 1_000_000, output: 500_000, reasoning: 100_000, cacheRead: 400_000 },
      ip: "unknown",
      ipTokens: { total: 69_000_000 },
      ipCount: 5,
      openLimitEvents: 4,
      latestRecoveryMs: 1200,
      avgRecoveryMs: 900,
      perExit: [{ ip: "9.9.9.9", total: 42_000_000 }],
      limitEvents: [{ at: 1_798_282_501_683, kind: "limit" }],
    })
    expect(text).toContain("total tokens (all time): 2.00M")
    expect(text).toContain("current exit unknown: 69.00M tokens")
    expect(text).toContain("9.9.9.9")
    expect(text).toContain("latest limit events")
  })

  test("tokensText handles a missing payload", () => {
    expect(tokensText(null)).toContain("sidecar did not answer")
  })
})
