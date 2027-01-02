// Pure formatting helpers for the TUI Infinite panel/dialogs.
// Kept free of host imports (@opencode/plugin/tui, solid-js, @opentui) so the
// logic can be unit-tested with plain `bun test` without the OpenCode host.

export type OptionsLite = {
  auto?: boolean
  attempts?: number
  rotateForever?: boolean
  autoResumeGoal?: boolean
  autoRoute?: boolean
  warpStable?: boolean
  failClosed?: boolean
  chainProxiesViaWarp?: boolean
}

export type StatusLite = {
  ok?: boolean
  mode: string
  active: string
  ip: string
  proxy: string | null
  rotating: boolean
  recovering: boolean
  burned: number
  blocked?: boolean
  options?: OptionsLite
}

export type TokensPayload = {
  ok?: boolean
  allTime?: { input?: number; output?: number; reasoning?: number; cacheRead?: number; cacheWrite?: number; total?: number }
  ip?: string
  ipTokens?: { input?: number; output?: number; reasoning?: number; cacheRead?: number; cacheWrite?: number; total?: number }
  ipCount?: number
  limitEvents?: { at?: number; kind?: string; recoveryMs?: number | null }[]
  openLimitEvents?: number
  latestRecoveryMs?: number | null
  avgRecoveryMs?: number | null
  perExit?: { ip?: string; total?: number; tokens?: number }[]
}

export type UsagePayloadLite = {
  ok?: boolean
  totals?: { requests?: number; tokens?: number; input?: number; output?: number; reasoning?: number; cacheRead?: number; cacheWrite?: number }
  models?: { model?: string; provider?: string; tokens?: number; requests?: number }[]
}

export const fmt = (n: unknown): string => {
  const v = typeof n === "number" && Number.isFinite(n) ? n : 0
  if (v >= 1_000_000_000) return `${(v / 1_000_000_000).toFixed(2)}B`
  if (v >= 1_000_000) return `${(v / 1_000_000).toFixed(2)}M`
  if (v >= 1_000) return `${(v / 1_000).toFixed(1)}k`
  return `${Math.round(v)}`
}

export function tokensText(t: TokensPayload | null, u?: UsagePayloadLite | null): string {
  if (!t) return "infinite: sidecar did not answer (/tokens)"
  const a = t.allTime || {}
  const ipT = t.ipTokens || {}
  const lines = [
    `total tokens (all time): ${fmt(a.total)}  (in ${fmt(a.input)} · out ${fmt(a.output)} · reasoning ${fmt(a.reasoning)} · cache read ${fmt(a.cacheRead)}${a.cacheWrite ? ` · cache write ${fmt(a.cacheWrite)}` : ""})`,
  ]
  lines.push(
    `current exit ${t.ip || "unknown"}: ${fmt(ipT.total)} tokens  (exits used: ${t.ipCount ?? "?"} · open limit events: ${t.openLimitEvents ?? 0})`,
  )
  if (t.latestRecoveryMs != null || t.avgRecoveryMs != null) {
    lines.push(
      `recovery: latest ${t.latestRecoveryMs != null ? `${Math.round(t.latestRecoveryMs)} ms` : "-"} · avg ${t.avgRecoveryMs != null ? `${Math.round(t.avgRecoveryMs)} ms` : "-"}`,
    )
  }
  const exits = Array.isArray(t.perExit) ? t.perExit.slice(0, 8) : []
  if (exits.length) {
    lines.push("", "tokens per exit (top):")
    for (const e of exits) lines.push(`  ${e.ip || "?"}  ${fmt(e.total ?? e.tokens)}`)
  }
  const events = Array.isArray(t.limitEvents) ? t.limitEvents.slice(-6).reverse() : []
  if (events.length) {
    lines.push("", "latest limit events:")
    for (const ev of events) {
      const when = typeof ev.at === "number" ? new Date(ev.at).toLocaleString() : "?"
      lines.push(`  ${when}  ${ev.kind || "limit"}${ev.recoveryMs != null ? `  recovered in ${Math.round(ev.recoveryMs)} ms` : ""}`)
    }
  }
  if (u && u.ok && u.totals) {
    lines.push(
      "",
      `OpenCode usage (30d): ${fmt(u.totals.tokens)} tokens · ${u.totals.requests ?? 0} requests (in ${fmt(u.totals.input)} · out ${fmt(u.totals.output)} · reasoning ${fmt(u.totals.reasoning)} · cache ${fmt(u.totals.cacheRead)})`,
    )
    const models = Array.isArray(u.models) ? u.models.slice(0, 5) : []
    if (models.length) {
      lines.push("top models:")
      for (const m of models) lines.push(`  ${m.model || "?"} (${m.provider || "?"})  ${fmt(m.tokens)} · ${m.requests ?? 0} req`)
    }
  }
  return lines.join("\n")
}

export type UpdateNotice = { available: boolean; version?: string } | null | undefined

export function panelLines(s: StatusLite | null, totalTokens?: number, update?: UpdateNotice): string[] {
  const notice =
    update?.available && update.version
      ? [`update ${update.version} available — /infinite update`]
      : []
  if (!s) return ["sidecar down", ...notice]
  const o = s.options || {}
  const engine =
    s.mode === "AUTO" && s.active && s.active !== "AUTO"
      ? `/${s.active === "NONE" ? "direct" : s.active.toLowerCase()}`
      : s.active && s.active !== s.mode
        ? `/${s.active.toLowerCase()}`
        : ""
  const lines = [
    `mode: ${s.mode}${engine}`,
    `exit: ${s.blocked ? "blocked" : s.ip || (s.active === "NONE" ? "direct" : "no exit yet")}`,
    `proxy: ${s.proxy ?? "(direct)"}`,
    `auto-rotate: ${o.auto === false ? "off" : "on"} · attempts ${o.attempts ?? 15}`,
    `burned exits: ${s.burned}`,
  ]
  if (s.rotating) lines.push("rotating…")
  if (s.recovering) lines.push("recovering…")
  if (totalTokens != null) lines.push(`tokens: ${fmt(totalTokens)}`)
  lines.push(...notice)
  return lines
}
