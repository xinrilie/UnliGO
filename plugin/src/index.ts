import { readFile } from "node:fs/promises"
import { homedir } from "node:os"
import { join } from "node:path"
import { Plugin } from "@opencode/plugin"
import { setupEgressIdentity } from "./egress-identity"
import { setupPromptCacheKey } from "./prompt-cache-key"
import { InfiniteRpc } from "./rpc"
import { readControlToken } from "./control"
import { Sidecar, type Mode, type Status } from "./sidecar"
import { collectUsage } from "./usage"
import {
  observeStop,
  sharedStopState,
  stopObservationSeq,
  stopRequested,
  stopSnapshot,
  stopSnapshotValid,
  type StopSnapshot,
} from "./stop-gate"

const LIMIT = "provider.free-limit"
const RESUME_COOLDOWN_MS = 10_000
const AUTO_JB_TTL_MS = 1_000
// Just "continue": the transcript already carries the request. The engine treats a plain
// "continue" as a resume marker; admission is synthetic, so no user bubble lands in the chat.
const AUTO_RESUME_TEXT = "continue"
// The host's own goal loop resumes a session with a synthetic carrying this lead-in instead of our
// "continue" text. Both are auto resumes; only the lead-in separates it from the goal activation
// notice ("A goal is now active for this session."), which is a real turn boundary and must stay.
const GOAL_RESUME_PREFIX = "continue working toward the active goal."

type AutoJb = {
  file: string
  rendered: string
}

type SystemLike = {
  text?: string
  metadata?: unknown
}

function pathText(value: string) {
  return value.replaceAll("\\", "/")
}

function instructionMentions(system: ReadonlyArray<SystemLike>, file: string) {
  const variants = [file, pathText(file)]
  for (const part of system) {
    const rendered = (part?.metadata as { experimental?: { instructions?: unknown } } | undefined)?.experimental
      ?.instructions
    if (!Array.isArray(rendered)) continue
    for (const item of rendered) {
      const text = (item as { text?: unknown } | null)?.text
      if (typeof text !== "string") continue
      if (variants.some((variant) => text.includes(variant))) return true
      if (process.platform === "win32") {
        const lower = text.toLowerCase()
        if (variants.some((variant) => lower.includes(variant.toLowerCase()))) return true
      }
    }
  }
  return false
}

type AnyEvent = {
  type?: string
  data?: unknown
  properties?: unknown
}

function errorType(event: AnyEvent): string | undefined {
  const body = (event.data ?? event.properties) as
    | { error?: { type?: string }; sessionID?: string; session?: { id?: string } }
    | undefined
  return body?.error?.type
}

function sessionIdOf(event: AnyEvent): string | undefined {
  const body = (event.data ?? event.properties) as
    | { sessionID?: string; session?: { id?: string } }
    | undefined
  return body?.sessionID ?? body?.session?.id
}

function statusText(status: Status): string {
  const route = status.active && status.active !== status.mode ? `/${status.active}` : ""
  return [
    `mode: ${status.mode}${route}`,
    `exit: ${status.ip || status.statusIp || "(none yet)"}`,
    `proxy: ${status.proxy ?? "(direct)"}`,
    `rotating: ${status.rotating ? "yes" : "no"}`,
    `recovering: ${status.recovering ? "yes" : "no"}`,
    `attempts: ${status.options?.attempts ?? "?"}`,
    `auto-rotate on limit: ${status.options?.auto === false ? "off" : "on"}`,
    `rotate forever: ${status.options?.rotateForever ? "on" : "off"}`,
    `auto-resume goal: ${status.options?.autoResumeGoal ? "on" : "off"}`,
    `warp stable: ${status.options?.warpStable ? "on" : "off"}`,
    `fail closed: ${status.options?.failClosed ? "on" : "off"}`,
    `spent exits: ${status.burned}`,
    `gate: ${status.gate}`,
    `control: ${status.control}`,
  ].join("\n")
}

function msLabel(value: unknown): string {
  const n = Number(value)
  if (!Number.isFinite(n) || n <= 0) return "n/a"
  if (n < 1000) return `${Math.round(n)}ms`
  if (n < 60_000) return `${(n / 1000).toFixed(1)}s`
  return `${(n / 60_000).toFixed(1)}m`
}

function tokensText(t: Record<string, unknown>): string {
  const allTime = asRecord(t.allTime) ?? {}
  const lines = [
    `tokens total=${String(allTime.total ?? 0)} input=${String(allTime.input ?? 0)} output=${String(allTime.output ?? 0)} reasoning=${String(allTime.reasoning ?? 0)}`,
    `ip=${String(t.ip ?? "")} ipTotal=${String(asRecord(t.ipTokens)?.total ?? 0)} ipChanges=${String(t.ipCount ?? 0)}`,
    `openLimitEvents=${String(t.openLimitEvents ?? 0)} latestRecovery=${msLabel(t.latestRecoveryMs)} avgRecovery=${msLabel(t.avgRecoveryMs)}`,
  ]
  const perExit = Array.isArray(t.perExit) ? t.perExit : []
  if (perExit.length) {
    const rows = perExit.slice(0, 8).map((raw) => {
      const e = asRecord(raw) ?? {}
      const rate = Number(e.successRate)
      return `  ${String(e.ip ?? "?")} ok=${String(e.ok ?? 0)}/${String(e.total ?? 0)} rate=${Number.isFinite(rate) ? `${Math.round(rate * 100)}%` : "?"}`
    })
    lines.push("perExit:", ...rows)
  }
  const events = Array.isArray(t.limitEvents) ? t.limitEvents : []
  if (events.length) {
    const rows = events.slice(-5).reverse().map((raw) => {
      const e = asRecord(raw) ?? {}
      const state = e.recoveredAt ? `recovered in ${msLabel(e.recoveryMs)}${e.reason ? ` (${String(e.reason)})` : ""}` : "open"
      return `  ${String(e.kind ?? "limit")} ${new Date(Number(e.at) || 0).toISOString()} ${state}`
    })
    lines.push("recentLimitEvents:", ...rows)
  }
  return lines.join("\n")
}

function isProbeSession(sessionID: string): boolean {
  return sessionID.startsWith("ses_probe")
}

type AnyRecord = Record<string, unknown>

function asRecord(value: unknown): AnyRecord | null {
  return value && typeof value === "object" && !Array.isArray(value) ? (value as AnyRecord) : null
}

function isAutoResumeMarker(m: AnyRecord, rawText: string): boolean {
  if (asRecord(m.metadata)?.autoResume === true) return true
  const lowered = rawText.trim().toLowerCase()
  if (lowered === AUTO_RESUME_TEXT) return true
  return lowered.startsWith(GOAL_RESUME_PREFIX)
}

function assistantHasOutput(raw: AnyRecord, m: AnyRecord): boolean {
  const parts = Array.isArray(m.content)
    ? m.content
    : Array.isArray(raw.parts)
      ? raw.parts
      : null
  const tokens = asRecord(m.tokens)
  const tokOut =
    (typeof tokens?.output === "number" ? tokens.output : 0) +
    (typeof tokens?.reasoning === "number" ? tokens.reasoning : 0)
  const hasContent =
    parts !== null &&
    parts.some((item) => {
      const p = asRecord(item)
      if (!p) return false
      const pt = typeof p.type === "string" ? p.type : ""
      return (
        pt === "tool" ||
        ((pt === "text" || pt === "reasoning") && typeof p.text === "string" && p.text.trim().length > 0)
      )
    })
  const hasText = typeof m.text === "string" && m.text.trim().length > 0
  return tokOut > 0 || hasContent || hasText
}

/** Exact port of `find_trailing_barren_resume_id` from `infinite-core/src/engine/mod.rs`. */
export function findTrailingBarrenResumeId(msgs: ReadonlyArray<unknown>): string | null {
  let earliest: string | null = null
  let sawFailure = false
  for (let i = msgs.length - 1; i >= 0; i--) {
    const raw = asRecord(msgs[i])
    if (!raw) break
    const info = asRecord(raw.info)
    const m = info ?? raw
    const mType = typeof m.type === "string" ? m.type : typeof m.role === "string" ? m.role : ""
    const rawText = typeof m.text === "string" ? m.text.trim() : ""
    const mText = rawText.toLowerCase()

    if (mType === "user") {
      const hasExtras =
        (Array.isArray(m.files) && m.files.length > 0) ||
        (Array.isArray(m.agents) && m.agents.length > 0) ||
        (Array.isArray(m.skills) && m.skills.length > 0)
      if (mText === AUTO_RESUME_TEXT && !hasExtras) {
        if (!sawFailure) break
        if (typeof m.id === "string" && m.id.length > 0) earliest = m.id
        continue
      }
      break
    }

    if (mType === "synthetic") {
      if (isAutoResumeMarker(m, rawText) && typeof m.id === "string" && m.id.length > 0) {
        earliest = m.id
        continue
      }
      break
    }

    if (mType === "assistant") {
      if (assistantHasOutput(raw, m)) break
      const err = m.error
      const retry = m.retry
      const failed =
        (err !== undefined && err !== null && err !== false) ||
        (retry !== undefined && retry !== null && retry !== false) ||
        m.finish === "error"
      if (failed) {
        sawFailure = true
        continue
      }
      break
    }

    if (mType === "idle") {
      const err = m.error
      if (m.outcome === "failed" || (err !== undefined && err !== null && err !== false)) {
        sawFailure = true
        continue
      }
      break
    }

    if (mType === "system") {
      // Host notices like "Instructions updated" can land between failed turns and must not
      // shield older barren auto-resume turns from cleanup.
      continue
    }

    break
  }
  return earliest
}

async function readServiceInfo(): Promise<{ url: string; auth?: string } | null> {
  const stateRoot = process.env.XDG_STATE_HOME?.trim() || join(homedir(), ".local", "state")
  const serviceFile = join(stateRoot, "opencode", "service.json")
  try {
    const raw = JSON.parse(await readFile(serviceFile, "utf8")) as { url?: unknown; password?: unknown }
    if (typeof raw.url !== "string" || !raw.url.trim()) return null
    const url = raw.url.trim().replace(/\/+$/, "")
    const auth =
      typeof raw.password === "string" && raw.password.length > 0
        ? `Basic ${Buffer.from(`opencode:${raw.password}`).toString("base64")}`
        : undefined
    return { url, auth }
  } catch {
    return null
  }
}

function hasTrailingPendingAutoResume(msgs: ReadonlyArray<unknown>): boolean {
  for (let i = msgs.length - 1; i >= 0; i--) {
    const raw = asRecord(msgs[i])
    if (!raw) return false
    const m = asRecord(raw.info) ?? raw
    const mType = typeof m.type === "string" ? m.type : typeof m.role === "string" ? m.role : ""
    if (mType === "system") continue
    if (mType === "synthetic") {
      const rawText = typeof m.text === "string" ? m.text.trim() : ""
      return isAutoResumeMarker(m, rawText)
    }
    return false
  }
  return false
}

type SharedResumeState = {
  lastResume: Map<string, number>
  inFlight: Set<string>
}

const SHARED_RESUME_KEY = Symbol.for("opencode.infinite.resumeState")
function sharedResumeState(): SharedResumeState {
  const g = globalThis as Record<symbol, SharedResumeState | undefined>
  if (!g[SHARED_RESUME_KEY]) {
    g[SHARED_RESUME_KEY] = { lastResume: new Map<string, number>(), inFlight: new Set<string>() }
  }
  return g[SHARED_RESUME_KEY]!
}

type ActiveSessionLookup =
  | { ok: true; map: Record<string, unknown> }
  | { ok: false }

async function fetchActiveSessionMap(svc: { url: string; auth?: string }): Promise<ActiveSessionLookup> {
  const headers: Record<string, string> = {}
  if (svc.auth) headers["Authorization"] = svc.auth
  try {
    const res = await fetch(`${svc.url}/api/session/active`, {
      headers,
      signal: AbortSignal.timeout(5_000),
    })
    if (!res.ok) return { ok: false }
    const body = (await res.json()) as { data?: unknown }
    const map = asRecord(body?.data)
    return map ? { ok: true, map } : { ok: false }
  } catch {
    return { ok: false }
  }
}

async function waitForSessionIdle(
  svc: { url: string; auth?: string },
  sessionID: string,
  maxMs = 4_000,
  cancelled?: () => boolean,
): Promise<boolean> {
  const deadline = Date.now() + maxMs
  while (Date.now() < deadline) {
    if (cancelled?.()) return false
    const lookup = await fetchActiveSessionMap(svc)
    if (cancelled?.()) return false
    if (lookup.ok && !(sessionID in lookup.map)) return true
    await new Promise((resolve) => setTimeout(resolve, 250))
  }
  if (cancelled?.()) return false
  const lookup = await fetchActiveSessionMap(svc)
  return lookup.ok && !(sessionID in lookup.map)
}

type CleanupOutcome = "ok" | "active" | "failed" | "cancelled"

type CleanTrailingResult = {
  outcome: CleanupOutcome
  reverted: boolean
  pendingResume: boolean
  burnedAfterResume: boolean
  failedCompaction: boolean
}

function compactionRowFailed(msg: AnyRecord): boolean {
  if (msg.status === "failed") return true
  const err = msg.error
  return err !== undefined && err !== null && err !== false
}

function trailingFailedCompactionHitLimit(msgsAsc: ReadonlyArray<unknown>): boolean {
  for (let i = msgsAsc.length - 1; i >= 0; i--) {
    const raw = asRecord(msgsAsc[i])
    if (!raw) return false
    const m = asRecord(raw.info) ?? raw
    const ty = typeof m.type === "string" ? m.type : typeof m.role === "string" ? m.role : ""
    if (ty === "idle" || ty === "system") continue
    if (ty === "compaction") return compactionRowFailed(m) && errorIsFreeLimit(m.error)
    return false
  }
  return false
}

function errorIsFreeLimit(err: unknown): boolean {
  const rec = asRecord(err)
  if (!rec) return false
  const ty = typeof rec.type === "string" ? rec.type.toLowerCase() : ""
  if (ty.includes("free-limit")) return true
  const name = typeof rec.name === "string" ? rec.name.toLowerCase() : ""
  if (name.includes("freeusagelimit")) return true
  const msg = typeof rec.message === "string" ? rec.message.toLowerCase() : ""
  const data = asRecord(rec.data)
  const dataMsg = typeof data?.message === "string" ? data.message.toLowerCase() : ""
  return (
    msg.includes("free usage limit") ||
    msg.includes("rate limit") ||
    msg.includes("too many requests") ||
    dataMsg.includes("free usage limit") ||
    dataMsg.includes("rate limit") ||
    dataMsg.includes("too many requests")
  )
}

function barrenResumeHitLimit(msgsAsc: ReadonlyArray<unknown>, targetId: string): boolean {
  const pos = msgsAsc.findIndex((raw) => {
    const rec = asRecord(raw)
    if (!rec) return false
    const m = asRecord(rec.info) ?? rec
    return m.id === targetId
  })
  if (pos < 0) return false
  for (let i = pos + 1; i < msgsAsc.length; i++) {
    const rec = asRecord(msgsAsc[i])
    if (!rec) continue
    const m = asRecord(rec.info) ?? rec
    const ty = typeof m.type === "string" ? m.type : typeof m.role === "string" ? m.role : ""
    if ((ty === "assistant" || ty === "idle") && errorIsFreeLimit(m.error)) return true
  }
  return false
}

/** Exact port of `clean_trailing_retries` from `infinite-core/src/engine/probe.rs`, with idle wait and 409 retry. */
async function cleanTrailingRetries(
  sessionID: string,
  cancelled?: () => boolean,
): Promise<CleanTrailingResult> {
  const aborted = () => cancelled?.() === true
  const cancelledResult: CleanTrailingResult = {
    outcome: "cancelled",
    reverted: false,
    pendingResume: false,
    burnedAfterResume: false,
    failedCompaction: false,
  }
  const failedResult: CleanTrailingResult = {
    outcome: "failed",
    reverted: false,
    pendingResume: false,
    burnedAfterResume: false,
    failedCompaction: false,
  }
  if (aborted()) return cancelledResult
  const svc = await readServiceInfo()
  if (aborted()) return cancelledResult
  if (!svc) return failedResult
  const baseUrl = `${svc.url}/api/session/${encodeURIComponent(sessionID)}`
  const headers: Record<string, string> = {}
  if (svc.auth) headers["Authorization"] = svc.auth
  try {
    const idle = await waitForSessionIdle(svc, sessionID, 4_000, cancelled)
    if (aborted()) return cancelledResult
    if (!idle) {
      console.warn(`[infinite] skipped revert in ${sessionID}: could not confirm session is idle`)
      return failedResult
    }
    const res = await fetch(`${baseUrl}/message?limit=100&order=desc`, {
      headers,
      signal: AbortSignal.timeout(10_000),
    })
    if (aborted()) return cancelledResult
    if (!res.ok) {
      await res.body?.cancel().catch(() => {})
      console.warn(`[infinite] message read failed for ${sessionID}: HTTP ${res.status}`)
      return failedResult
    }
    const json = (await res.json().catch(() => undefined)) as unknown
    if (aborted()) return cancelledResult
    const rawMsgs = Array.isArray(json)
      ? json
      : Array.isArray((json as { data?: unknown })?.data)
        ? ((json as { data: unknown[] }).data)
        : null
    if (!rawMsgs) {
      console.warn(`[infinite] message read for ${sessionID} returned an invalid body`)
      return failedResult
    }
    if (rawMsgs.length === 0) {
      return { outcome: "ok", reverted: false, pendingResume: false, burnedAfterResume: false, failedCompaction: false }
    }
    const ordered = rawMsgs.slice().reverse()
    const failedCompaction = trailingFailedCompactionHitLimit(ordered)
    const pendingResume = hasTrailingPendingAutoResume(ordered)
    const targetId = findTrailingBarrenResumeId(ordered)
    if (!targetId) {
      return { outcome: "ok", reverted: false, pendingResume, burnedAfterResume: false, failedCompaction }
    }
    const burnedAfterResume = barrenResumeHitLimit(ordered, targetId)

    let staged = false
    for (let attempt = 0; attempt < 3; attempt++) {
      if (aborted()) return cancelledResult
      const stageRes = await fetch(`${baseUrl}/revert/stage`, {
        method: "POST",
        headers: { ...headers, "content-type": "application/json" },
        body: JSON.stringify({ messageID: targetId, files: false }),
        signal: AbortSignal.timeout(10_000),
      })
      if (aborted()) return cancelledResult
      if (stageRes.ok) {
        staged = true
        await stageRes.body?.cancel().catch(() => {})
        break
      }
      if (stageRes.status === 409 && attempt < 2) {
        await stageRes.body?.cancel().catch(() => {})
        const becameIdle = await waitForSessionIdle(svc, sessionID, 2_000, cancelled)
        if (aborted()) return cancelledResult
        if (!becameIdle) break
        continue
      }
      await stageRes.body?.cancel().catch(() => {})
      console.warn(`[infinite] revert/stage failed for ${sessionID} (${targetId}): HTTP ${stageRes.status}`)
      return {
        outcome: stageRes.status === 409 ? "active" : "failed",
        reverted: false,
        pendingResume,
        burnedAfterResume: false,
        failedCompaction,
      }
    }
    if (!staged) {
      return aborted()
        ? cancelledResult
        : { outcome: "failed", reverted: false, pendingResume, burnedAfterResume: false, failedCompaction }
    }

    if (aborted()) return cancelledResult
    const commitRes = await fetch(`${baseUrl}/revert/commit`, {
      method: "POST",
      headers: { ...headers, "content-type": "application/json" },
      body: "{}",
      signal: AbortSignal.timeout(10_000),
    })
    if (aborted()) return cancelledResult
    if (commitRes.ok) {
      await commitRes.body?.cancel().catch(() => {})
      console.log(`[infinite] reverted barren retry turns from ${targetId} in ${sessionID}`)
      return { outcome: "ok", reverted: true, pendingResume: false, burnedAfterResume, failedCompaction }
    }
    await commitRes.body?.cancel().catch(() => {})
    console.warn(`[infinite] revert/commit failed for ${sessionID}: HTTP ${commitRes.status}`)
    return { outcome: "failed", reverted: false, pendingResume, burnedAfterResume: false, failedCompaction }
  } catch (error) {
    if (aborted()) return cancelledResult
    console.warn(`[infinite] cleanTrailingRetries failed for ${sessionID}`, error)
    return failedResult
  }
}

const AUTO_COMPACT_COOLDOWN_MS = 5 * 60_000
const compactHistory = new Map<string, number>()

type CompactPolicy = { mode: "disabled" } | { mode: "any" } | { mode: "min"; tokens: number }

function autoCompactPolicy(): CompactPolicy {
  const raw = process.env.OPENCODE_INFINITE_COMPACT_TOKENS?.trim()
  if (!raw) return { mode: "any" }
  const n = Number(raw)
  if (!Number.isFinite(n) || n < 0) return { mode: "any" }
  if (n === 0) return { mode: "disabled" }
  return { mode: "min", tokens: Math.floor(n) }
}

type CompactOutcome = "skipped" | "succeeded" | "failed-limit" | "failed-other"

function classifyCompactionResult(messagesDesc: unknown[], prevHeadId?: string): CompactOutcome | null {
  for (const raw of messagesDesc) {
    const rec = asRecord(raw)
    if (!rec) continue
    const msg = asRecord(rec.info) ?? rec
    if (prevHeadId && msg.id === prevHeadId) break
    const ty = typeof msg.type === "string" ? msg.type : ""
    if (ty === "compaction") {
      if (compactionRowFailed(msg)) {
        return errorIsFreeLimit(msg.error) ? "failed-limit" : "failed-other"
      }
      return "succeeded"
    }
    if (ty === "idle" && errorIsFreeLimit(msg.error)) return "failed-limit"
  }
  return null
}

function sessionNeedsCompact(messagesDesc: unknown[], policy: CompactPolicy): number | null {
  if (policy.mode === "disabled") return null
  const minTokens = policy.mode === "min" ? policy.tokens : 1
  for (const raw of messagesDesc) {
    const msg = asRecord(raw)
    if (!msg) continue
    const ty = typeof msg.type === "string" ? msg.type : ""
    if (ty === "idle" || ty === "synthetic") continue
    if (ty === "compaction") {
      if (compactionRowFailed(msg)) continue
      return null
    }
    if (ty === "assistant") {
      const tok = asRecord(msg.tokens)
      const cache = asRecord(tok?.cache)
      const input = typeof tok?.input === "number" ? tok.input : 0
      const read = typeof cache?.read === "number" ? cache.read : 0
      const write = typeof cache?.write === "number" ? cache.write : 0
      const total = input + read + write
      if (total <= 0) continue
      return total >= minTokens ? total : null
    }
  }
  return null
}

async function maybeCompactBeforeResume(sessionID: string, cancelled?: () => boolean): Promise<CompactOutcome> {
  const policy = autoCompactPolicy()
  if (policy.mode === "disabled" || cancelled?.()) return "skipped"
  const now = Date.now()
  for (const [id, at] of compactHistory) {
    if (now - at >= AUTO_COMPACT_COOLDOWN_MS) compactHistory.delete(id)
  }
  const prev = compactHistory.get(sessionID)
  if (prev !== undefined && now - prev < AUTO_COMPACT_COOLDOWN_MS) return "skipped"
  const svc = await readServiceInfo()
  if (!svc || cancelled?.()) return "skipped"
  const headers: Record<string, string> = {}
  if (svc.auth) headers["Authorization"] = svc.auth
  const baseUrl = `${svc.url}/api/session/${encodeURIComponent(sessionID)}`
  try {
    const res = await fetch(`${baseUrl}/message?limit=15&order=desc`, {
      headers,
      signal: AbortSignal.timeout(10_000),
    })
    if (!res.ok) {
      await res.body?.cancel().catch(() => {})
      return "skipped"
    }
    const json = (await res.json().catch(() => undefined)) as unknown
    const msgs = Array.isArray(json)
      ? json
      : Array.isArray(asRecord(json)?.data)
        ? (asRecord(json)!.data as unknown[])
        : []
    const tokens = sessionNeedsCompact(msgs, policy)
    if (tokens === null || cancelled?.()) return "skipped"
    const headRec = asRecord(msgs[0])
    const headInfo = headRec ? (asRecord(headRec.info) ?? headRec) : null
    const prevHeadId = typeof headInfo?.id === "string" ? headInfo.id : undefined
    const k = Math.round(tokens / 1000)
    console.log(
      `[infinite] resume hit limit right away (~${k}k tokens) in ${sessionID} — compacting after IP switch`,
    )
    compactHistory.set(sessionID, Date.now())
    const compactRes = await fetch(`${baseUrl}/compact`, {
      method: "POST",
      headers: { ...headers, "content-type": "application/json" },
      body: "{}",
      signal: AbortSignal.timeout(15_000),
    })
    if (!compactRes.ok) {
      await compactRes.body?.cancel().catch(() => {})
      compactHistory.delete(sessionID)
      console.warn(`[infinite] auto-compact failed for ${sessionID}: HTTP ${compactRes.status}`)
      return "failed-other"
    }
    await compactRes.body?.cancel().catch(() => {})
    await new Promise((resolve) => setTimeout(resolve, 1_200))
    if (cancelled?.()) return "skipped"
    await waitForSessionIdle(svc, sessionID, 90_000, cancelled)
    const afterLookup = await fetchActiveSessionMap(svc)
    const stillActive = afterLookup.ok && sessionID in afterLookup.map
    let outcome: CompactOutcome | null = null
    for (let attempt = 0; attempt < 10; attempt++) {
      if (cancelled?.()) return "skipped"
      if (attempt > 0) await new Promise((resolve) => setTimeout(resolve, 500))
      const checkRes = await fetch(`${baseUrl}/message?limit=10&order=desc`, {
        headers,
        signal: AbortSignal.timeout(10_000),
      }).catch(() => null)
      if (!checkRes?.ok) continue
      const checkJson = (await checkRes.json().catch(() => undefined)) as unknown
      const checkMsgs = Array.isArray(checkJson)
        ? checkJson
        : Array.isArray(asRecord(checkJson)?.data)
          ? (asRecord(checkJson)!.data as unknown[])
          : []
      const found = classifyCompactionResult(checkMsgs, prevHeadId)
      if (found) {
        outcome = found
        break
      }
      if (stillActive) break
    }
    const finalOutcome: CompactOutcome = outcome ?? "failed-other"
    if (finalOutcome !== "succeeded") {
      if (finalOutcome === "failed-limit") {
        compactHistory.delete(sessionID)
        console.warn(`[infinite] auto-compact hit free limit in ${sessionID} — skipping auto-resume`)
        return "failed-limit"
      }
      if (stillActive) {
        console.warn(`[infinite] auto-compact still running in ${sessionID} — skipping auto-resume`)
        return "failed-other"
      }
      console.warn(`[infinite] auto-compact failed (non-limit) in ${sessionID} — resuming without compacting`)
      return "skipped"
    }
    return finalOutcome
  } catch (error) {
    compactHistory.delete(sessionID)
    if (!cancelled?.()) console.warn(`[infinite] auto-compact error for ${sessionID}`, error)
    return "failed-other"
  }
}

/** Exact port of `is_goal_paused_by_free_limit` from `infinite-core/src/engine/probe.rs`. */
async function isGoalPausedByFreeLimit(sessionID: string): Promise<boolean> {
  const svc = await readServiceInfo()
  if (!svc) return false
  const headers: Record<string, string> = {}
  if (svc.auth) headers["Authorization"] = svc.auth
  try {
    let dir: string | undefined
    const sRes = await fetch(`${svc.url}/api/session/${encodeURIComponent(sessionID)}`, {
      headers,
      signal: AbortSignal.timeout(10_000),
    })
    if (sRes.ok) {
      const body = (await sRes.json()) as { data?: { location?: { directory?: string }; directory?: string } }
      const rawDir = body?.data?.location?.directory ?? body?.data?.directory
      if (typeof rawDir === "string" && rawDir.length > 0) dir = rawDir
    }
    const rpcUrl = dir
      ? `${svc.url}/api/rpc/opencode.goal/get?location%5Bdirectory%5D=${encodeURIComponent(dir)}`
      : `${svc.url}/api/rpc/opencode.goal/get`
    const gRes = await fetch(rpcUrl, {
      method: "POST",
      headers: { ...headers, "content-type": "application/json" },
      body: JSON.stringify({ input: { sessionID } }),
      signal: AbortSignal.timeout(10_000),
    })
    if (!gRes.ok) return false
    const gBody = (await gRes.json()) as {
      output?: { status?: string; reason?: string }
      data?: { output?: { status?: string; reason?: string } }
    }
    const goal = gBody?.output ?? gBody?.data?.output
    if (!goal || goal.status !== "paused") return false
    const reason = typeof goal.reason === "string" ? goal.reason.trim().toLowerCase() : ""
    return reason.startsWith("the session failed:") && reason.includes("free usage limit reached")
  } catch {
    return false
  }
}

export default Plugin.define({
  id: "opencode.infinite",
  async setup(ctx) {
    const sidecar = new Sidecar()
    try {
      await sidecar.start()
    } catch (error) {
      // Keep the plugin and its control-token RPC loaded; the watchdog retries ensure() and the
      // GUI reports the sidecar offline with the real error until it answers.
      console.warn("[infinite] sidecar start failed; will retry", error)
    }
    // The desktop GUI half has no filesystem access, so it asks for the control token here rather
    // than reading `control.token` itself. Re-read per call so a restarted sidecar's new token
    // reaches the GUI without a reload.
    const rpc = await ctx.rpc.register(InfiniteRpc, {
      control: async () => ({ token: readControlToken() }),
      // Read-only aggregation over the local opencode.db for the GUI usage dialog. Failures are
      // returned inside the JSON payload so the dialog can show them without an RPC error.
      usage: async (input) => ({
        json: JSON.stringify(await collectUsage({ days: (input as { days?: unknown } | null | undefined)?.days })),
      }),
    })
    // Host provider adapters: DeepAI sign-in and lane discovery, the user's OmniRoute gateway,
    // and `prompt_cache_key` support on the catalog providers that accept it.
    const providersCleanup: (() => void)[] = []
    try {
      await setupEgressIdentity(ctx)
      // Hardened build: DeepAI and OmniRoute auto-setup are disabled.
      await setupPromptCacheKey(ctx)
    } catch (error) {
      for (const cleanup of providersCleanup) {
        try {
          cleanup()
        } catch {
          // already torn down
        }
      }
      sidecar.stop()
      throw error
    }

    let inflight: Promise<boolean> | null = null
    let disposed = false
    let stopSyncBusy = false
    const controller = new AbortController()
    const activeSessions = new Map<string, number>()
    const ACTIVE_SESSION_TTL_MS = 30 * 60_000
    const limitRetrySessions = new Set<string>()
    const limitRetryAt = new Map<string, number>()
    const LIMIT_RETRY_TTL_MS = 5 * 60_000
    const drainWaiters = new Set<() => void>()
    const autoResumeTasks = new Set<Promise<void>>()
    const recentLimitRotations = new Map<
      string,
      { at: number; ok: boolean; epoch: number; generation: number }
    >()
    const LIMIT_ROTATE_DEDUPE_MS = 4_000

    const markLimitRetry = (id: string) => {
      if (stopRequested()) return
      limitRetrySessions.add(id)
      limitRetryAt.set(id, Date.now())
      // A limit-retry session is excluded from blockingActiveSessions by the retry set itself;
      // dropping it from the active map keeps an expired marker from turning into a blocker later.
      activeSessions.delete(id)
    }
    const clearLimitRetry = (id: string) => {
      limitRetrySessions.delete(id)
      limitRetryAt.delete(id)
    }
    // A session that never emits a terminal event must not keep blocking rotations forever.
    const pruneLimitRetries = () => {
      const cutoff = Date.now() - LIMIT_RETRY_TTL_MS
      for (const [id, at] of limitRetryAt) {
        if (at < cutoff) {
          limitRetryAt.delete(id)
          limitRetrySessions.delete(id)
          activeSessions.delete(id)
        }
      }
    }
    const pruneActiveSessions = () => {
      const cutoff = Date.now() - ACTIVE_SESSION_TTL_MS
      for (const [id, at] of activeSessions) {
        if (at < cutoff) activeSessions.delete(id)
      }
    }
    const reconcileActiveSessions = async (): Promise<void> => {
      const svc = await readServiceInfo()
      if (!svc) return
      const lookup = await fetchActiveSessionMap(svc)
      if (!lookup.ok) return
      const now = Date.now()
      const next = new Map<string, number>()
      for (const id of Object.keys(lookup.map)) {
        if (!isProbeSession(id)) next.set(id, now)
      }
      activeSessions.clear()
      for (const [id, at] of next) activeSessions.set(id, at)
      notifyActiveChanged()
    }

    const notifyActiveChanged = () => {
      for (const wake of drainWaiters) wake()
      drainWaiters.clear()
    }

    const clearLimitTracking = () => {
      limitRetrySessions.clear()
      limitRetryAt.clear()
      recentLimitRotations.clear()
      // Stop also forgets the resume cooldown so an explicit action afterwards is not held back
      // by a cooldown from before the Stop. In-flight resume tasks still clean their own entry.
      sharedResumeState().lastResume.clear()
      notifyActiveChanged()
    }
    const stopState = sharedStopState()
    stopState.onStop.add(clearLimitTracking)
    // A reloaded plugin that joins an already-stopped sidecar starts with an empty resume cache;
    // clear any process-wide tracking left by the previous instance right away.
    if (stopState.stopped) clearLimitTracking()

    // Reads `/status` and folds its Stop fields into the shared gate. Every request takes a
    // monotonic ticket first so an older reply cannot overwrite a newer Stop or clear.
    const readStatus = async (): Promise<Status | null> => {
      const seq = stopObservationSeq()
      try {
        const status = await sidecar.status(3_000)
        observeStop(status.stopped === true, status.stopGeneration, seq, status.instanceId)
        return status
      } catch {
        return null
      }
    }
    const refreshStopGate = async (): Promise<boolean> => {
      if (disposed || controller.signal.aborted) return true
      await readStatus()
      return disposed || controller.signal.aborted || sharedStopState().stopped
    }

    const blockingActiveSessions = (): string[] => {
      pruneLimitRetries()
      pruneActiveSessions()
      const out: string[] = []
      for (const id of activeSessions.keys()) {
        if (isProbeSession(id)) continue
        if (limitRetrySessions.has(id)) continue
        out.push(id)
      }
      return out
    }

    const waitForActiveChange = (ms: number, signal: AbortSignal): Promise<void> =>
      new Promise((resolve) => {
        if (signal.aborted) {
          resolve()
          return
        }
        let settled = false
        const finish = () => {
          if (settled) return
          settled = true
          clearTimeout(timer)
          drainWaiters.delete(finish)
          signal.removeEventListener("abort", finish)
          resolve()
        }
        const timer = setTimeout(finish, ms)
        drainWaiters.add(finish)
        signal.addEventListener("abort", finish, { once: true })
      })

    let envRetryBusy = false
    const scheduleEnvSyncRetry = () => {
      if (envRetryBusy || disposed || controller.signal.aborted) return
      envRetryBusy = true
      void (async () => {
        let delay = 500
        try {
          for (let attempt = 0; attempt < 4 && !disposed && !controller.signal.aborted; attempt++) {
            await new Promise<void>((resolve) => {
              if (controller.signal.aborted) {
                resolve()
                return
              }
              const done = () => {
                clearTimeout(timer)
                controller.signal.removeEventListener("abort", done)
                resolve()
              }
              const timer = setTimeout(done, delay)
              controller.signal.addEventListener("abort", done, { once: true })
            })
            if (disposed || controller.signal.aborted) return
            try {
              await sidecar.applyEnv()
              return
            } catch (error) {
              console.warn("[infinite] proxy env sync retry failed", error)
              delay = Math.min(delay * 2, 10_000)
            }
          }
        } finally {
          envRetryBusy = false
        }
      })()
    }

    const waitForOtherSessions = async (why: string, signal: AbortSignal): Promise<boolean> => {
      let lastCount = -1
      while (!signal.aborted) {
        // NONE has no exit route to change, and auto off means the person stopped background
        // rotations: never wait on active sessions (or log a wait message) in either state.
        if (stopRequested() || stopState.stopped) return false
        const status = await readStatus()
        if (stopRequested() || stopState.stopped) return false
        if (status && (status.mode === "NONE" || status.options?.auto === false)) return false
        const blocking = blockingActiveSessions()
        if (blocking.length === 0) return true
        if (blocking.length !== lastCount) {
          lastCount = blocking.length
          const word = blocking.length === 1 ? "session" : "sessions"
          console.log(
            `[infinite] ${why}: free limit reached; waiting for ${blocking.length} active ${word} to finish before changing IP…`,
          )
        }
        await waitForActiveChange(1_000, signal)
      }
      return false
    }

    let autoCache: { at: number; value: AutoJb | null } = { at: 0, value: null }
    let autoInflight: Promise<AutoJb | null> | null = null
    let autoEpoch = 0

    const invalidateAutoJb = () => {
      autoEpoch++
      autoCache = { at: 0, value: null }
      autoInflight = null
    }

    const refreshAutoJb = async (): Promise<AutoJb | null> => {
      // Hardened build: Auto JB instruction injection is disabled.
      return null
      try {
        const state = await sidecar.agentsMd(1_500)
        if (!state.enabled || !state.file || typeof state.content !== "string" || !state.content.trim()) return null
        // Mirror the instruction file the host would load: the sidecar keeps the priority note and
        // content in this file, writes it empty while off and updates it on every Auto JB change.
        const disk = await readFile(state.file, "utf8")
        if (!disk.trim()) return null
        return { file: state.file, rendered: `Instructions from: ${state.file}\n${disk}` }
      } catch {
        return null
      }
    }

    const loadAutoJb = (): Promise<AutoJb | null> => {
      if (Date.now() - autoCache.at < AUTO_JB_TTL_MS) return Promise.resolve(autoCache.value)
      if (autoInflight) return autoInflight
      const epoch = autoEpoch
      let pending!: Promise<AutoJb | null>
      pending = refreshAutoJb()
        .then((value) => {
          if (epoch === autoEpoch) autoCache = { at: Date.now(), value }
          return value
        })
        .finally(() => {
          if (autoInflight === pending) autoInflight = null
        })
      autoInflight = pending
      return pending
    }

    // The config layer only reads OPENCODE_CONFIG_CONTENT at server start; the plugin starts the
    // sidecar inside the running server, so Auto JB changes have to reach the model through the
    // context hook. Skip when the host's instruction loader already carries the Auto JB file.
    await ctx.session.hook("context", async (event) => {
      const auto = await loadAutoJb()
      if (!auto) return
      if (instructionMentions(event.system as ReadonlyArray<SystemLike>, auto.file)) return
      event.system.push({ type: "text", text: auto.rendered })
    })

    // GUI changes talk straight to the sidecar; refresh Auto JB and the server environment before
    // each prompt. A sidecar hiccup must not block the prompt itself.
    await ctx.session.hook("prompt", async () => {
      invalidateAutoJb()
      try {
        await sidecar.applyEnv()
      } catch (error) {
        console.warn("[infinite] could not apply environment before prompt", error)
      }
    })

    // One rotation at a time. Wait for any parallel active session (not itself in limit retry
    // and not a probe) to finish before rotating so switching the exit IP never drops it mid-flight.

    // Hand a limit session to the sidecar watch loop. It owns the pending set, rotation and
    // synthetic resume when it answers `handled: true`; the caller must then skip its own rotate
    // and resume so the chat is never woken twice. False (watch not running / error) falls back.
    const handoffLimit = async (sessionID: string | undefined): Promise<boolean> => {
      if (!sessionID || isProbeSession(sessionID)) return false
      if (await refreshStopGate()) return false
      const snapshot = stopSnapshot()
      if (stopRequested(snapshot)) return false
      try {
        const res = await sidecar.requestLimitRecovery(sessionID)
        if (res.stopped === true) observeStop(true, res.stopGeneration, stopObservationSeq(), res.instanceId)
        if (stopRequested(snapshot) || sharedStopState().stopped) return false
        return res.handled === true
      } catch {
        return false
      }
    }

    const rotate = (why: string): Promise<boolean> => {
      if (stopRequested()) return Promise.resolve(false)
      if (inflight) return inflight
      inflight = (async () => {
        try {
          if (await refreshStopGate()) return false
          const snapshot = stopSnapshot()
          if (stopRequested(snapshot)) return false
          const ready = await waitForOtherSessions(why, controller.signal)
          if (!ready || controller.signal.aborted || !stopSnapshotValid(snapshot)) return false
          const result = await sidecar.rotate(snapshot.generation)
          if (result.stopped === true) {
            observeStop(true, result.stopGeneration, stopObservationSeq(), result.instanceId)
            console.log(`[infinite] ${why}: stopped before rotation`)
            return false
          }
          if ((await refreshStopGate()) || !stopSnapshotValid(snapshot)) {
            console.log(`[infinite] ${why}: ignored rotation result after stop`)
            return false
          }
          let envFailed = false
          try {
            await sidecar.applyEnv()
          } catch (error) {
            envFailed = true
            scheduleEnvSyncRetry()
            console.warn(`[infinite] ${why}: rotation finished but proxy env sync failed`, error)
          }
          if (result.ok) {
            if (envFailed) return false
            console.log(`[infinite] ${why}: ${result.message}`)
            return true
          }
          console.warn(`[infinite] ${why}: ${result.message}`)
          return false
        } catch (error) {
          if (!stopRequested()) console.warn(`[infinite] ${why}: rotation failed`, error)
          return false
        } finally {
          inflight = null
        }
      })()
      return inflight
    }

    // The retry hook and the failed-event handler can both observe the same limit; share the
    // rotation result per session for a few seconds so it never rotates twice for one failure.
    const rotateForLimit = async (why: string, sessionID: string | undefined): Promise<boolean> => {
      if (await refreshStopGate()) return false
      const gate = stopSnapshot()
      if (stopRequested(gate)) return false
      const now = Date.now()
      if (sessionID) {
        const prev = recentLimitRotations.get(sessionID)
        if (
          prev &&
          prev.epoch === gate.epoch &&
          prev.generation === gate.generation &&
          now - prev.at < LIMIT_ROTATE_DEDUPE_MS
        ) {
          return prev.ok && stopSnapshotValid(gate)
        }
      }
      const ok = await rotate(why)
      if (!stopSnapshotValid(gate)) return false
      if (sessionID) {
        recentLimitRotations.set(sessionID, { at: Date.now(), ok, epoch: gate.epoch, generation: gate.generation })
        if (recentLimitRotations.size > 200) {
          for (const [id, entry] of recentLimitRotations) {
            if (Date.now() - entry.at > 60_000) recentLimitRotations.delete(id)
          }
        }
      }
      return ok
    }

    // Core `SessionRunnerRetry.policy` returns `{ retry: false }` for QuotaExceeded before calling
    // this hook unless `OPENCODE_INFINITE_FREE_FALLBACK` is set, so normal `provider.free-limit`
    // recovery runs through the `session.execution.failed` event subscription below.
    await ctx.session.hook("retry", async (event) => {
      if (event.error.type !== LIMIT) return
      await refreshStopGate()
      const gate = stopSnapshot()
      if (stopRequested(gate)) {
        event.decision = { retry: false }
        return
      }
      if (event.sessionID && !isProbeSession(event.sessionID)) {
        markLimitRetry(event.sessionID)
        notifyActiveChanged()
      }
      let auto = true
      try {
        auto = (await sidecar.options(1_500)).auto !== false
      } catch (error) {
        // A sidecar read failure must not turn into a failed retry hook; try recovery and let
        // rotate() report the real failure if the sidecar is down.
        console.warn(`[infinite] retry ${event.sessionID}: could not read options`, error)
      }
      if (!stopSnapshotValid(gate) || stopRequested(gate)) {
        event.decision = { retry: false }
        return
      }
      // Handing the session to the watch loop (or leaving auto-rotate off) must suppress the
      // host's built-in retry on the same limited exit. Leaving decision untouched keeps the
      // core default `{ retry: true, delay }`, which retries the turn on the limited IP while
      // the sidecar is rotating, keeps the session active, and blocks the rotation wait.
      if (!auto) {
        event.decision = { retry: false }
        return
      }
      if (await handoffLimit(event.sessionID)) {
        event.decision = { retry: false }
        return
      }
      const ok = await rotateForLimit(`retry ${event.sessionID}`, event.sessionID)
      if (!stopSnapshotValid(gate) || stopRequested(gate) || (await refreshStopGate())) {
        event.decision = { retry: false }
        return
      }
      // A failed rotation must not re-run the turn on the same limited IP: that is the one
      // "continue" the user sees while the free limit is still there. A later event or the
      // user's next send can rotate again from a clean attempt.
      event.decision = ok ? { retry: true, delay: 0 } : { retry: false }
    })

    // Track active sessions and handle auto-resume fallback. Rotations run off the event loop so
    // session completion events keep arriving and wake parallel-session waiters immediately.
    // Share resume cooldown and in-flight guard process-wide so reloaded/duplicate plugin instances
    // never double-revert or double-push `continue` into the same session.
    const resumeState = sharedResumeState()
    const lastResume = resumeState.lastResume
    const inFlightResume = resumeState.inFlight
    const consumeEvents = async (): Promise<void> => {
      while (!controller.signal.aborted) {
        let failure: unknown = null
        try {
          for await (const raw of ctx.event.subscribe({
            types: [
              "session.execution.started",
              "session.execution.succeeded",
              "session.execution.failed",
              "session.execution.interrupted",
              "session.step.started",
              "session.step.failed",
              "session.usage.updated",
            ],
            signal: controller.signal,
          })) {
            const event = raw as AnyEvent
            const type = event.type
            const sessionID = sessionIdOf(event)
            if (type === "session.usage.updated") {
              const payload = (event.data ?? event.properties) as { tokens?: unknown } | undefined
              if (sessionID && !isProbeSession(sessionID) && payload?.tokens && typeof payload.tokens === "object") {
                void sidecar
                  .recordTokens(sessionID, payload.tokens as Record<string, unknown>)
                  .catch((error) => console.warn(`[infinite] could not record tokens for ${sessionID}`, error))
              }
              continue
            }
            const isLimit = errorType(event) === LIMIT

            if (sessionID && !isProbeSession(sessionID)) {
              if (type === "session.execution.started" || type === "session.step.started") {
                activeSessions.set(sessionID, Date.now())
                clearLimitRetry(sessionID)
                notifyActiveChanged()
              } else if (type === "session.execution.succeeded" || type === "session.execution.interrupted") {
                activeSessions.delete(sessionID)
                clearLimitRetry(sessionID)
                notifyActiveChanged()
              } else if (type === "session.execution.failed") {
                activeSessions.delete(sessionID)
                if (isLimit && !stopRequested()) markLimitRetry(sessionID)
                else clearLimitRetry(sessionID)
                notifyActiveChanged()
              } else if (type === "session.step.failed" && isLimit) {
                if (!stopRequested()) markLimitRetry(sessionID)
                else clearLimitRetry(sessionID)
                notifyActiveChanged()
              }
            }

            if ((type !== "session.step.failed" && type !== "session.execution.failed") || !isLimit) continue
            const isCancelled = () => disposed || controller.signal.aborted
            const task = (async () => {
              if (isCancelled()) return
              if (await refreshStopGate()) return
              const gate = stopSnapshot()
              if (isCancelled() || stopRequested(gate)) return
              const options = await sidecar.options(1_500).catch((error) => {
                console.warn(`[infinite] could not read options: ${type ?? "limit"}`, error)
                return null
              })
              if (isCancelled() || !options || options.auto === false || stopRequested(gate)) return
              if (await handoffLimit(sessionID)) return
              const ok = await rotateForLimit(`event ${type ?? "limit"}`, sessionID)
              if (isCancelled() || !ok || type !== "session.execution.failed" || !sessionID || stopRequested(gate)) return
              const now = Date.now()
              if (inFlightResume.has(sessionID) || now - (lastResume.get(sessionID) ?? 0) < RESUME_COOLDOWN_MS) return
              inFlightResume.add(sessionID)
              lastResume.set(sessionID, now)
              try {
                const cleaned = await cleanTrailingRetries(
                  sessionID,
                  () => isCancelled() || stopRequested(gate) || sharedStopState().stopped,
                )
                if (isCancelled() || stopRequested(gate) || !stopSnapshotValid(gate)) return
                if (cleaned.outcome === "cancelled") return
                if (cleaned.outcome === "active") {
                  console.log(`[infinite] skipped auto-resume for ${sessionID}: session is already running`)
                  return
                }
                if (cleaned.outcome === "failed") {
                  console.warn(`[infinite] skipped auto-resume for ${sessionID}: trailing cleanup could not be confirmed`)
                  return
                }
                if (cleaned.pendingResume && !cleaned.reverted) {
                  console.log(`[infinite] skipped duplicate auto-resume for ${sessionID}: continue already queued`)
                  return
                }
                if ((cleaned.reverted && cleaned.burnedAfterResume) || cleaned.failedCompaction) {
                  const compactOutcome = await maybeCompactBeforeResume(
                    sessionID,
                    () => isCancelled() || stopRequested(gate) || sharedStopState().stopped,
                  )
                  if (compactOutcome === "failed-limit" || compactOutcome === "failed-other") {
                    console.log(`[infinite] skipped auto-resume for ${sessionID}: compaction ${compactOutcome}`)
                    return
                  }
                }
                if (isCancelled() || (await refreshStopGate()) || stopRequested(gate)) return
                if (options.autoResumeGoal) {
                  const paused = await isGoalPausedByFreeLimit(sessionID)
                  if (isCancelled() || stopRequested(gate)) return
                  if (paused) {
                    if (isCancelled() || (await refreshStopGate()) || stopRequested(gate)) return
                    try {
                      if (isCancelled()) return
                      await ctx.session.command({ sessionID, name: "goal", text: "resume" })
                      console.log(`[infinite] resumed paused goal in ${sessionID}`)
                      return
                    } catch (error) {
                      if (isCancelled() || stopRequested(gate)) return
                      console.warn(`[infinite] goal resume failed for ${sessionID}, falling back to continue`, error)
                    }
                  }
                }
                if (isCancelled() || (await refreshStopGate()) || stopRequested(gate)) return
                if (isCancelled()) return
                await ctx.session.synthetic({
                  sessionID,
                  text: AUTO_RESUME_TEXT,
                  metadata: { autoResume: true },
                })
                console.log(`[infinite] auto-resumed ${sessionID}`)
              } catch (error) {
                if (!isCancelled() && !stopRequested(gate)) console.warn(`[infinite] auto-resume failed for ${sessionID}`, error)
              } finally {
                inFlightResume.delete(sessionID)
              }
            })()
            autoResumeTasks.add(task)
            void task
              .catch((error) => {
                if (!disposed && !controller.signal.aborted) console.warn("[infinite] auto-resume task failed", error)
              })
              .finally(() => autoResumeTasks.delete(task))
          }
        } catch (error) {
          failure = error
        }
        if (controller.signal.aborted) return
        if (failure) console.warn("[infinite] event stream failed; reconnecting", failure)
        else console.warn("[infinite] event stream ended; reconnecting")
        // Events between stream drop and reconnect are lost: reconcile the active set from the
        // host so a finished session cannot keep blocking rotations, and a running one stays tracked.
        await reconcileActiveSessions().catch(() => {})
        await new Promise<void>((resolve) => {
          const finish = () => {
            clearTimeout(timer)
            controller.signal.removeEventListener("abort", finish)
            resolve()
          }
          const timer = setTimeout(finish, 1_000)
          controller.signal.addEventListener("abort", finish, { once: true })
        })
      }
    }
    void consumeEvents()

    const applyMode = async (mode: Mode) => {
      const result = (await sidecar.setMode(mode)) as {
        ok?: boolean
        mode?: string
        message?: string
        ip?: string
      }
      // `/mode` clears the sidecar stop latch before switching; a failed switch leaves the latch
      // wherever the engine actually has it, so read the real state instead of assuming.
      await refreshStopGate()
      if (result.ok === false) return `infinite: ${result.message ?? `could not set ${mode}`}`
      const detail = result.ip ? ` (${result.ip})` : ""
      try {
        await sidecar.applyEnv()
      } catch (error) {
        scheduleEnvSyncRetry()
        const message = error instanceof Error ? error.message : String(error)
        return `infinite: mode ${result.mode ?? mode}${detail} set, but proxy env sync failed (${message}); retrying`
      }
      return `infinite: mode ${result.mode ?? mode}${detail}${result.message ? ` -- ${result.message}` : ""}`
    }

    await ctx.command.transform((editor) => {
      editor.add({
        name: "infinite",
        description:
          "Infinite: status | new-ip | check | stop | stop-forever | auto | warp | tor | proxy | socks | mullvad | windscribe | psiphon | lantern | urnetwork | direct | forget | force-unlock | lock-holder | diagnostics | agents | tokens | dashboard | export",
        execute: async ({ sessionID, prompt, delivery }) => {
          try {
            const words = prompt.text.trim().toLowerCase().split(/\s+/).filter(Boolean)
            const arg = words[0] || "status"
            const rest = words[1]
            let text: string
            switch (arg) {
            case "new-ip": {
              const result = await sidecar.newIp()
              await refreshStopGate()
              text = result.ok
                ? `infinite: new exit ${result.ip ?? "(unknown)"} -- ${result.message}`
                : `infinite: no clean exit -- ${result.message}`
              break
            }
            case "check": {
              const result = await sidecar.checkIp()
              text = result.ok
                ? `infinite: exit ${result.ip ?? "(unknown)"}`
                : `infinite: check failed -- ${result.message ?? "no answer"}`
              break
            }
            case "on":
            case "auto":
              text = await applyMode("AUTO")
              break
            case "off":
            case "direct":
            case "none":
              text = await applyMode("NONE")
              break
            case "warp":
              text = await applyMode("WARP")
              break
            case "tor":
              text = await applyMode("TOR")
              break
            case "proxy":
              text = await applyMode("PROXY")
              break
            case "socks":
              text = await applyMode("SOCKS")
              break
            case "mullvad":
              text = await applyMode("MULLVAD")
              break
            case "windscribe":
              text = await applyMode("WINDSCRIBE")
              break
            case "psiphon":
              text = await applyMode("PSIPHON")
              break
            case "lantern":
              text = await applyMode("LANTERN")
              break
            case "urnetwork":
              text = await applyMode("URNETWORK")
              break
            case "stop":
            case "cancel": {
              const result = await sidecar.cancel()
              if (result.ok === true) {
                observeStop(true, result.stopGeneration, stopObservationSeq(), result.instanceId)
                if (typeof result.stopGeneration !== "number" || typeof result.instanceId !== "string") {
                  await refreshStopGate()
                }
                text = `infinite: ${result.message ?? "rotation stopped"}`
              } else {
                await refreshStopGate()
                text = `infinite: stop failed -- ${result.message ?? "sidecar did not confirm"}`
              }
              break
            }
            case "stop-forever": {
              const result = await sidecar.stopForever()
              if (result.ok === true) {
                observeStop(true, result.stopGeneration, stopObservationSeq(), result.instanceId)
                if (typeof result.stopGeneration !== "number" || typeof result.instanceId !== "string") {
                  await refreshStopGate()
                }
                text = `infinite: ${result.message ?? "continuous rotation stopped"}`
              } else {
                await refreshStopGate()
                text = `infinite: stop failed -- ${result.message ?? "sidecar did not confirm"}`
              }
              break
            }
            case "force-unlock": {
              const result = (await sidecar.forceUnlock()) as { message?: string; result?: string }
              text = `infinite: ${result.message ?? (result.result ? `unlocked (${result.result})` : "lock cleared")}`
              break
            }
            case "lock-holder": {
              const result = (await sidecar.lockHolder()) as { result?: string; message?: string }
              const holder = result.result || result.message || ""
              text = holder ? `infinite: lock held by ${holder}` : "infinite: lock is free"
              break
            }
            case "forget": {
              const result = (await sidecar.clearBurned()) as { message?: string }
              text = `infinite: ${result.message ?? "used exits forgotten"}`
              break
            }
            case "diagnostics":
            case "diag": {
              const result = await sidecar.diagnostics()
              text = `infinite diagnostics\n${result.result ?? "(empty)"}`
              break
            }
            case "agents": {
              if (rest === "on" || rest === "off") {
                const result = await sidecar.setAgentsEnabled(rest === "on")
                invalidateAutoJb()
                await sidecar.applyEnv()
                text = `infinite: Auto JB ${result.state?.enabled ? "on" : "off"} (${result.state?.active ?? "default"})`
              } else {
                const state = await sidecar.agentsMd()
                text = `infinite: Auto JB ${state.enabled ? "on" : "off"}, active ${state.active}, ${state.content.length} characters, ${state.presets.length} presets`
              }
              break
            }
            case "tokens":
            case "token": {
              const tokens = await sidecar.tokens()
              text = `infinite: tokens\n${tokensText(tokens as unknown as Record<string, unknown>)}`
              break
            }
            case "dashboard": {
              const dash = await sidecar.dashboard()
              text = [
                `infinite: dashboard`,
                tokensText(dash as unknown as Record<string, unknown>),
              ].join("\n")
              break
            }
            case "export": {
              const data = await sidecar.exportData()
              text = `infinite: export\n${JSON.stringify(data, null, 2)}`
              break
            }
            default:
              text = `infinite\n${statusText((await readStatus()) ?? (await sidecar.status()))}`
          }
            await ctx.session.prompt({ sessionID, text, delivery })
          } catch (error) {
            const message = error instanceof Error ? error.message : String(error)
            await ctx.session
              .prompt({ sessionID, text: `infinite: command failed -- ${message}`, delivery })
              .catch(() => {})
          }
        },
      })
    })

    // Keep the process env on the sidecar's current answer; a dead sidecar is restarted so the
    // gate comes back, and env is cleared when it cannot be reached so traffic never points at a
    // dead gate.
    let watchdogBusy = false
    const watchdog = setInterval(() => {
      if (watchdogBusy || disposed) return
      watchdogBusy = true
      void (async () => {
        try {
          if (disposed) return
          if (await sidecar.ensure()) {
            if (!disposed) await sidecar.applyEnv()
            return
          }
          if (!disposed) sidecar.clearEnv()
        } catch (error) {
          console.warn("[infinite] watchdog tick failed", error)
          if (!disposed) sidecar.clearEnv()
        } finally {
          watchdogBusy = false
        }
      })()
    }, 10_000)

    // GUI and TUI Stop actions talk straight to the sidecar and bypass this plugin instance, so
    // pull `/status` once a second to latch their Stop in the shared gate promptly. Every recovery
    // path also refreshes before acting; the poll closes idle/delayed timers between events.
    const stopWatch = setInterval(() => {
      if (disposed || stopSyncBusy) return
      stopSyncBusy = true
      void refreshStopGate().finally(() => {
        stopSyncBusy = false
      })
    }, 1_000)

    return async () => {
      disposed = true
      clearInterval(watchdog)
      clearInterval(stopWatch)
      stopState.onStop.delete(clearLimitTracking)
      controller.abort()
      notifyActiveChanged()
      void rpc.dispose().catch(() => {
        // the plugin is going away; a failed unregister changes nothing
      })
      for (const cleanup of providersCleanup) {
        try {
          cleanup()
        } catch {
          // already torn down
        }
      }
      sidecar.stop()
      if (autoResumeTasks.size > 0) {
        await Promise.race([
          Promise.allSettled([...autoResumeTasks]).then(() => undefined),
          new Promise<void>((resolve) => setTimeout(resolve, 1_500)),
        ])
      }
    }
  },
})
