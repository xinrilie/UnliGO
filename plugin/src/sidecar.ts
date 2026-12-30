import { execFileSync, spawn, type ChildProcess } from "node:child_process"
import { existsSync } from "node:fs"
import { connect } from "node:net"
import path from "node:path"
import { fileURLToPath } from "node:url"
import { controlHeaders } from "./control"

const CONTROL_HOST = "127.0.0.1"
const CONTROL_PORT = 18130
const CONTROL = `http://${CONTROL_HOST}:${CONTROL_PORT}`
const CONTROL_PROTOCOL = 2

// The sidecar writes `control.token` before it binds the port, so a live sidecar always has one.
// A missing file means the sidecar is not up yet; the empty header makes that request fail fast
// instead of throwing out of the watchdog.
function tryAuth(): Record<string, string> | null {
  try {
    return controlHeaders()
  } catch {
    return null
  }
}

function auth(): Record<string, string> {
  return tryAuth() ?? {}
}

const here = path.dirname(fileURLToPath(import.meta.url))
const pkgRoot = path.resolve(here, "..")
const exe = process.platform === "win32" ? "infinite-sidecar.exe" : "infinite-sidecar"

export type Mode =
  | "AUTO"
  | "WARP"
  | "TOR"
  | "PROXY"
  | "SOCKS"
  | "MULLVAD"
  | "WINDSCRIBE"
  | "PSIPHON"
  | "LANTERN"
  | "URNETWORK"
  | "NONE"

export type EngineOptions = {
  auto: boolean
  country: string
  custom: string
  attempts: number
  rotateUrl: string
  vpnLocations: string
  socks: string
  burned: number
  autoRoute: boolean
  warpStable: boolean
  failClosed: boolean
  chainProxiesViaWarp: boolean
  rotateForever: boolean
  autoResumeGoal: boolean
}

export type Status = {
  ok: boolean
  mode: Mode | string
  active: string
  proxy: string | null
  ip: string
  burned: number
  rotating: boolean
  recovering: boolean
  warp: boolean
  tor: boolean
  routes?: {
    warp?: boolean
    tor?: boolean
    psiphon?: boolean
    lantern?: boolean
    mullvad?: boolean
    windscribe?: boolean
  }
  gate: string
  control: string
  options: EngineOptions
  message: string
  attempt: number | null
  budget: number | null
  forever: boolean
  statusIp: string | null
  stopped?: boolean
  stopGeneration?: number
  instanceId?: string
}

export type RotateResult = {
  ok: boolean
  proxy?: string
  ip?: string
  tried?: number
  message: string
  stopped?: boolean
  stopGeneration?: number
  instanceId?: string
}

export type AgentsState = {
  ok: boolean
  enabled: boolean
  custom: boolean
  active: string
  content: string
  file?: string
  presets: { id: string; name: string; content?: string }[]
  bundled: { id: string; name: string; content?: string }[]
  note?: string | null
}

export type LimitEvent = {
  at: number
  sessionID: string
  kind: string
  recoveredAt: number | null
  recoveryMs: number | null
  reason?: string
}

export type Dashboard = {
  ok: boolean
  allTime?: Record<string, number>
  ip?: string
  ipTokens?: Record<string, number>
  ipCount?: number
  limitEvents?: LimitEvent[]
  openLimitEvents?: number
  latestRecoveryMs?: number | null
  avgRecoveryMs?: number | null
  perExit?: { ip: string; ok: number; total: number; successRate: number }[]
}

const ENV_KEYS = [
  "HTTP_PROXY",
  "HTTPS_PROXY",
  "ALL_PROXY",
  "http_proxy",
  "https_proxy",
  "all_proxy",
  "NO_PROXY",
  "no_proxy",
  "OPENCODE_CONFIG_CONTENT",
  "OPENCODE_INFINITE_AUTO_JB_FILE",
  "OPENCODE_DISABLE_CHANNEL_DB",
  "OPENCODE_INFINITE_FREE_RETRY",
  "OPENCODE_INFINITE_FREE_FALLBACK",
  "OPENCODE_NATIVE_DIR",
] as const

const ENV_TIMEOUT_MS = 3_000
// Windows treats environment names case-insensitively; touching both HTTP_PROXY and http_proxy
// there would record the already-applied value as the second key's baseline and defeat clearEnv.
const WINDOWS_ENV = process.platform === "win32"

export class Sidecar {
  private child: ChildProcess | null = null
  private baseline = new Map<string, string | undefined>()
  private touched = new Set<string>()
  private envSync: Promise<void> | null = null
  private envPending = false
  private envEpoch = 0
  private stopped = false
  private starting: Promise<void> | null = null
  private readonly closed = new AbortController()

  start(): Promise<void> {
    if (this.stopped) return Promise.resolve()
    if (this.starting) return this.starting
    this.starting = this.startOnce().finally(() => {
      this.starting = null
    })
    return this.starting
  }

  private async adopt(): Promise<void> {
    if (this.stopped) return
    await this.applyEnv().catch((error) => console.warn("[infinite] initial proxy env sync failed", error))
  }

  private async startOnce(): Promise<void> {
    if (this.stopped) return
    if (await this.healthy()) {
      await this.adopt()
      return
    }
    // A sidecar from an older build may still own the loopback port: it answers HTTP but has
    // no control token or protocol marker, so `healthy()` rejects it. Give a genuinely starting
    // instance a short grace period, then retire the stale process before spawning ours.
    if (await portListening(CONTROL_HOST, CONTROL_PORT)) {
      const graceEnd = Date.now() + 1_500
      while (!this.stopped && Date.now() < graceEnd) {
        await sleep(150)
        if (await this.healthy()) {
          await this.adopt()
          return
        }
      }
      if (this.stopped) return
      await retireConflictingSidecar()
    }
    if (this.stopped) return
    const binary = candidatePaths().find((p) => existsSync(p))
    if (!binary) {
      throw new Error(
        "infinite: sidecar binary not found. Build it with `cargo build --release` in sidecar/, " +
          "or set INFINITE_SIDECAR to the executable path.",
      )
    }
    if (this.stopped) return
    let spawnError: Error | null = null
    const child = spawn(binary, [], {
      stdio: "ignore",
      windowsHide: true,
      detached: false,
    })
    this.child = child
    const killSpawned = () => {
      if (this.child === child) this.child = null
      try {
        child.kill()
      } catch {
        // already gone
      }
    }
    child.on("error", (error) => {
      spawnError = error instanceof Error ? error : new Error(String(error))
      if (this.child === child) this.child = null
    })
    child.on("exit", () => {
      if (this.child === child) this.child = null
    })
    const deadline = Date.now() + 20_000
    while (Date.now() < deadline) {
      if (this.stopped) {
        killSpawned()
        return
      }
      if (spawnError) throw new Error(`infinite: sidecar failed to start: ${spawnError.message}`)
      if (await this.healthy()) {
        if (this.stopped) {
          killSpawned()
          return
        }
        await this.adopt()
        return
      }
      if (this.stopped) {
        killSpawned()
        return
      }
      if (!this.child && !spawnError) {
        throw new Error("infinite: sidecar exited before it answered on 127.0.0.1:18130")
      }
      await sleep(150)
    }
    if (this.stopped) {
      killSpawned()
      return
    }
    throw new Error("infinite: sidecar did not answer on 127.0.0.1:18130 within 20s")
  }

  /** Restarts a dead sidecar; safe to call from the watchdog on every tick. */
  async ensure(): Promise<boolean> {
    if (this.stopped) return false
    if (await this.healthy()) return !this.stopped
    if (this.stopped) return false
    try {
      await this.start()
      if (this.stopped) return false
      return await this.healthy()
    } catch (error) {
      console.warn("[infinite] sidecar restart failed", error)
      return false
    }
  }

  async healthy(): Promise<boolean> {
    const headers = tryAuth()
    // An HTTP 200 from a legacy unauthenticated sidecar is not ours: without a readable token
    // and the protocol marker, the GUI's RPC token lookup would fail on every poll.
    if (!headers) return false
    try {
      const res = await fetch(`${CONTROL}/status`, {
        headers,
        signal: AbortSignal.timeout(1000),
      })
      if (!res.ok) return false
      const body = (await res.json().catch(() => null)) as { ok?: unknown; controlProtocol?: unknown } | null
      return !!body && body.ok === true && body.controlProtocol === CONTROL_PROTOCOL
    } catch {
      return false
    }
  }

  status(timeoutMs = 180_000): Promise<Status> {
    return this.get<Status>("/status", timeoutMs)
  }

  rotate(stopGeneration?: number): Promise<RotateResult> {
    const suffix = typeof stopGeneration === "number" ? `?stopGeneration=${stopGeneration}` : ""
    return this.post<RotateResult>(`/rotate${suffix}`)
  }

  newIp(): Promise<RotateResult> {
    return this.post<RotateResult>("/new-ip")
  }

  setMode(mode: Mode | string) {
    return this.post(`/mode?mode=${encodeURIComponent(mode)}`)
  }

  clearBurned() {
    return this.post("/clear-burned")
  }

  cancel(): Promise<{ ok: boolean; message?: string; stopped?: boolean; stopGeneration?: number; instanceId?: string }> {
    return this.post("/cancel")
  }

  prepare() {
    return this.post("/prepare")
  }

  options(timeoutMs = 180_000): Promise<EngineOptions> {
    return this.get<EngineOptions>("/options", timeoutMs)
  }

  setOptions(next: Partial<EngineOptions>) {
    return this.post<{ ok: boolean; options: EngineOptions }>("/options", next)
  }

  checkIp() {
    return this.post<{ ok: boolean; ip?: string; message?: string }>("/check-ip")
  }

  tokens(): Promise<{
    ok: boolean
    allTime: Record<string, number>
    ipTokens: Record<string, number>
    ip: string
    ipCount: number
    limitEvents?: LimitEvent[]
    openLimitEvents?: number
    latestRecoveryMs?: number | null
    avgRecoveryMs?: number | null
    perExit?: { ip: string; ok: number; total: number; successRate: number }[]
  }> {
    return this.get("/tokens")
  }

  dashboard(): Promise<Dashboard> {
    return this.get("/dashboard")
  }

  exportData(): Promise<Record<string, unknown>> {
    return this.get("/export")
  }

  recordTokens(sessionID: string, tokens: Record<string, unknown>, ip?: string) {
    return this.post<{ ok: boolean; applied?: boolean }>("/tokens/record", { sessionID, tokens, ...(ip ? { ip } : {}) })
  }

  stopForever(): Promise<{
    ok: boolean
    message?: string
    stopped?: boolean
    stopGeneration?: number
    instanceId?: string
  }> {
    return this.post<{
      ok: boolean
      message?: string
      stopped?: boolean
      stopGeneration?: number
      instanceId?: string
    }>("/stop-forever")
  }

  fetchProxyList(url: string) {
    return this.post<{ ok: boolean; text?: string }>("/proxy/fetch-list", { url })
  }

  dictate() {
    return this.post<{ ok: boolean; message?: string }>("/dictate")
  }

  /** Hand a free-limit session to the sidecar watch loop; true means it owns rotation + resume. */
  requestLimitRecovery(sessionID: string) {
    return this.post<{
      ok: boolean
      handled?: boolean
      message?: string
      stopped?: boolean
      stopGeneration?: number
      instanceId?: string
    }>("/request-limit-recovery", { sessionID })
  }

  history(): Promise<{ ok: boolean; history: { at: number; mode: string; ok: boolean; ip?: string }[] }> {
    return this.get("/history")
  }

  defaults() {
    return this.post<{ ok: boolean; options: EngineOptions }>("/defaults")
  }

  diagnostics(): Promise<{ ok: boolean; result: string }> {
    return this.get("/diagnostics")
  }

  setAutoRoute(on: boolean) {
    return this.post(`/auto-route?on=${on ? 1 : 0}`)
  }

  autoConnect() {
    return this.post("/auto-connect")
  }

  forceUnlock() {
    return this.post("/force-unlock")
  }

  lockHolder() {
    return this.get("/lock-holder")
  }

  providers() {
    return this.get<Record<string, unknown>>("/providers")
  }

  ensureProviders() {
    return this.post("/providers/ensure")
  }

  saveProviders(body: { deepaiKey: string; omnirouteUrl: string; omnirouteKey: string; refreshOmni: boolean }) {
    return this.post("/providers/save", body)
  }

  deepaiLogin() {
    return this.post("/providers/deepai-login")
  }

  agentsMd(timeoutMs = 180_000): Promise<AgentsState> {
    return this.get<AgentsState>("/agents-md", timeoutMs)
  }

  setAgentsEnabled(enabled: boolean) {
    return this.post<{ ok: boolean; state: AgentsState }>(`/agents-md/enabled?value=${enabled ? 1 : 0}`)
  }

  setAgentsContent(content: string) {
    return this.post<{ ok: boolean; state: AgentsState }>("/agents-md/content", { content })
  }

  resetAgentsContent() {
    return this.post<{ ok: boolean; state: AgentsState }>("/agents-md/reset")
  }

  saveAgentsPreset(name: string, content: string) {
    return this.post<{ ok: boolean; state: AgentsState }>("/agents-md/preset", { name, content })
  }

  deleteAgentsPreset(id: string) {
    return this.post<{ ok: boolean; state: AgentsState }>(`/agents-md/preset/delete?id=${encodeURIComponent(id)}`)
  }

  agentsPreset(id: string) {
    return this.get<{ ok: boolean; content: string }>(`/agents-md/preset?id=${encodeURIComponent(id)}`)
  }

  private async decode<T>(res: Response, route: string): Promise<T> {
    const text = await res.text()
    let body: unknown = undefined
    if (text) {
      try {
        body = JSON.parse(text)
      } catch {
        body = undefined
      }
    }
    if (res.ok) {
      if (!body || typeof body !== "object" || Array.isArray(body)) {
        throw new Error(
          body === undefined
            ? `infinite: sidecar ${route} returned HTTP ${res.status} without a JSON body`
            : `infinite: sidecar ${route} returned an invalid JSON body`,
        )
      }
      return body as T
    }
    // Error replies carry { ok: false, message } and callers inspect `ok`; hand the parsed body
    // back so an engine-level failure is reported with its real message instead of a cast of null.
    if (body && typeof body === "object" && !Array.isArray(body)) {
      const record = body as { ok?: unknown; message?: unknown }
      if (record.ok === false) return body as T
      const message = typeof record.message === "string" ? `: ${record.message}` : ""
      throw new Error(`infinite: sidecar ${route} failed (HTTP ${res.status}${message})`)
    }
    throw new Error(`infinite: sidecar ${route} failed (HTTP ${res.status})${text ? `: ${text.slice(0, 200)}` : ""}`)
  }

  private async get<T>(route: string, timeoutMs = 180_000): Promise<T> {
    const res = await fetch(`${CONTROL}${route}`, {
      headers: auth(),
      signal: AbortSignal.any([this.closed.signal, AbortSignal.timeout(timeoutMs)]),
    })
    return this.decode<T>(res, route)
  }

  private async post<T = Record<string, unknown>>(route: string, body?: unknown): Promise<T> {
    const res = await fetch(`${CONTROL}${route}`, {
      method: "POST",
      headers: body === undefined ? auth() : { ...auth(), "content-type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: AbortSignal.any([this.closed.signal, AbortSignal.timeout(300_000)]),
    })
    return this.decode<T>(res, route)
  }

  /**
   * Re-sync the server's environment with the sidecar's current answer. Bun reads the proxy
   * variables per request and the fork's hooks read the flags when they run. GUI edits talk to the
   * sidecar directly, so the next prompt, rotation, command or watchdog tick picks them up without
   * a restart. A key the engine stops returning falls back to the process's original value.
   * Concurrent callers share one pass and queue one more if they arrived while it was in flight.
   */
  applyEnv(): Promise<void> {
    if (this.stopped) return Promise.resolve()
    if (this.envSync) {
      this.envPending = true
      return this.envSync
    }
    this.envSync = (async () => {
      try {
        do {
          this.envPending = false
          await this.syncEnv()
        } while (this.envPending && !this.stopped)
      } finally {
        this.envPending = false
        this.envSync = null
      }
    })()
    return this.envSync
  }

  private async syncEnv(): Promise<void> {
    const epoch = this.envEpoch
    const env = await this.get<Record<string, unknown>>("/env", ENV_TIMEOUT_MS)
    if (this.stopped || epoch !== this.envEpoch) return
    if (!env || typeof env !== "object" || Array.isArray(env)) {
      throw new Error("infinite: sidecar /env returned an invalid body")
    }
    if (env.ok === false) {
      const message = typeof env.message === "string" ? `: ${env.message}` : ""
      throw new Error(`infinite: sidecar /env failed${message}`)
    }
    // Validate the whole payload before touching the process environment so a malformed
    // reply cannot partially apply a stale mix of old and new proxy settings.
    const desiredByKey = new Map<string, string | undefined>()
    for (const key of ENV_KEYS) {
      if (WINDOWS_ENV && key !== key.toUpperCase()) continue
      const raw = env[key]
      if (raw === undefined) {
        desiredByKey.set(key, undefined)
        continue
      }
      if (typeof raw !== "string") {
        throw new Error(`infinite: sidecar /env returned a non-string value for ${key}`)
      }
      desiredByKey.set(key, raw.length > 0 ? raw : undefined)
    }
    if (this.stopped || epoch !== this.envEpoch) return
    for (const key of ENV_KEYS) {
      if (WINDOWS_ENV && key !== key.toUpperCase()) continue
      const desired = desiredByKey.get(key)
      const isNoProxy = key === "NO_PROXY" || key === "no_proxy"
      if (!this.touched.has(key) && desired === undefined && !isNoProxy) continue
      if (!this.baseline.has(key)) this.baseline.set(key, process.env[key])
      const base = this.baseline.get(key)
      const target = isNoProxy ? mergeNoProxy(base, desired) : (desired ?? base)
      if (target === undefined) delete process.env[key]
      else if (process.env[key] !== target) process.env[key] = target
      this.touched.add(key)
    }
  }

  clearEnv(): void {
    this.envEpoch++
    if (this.touched.size === 0) return
    for (const key of this.touched) {
      const original = this.baseline.get(key)
      if (original === undefined) delete process.env[key]
      else process.env[key] = original
    }
    this.touched.clear()
    this.baseline.clear()
  }

  stop() {
    if (this.stopped) return
    this.stopped = true
    this.closed.abort()
    this.clearEnv()
    if (this.child) {
      try {
        this.child.kill()
      } catch {
        // already gone
      }
      this.child = null
    }
  }
}

function portListening(host: string, port: number, timeoutMs = 400): Promise<boolean> {
  return new Promise((resolve) => {
    const socket = connect({ host, port })
    let settled = false
    const finish = (open: boolean) => {
      if (settled) return
      settled = true
      socket.destroy()
      resolve(open)
    }
    socket.setTimeout(timeoutMs, () => finish(false))
    socket.once("connect", () => finish(true))
    socket.once("error", () => finish(false))
  })
}

function isInfiniteSidecarName(name: string): boolean {
  const base = name.trim().replace(/^"|"$/g, "").split(/[\\/]/).pop()?.toLowerCase() ?? ""
  return base === "infinite-sidecar" || base === "infinite-sidecar.exe"
}

function listenerPidsWindows(): number[] {
  try {
    const out = execFileSync("netstat", ["-ano", "-p", "tcp"], {
      encoding: "utf8",
      windowsHide: true,
      timeout: 5_000,
    })
    const endpoint = new RegExp(`:${CONTROL_PORT}$`)
    const pids: number[] = []
    for (const line of out.split(/\r?\n/)) {
      const cols = line.trim().split(/\s+/)
      if (cols.length < 5 || cols[0].toUpperCase() !== "TCP") continue
      if (!endpoint.test(cols[1])) continue
      if (!/^(0\.0\.0\.0|\[::\]):0$/.test(cols[2])) continue
      const pid = Number(cols[4])
      if (Number.isInteger(pid) && pid > 0 && !pids.includes(pid)) pids.push(pid)
    }
    return pids
  } catch {
    return []
  }
}

function listenerPidsUnix(): number[] {
  try {
    const out = execFileSync("lsof", ["-nP", `-iTCP:${CONTROL_PORT}`, "-sTCP:LISTEN", "-t"], {
      encoding: "utf8",
      timeout: 5_000,
    })
    return out
      .split(/\s+/)
      .map(Number)
      .filter((pid) => Number.isInteger(pid) && pid > 0)
  } catch {
    return []
  }
}

function processName(pid: number): string {
  if (process.platform === "win32") {
    try {
      const out = execFileSync("tasklist", ["/FI", `PID eq ${pid}`, "/FO", "CSV", "/NH"], {
        encoding: "utf8",
        windowsHide: true,
        timeout: 5_000,
      })
      const row = out.split(/\r?\n/).find((line) => line.trim().startsWith('"'))
      const match = row ? /^"([^"]+)"/.exec(row.trim()) : null
      return match ? match[1] : ""
    } catch {
      return ""
    }
  }
  try {
    return execFileSync("ps", ["-p", String(pid), "-o", "comm="], { encoding: "utf8", timeout: 5_000 }).trim()
  } catch {
    return ""
  }
}

function killProcess(pid: number): void {
  if (process.platform === "win32") {
    execFileSync("taskkill", ["/PID", String(pid), "/T", "/F"], {
      stdio: "ignore",
      windowsHide: true,
      timeout: 5_000,
    })
  } else {
    process.kill(pid, "SIGTERM")
  }
}

async function retireConflictingSidecar(): Promise<void> {
  if (!(await portListening(CONTROL_HOST, CONTROL_PORT))) return
  const pids = process.platform === "win32" ? listenerPidsWindows() : listenerPidsUnix()
  if (!pids.length) {
    throw new Error(
      `infinite: ${CONTROL_HOST}:${CONTROL_PORT} is already in use by another process; close it and restart OpenCode`,
    )
  }
  const killed: number[] = []
  for (const pid of pids) {
    const name = processName(pid)
    if (!isInfiniteSidecarName(name)) {
      throw new Error(
        `infinite: ${CONTROL_HOST}:${CONTROL_PORT} is held by ${name || "another process"} (pid ${pid}); close it and restart OpenCode`,
      )
    }
    try {
      killProcess(pid)
      killed.push(pid)
    } catch {
      // the process may have exited between listing and killing
    }
  }
  const deadline = Date.now() + 4_000
  while (Date.now() < deadline) {
    if (!(await portListening(CONTROL_HOST, CONTROL_PORT))) return
    await sleep(150)
  }
  throw new Error(
    `infinite: stale sidecar (pid ${killed.join(", ") || "?"}) did not release ${CONTROL_HOST}:${CONTROL_PORT}`,
  )
}

function candidatePaths(): string[] {
  const out: string[] = []
  if (process.env.INFINITE_SIDECAR) out.push(process.env.INFINITE_SIDECAR)
  out.push(path.join(pkgRoot, "sidecar", "bin", exe))
  out.push(path.join(pkgRoot, "sidecar", "target", "release", exe))
  out.push(path.join(pkgRoot, "sidecar", "target", "debug", exe))
  return out
}

function mergeNoProxy(...values: (string | undefined)[]): string {
  const parts = new Set<string>()
  for (const value of values) {
    for (const part of (value ?? "").split(",")) {
      const trimmed = part.trim()
      if (trimmed) parts.add(trimmed)
    }
  }
  parts.add("127.0.0.1")
  parts.add("localhost")
  parts.add("::1")
  return [...parts].join(",")
}

function sleep(ms: number) {
  return new Promise((resolve) => setTimeout(resolve, ms))
}
