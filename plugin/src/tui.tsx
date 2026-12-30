import { Plugin } from "@opencode/plugin/tui"
import { createSignal, onCleanup } from "solid-js"
import { controlHeaders } from "./control"
import { panelLines, tokensText, type TokensPayload, type UsagePayloadLite } from "./panellines"
import {
  VERSION as PLUGIN_VERSION,
  checkForUpdate,
  fetchReleaseNotes,
  startUpdate,
  type UpdateCheck,
} from "./update"

const CONTROL = "http://127.0.0.1:18130"

type Options = {
  auto?: boolean
  country?: string
  attempts?: number
  rotateForever?: boolean
  autoResumeGoal?: boolean
  autoRoute?: boolean
  warpStable?: boolean
  failClosed?: boolean
  chainProxiesViaWarp?: boolean
  custom?: string
  socks?: string
  rotateUrl?: string
  vpnLocations?: string
}

type Status = {
  ok: boolean
  mode: string
  active: string
  ip: string
  proxy: string | null
  rotating: boolean
  recovering: boolean
  burned: number
  blocked?: boolean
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
  message?: string
  options?: Options
}

const MODES: { id: string; label: string; hint: string }[] = [
  { id: "AUTO", label: "Auto", hint: "WARP, proxies and Tor in order" },
  { id: "WARP", label: "WARP", hint: "Cloudflare WARP tunnel" },
  { id: "TOR", label: "Tor", hint: "Tor network" },
  { id: "PROXY", label: "Proxy", hint: "Your proxy list or the free list" },
  { id: "SOCKS", label: "SOCKS5", hint: "Your SOCKS5 servers" },
  { id: "MULLVAD", label: "Mullvad", hint: "Mullvad app switcher" },
  { id: "WINDSCRIBE", label: "Windscribe", hint: "Windscribe app switcher" },
  { id: "PSIPHON", label: "Psiphon", hint: "Psiphon network" },
  { id: "LANTERN", label: "Lantern", hint: "Lantern network" },
  { id: "URNETWORK", label: "URnetwork", hint: "Residential exits" },
  { id: "NONE", label: "None", hint: "Direct connection" },
]

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value)
}

async function request<T>(route: string, init?: RequestInit, timeoutMs = 1500): Promise<T | null> {
  try {
    let auth: Record<string, string>
    try {
      auth = controlHeaders()
    } catch {
      // the sidecar writes the token before it binds; no token means no sidecar yet
      return null
    }
    const headers = new Headers(init?.headers)
    for (const [key, value] of Object.entries(auth)) headers.set(key, value)
    const res = await fetch(`${CONTROL}${route}`, {
      ...init,
      headers,
      signal: AbortSignal.timeout(timeoutMs),
    })
    let body: unknown = undefined
    try {
      body = await res.json()
    } catch {
      body = undefined
    }
    if (!isRecord(body)) return null
    if (body.ok === false) return body as T
    if (!res.ok && res.status >= 500) {
      return { ok: false, ...(typeof body.message === "string" ? { message: body.message } : {}) } as T
    }
    if (!res.ok) return null
    return body as T
  } catch {
    return null
  }
}

const getStatus = async (): Promise<Status | null> => {
  const res = await request<Status & { ok?: unknown }>("/status", undefined, 1200)
  if (!res || res.ok === false || typeof res.mode !== "string") return null
  return res
}
const post = <T = Record<string, unknown>>(route: string, timeoutMs = 300_000) =>
  request<T>(route, { method: "POST" }, timeoutMs)

function label(status: Status | null): string {
  if (!status) return "infinite: sidecar down"
  const engine = status.active && status.active !== status.mode ? `/${status.mode.toLowerCase()}` : ""
  const busy = status.rotating ? " rotating" : status.recovering ? " changing IP" : ""
  const exit = status.blocked ? "blocked" : status.ip || (status.active === "NONE" ? "direct" : "no exit")
  return `infinite ${status.mode}${engine} ${exit}${busy}`
}

function statusText(s: Status): string {
  const o = s.options || {}
  return [
    `mode: ${s.mode} (active route ${s.active || "NONE"})`,
    `exit: ${s.ip || "(none yet)"}`,
    `proxy: ${s.proxy ?? "(direct)"}`,
    `rotating: ${s.rotating ? "yes" : "no"} / recovering: ${s.recovering ? "yes" : "no"} / blocked: ${s.blocked ? "yes" : "no"}`,
    `spent exits: ${s.burned}`,
    `auto-rotate: ${o.auto === false ? "off" : "on"} / attempts: ${o.attempts ?? 15}`,
    `rotate until it works: ${o.rotateForever ? "on" : "off"} / auto-resume goal: ${o.autoResumeGoal ? "on" : "off"}`,
    `warp stable: ${o.warpStable ? "on" : "off"} / fail closed: ${o.failClosed ? "on" : "off"}`,
    `warp tunnel: ${s.warp ? "ready" : "not available"} / tor: ${s.tor ? "active" : "not active"} / auto route: ${o.autoRoute ? "on" : "off"}`,
    s.routes
      ? `installed: warp=${s.routes.warp ? "yes" : "no"} tor=${s.routes.tor ? "yes" : "no"} psiphon=${s.routes.psiphon ? "yes" : "no"} lantern=${s.routes.lantern ? "yes" : "no"} mullvad=${s.routes.mullvad ? "yes" : "no"} windscribe=${s.routes.windscribe ? "yes" : "no"}`
      : "",
    s.message ? `message: ${s.message}` : "",
  ]
    .filter(Boolean)
    .join("\n")
}

export default Plugin.define({
  id: "opencode.infinite.tui",
  async setup(context) {
    const [status, setStatus] = createSignal<Status | null>(null)
    const [totalTokens, setTotalTokens] = createSignal<number | undefined>(undefined)
    // Signed-manifest update state, cached in memory. Checked in the background at startup and
    // every 6h (same cadence as Desktop, gui/init.js) — never on the 4s status poll, and silent
    // on failure: a bad network or signature simply shows nothing.
    const [updateInfo, setUpdateInfo] = createSignal<UpdateCheck | null>(null)
    let updateChecking = false
    const refreshUpdate = async (force = false) => {
      if (updateChecking) return
      const cached = updateInfo()
      if (!force && cached) return
      updateChecking = true
      try {
        const res = await checkForUpdate(fetch, PLUGIN_VERSION)
        setUpdateInfo(res)
      } catch {
        // checkForUpdate already folds failures into { ok:false }; stay silent regardless.
      } finally {
        updateChecking = false
      }
    }
    void refreshUpdate(true)
    const updateTimer = setInterval(() => void refreshUpdate(true), 6 * 60 * 60 * 1000)
    onCleanup(() => clearInterval(updateTimer))

    const poll = async () => {
      setStatus(await getStatus())
      const t = await request<TokensPayload>("/tokens", undefined, 1200).catch(() => null)
      if (t && typeof t.allTime?.total === "number") setTotalTokens(t.allTime.total)
    }
    await poll()
    const timer = setInterval(() => void poll(), 4000)
    onCleanup(() => clearInterval(timer))

    context.ui.slot({
      append: "home.footer.status",
      render: () => <text fg={status() ? context.theme.text.base : context.theme.text.muted}>{label(status())}</text>,
    })

    // Right sidebar panel, inside the scroll area after Context/MCP (host slot
    // "sidebar.content", confirmed present in opencode v2.6.7). The old
    // "sidebar.footer" line was pinned outside the scroll box and got cut off
    // at the bottom of the screen, so it is gone.
    context.ui.slot({
      append: "sidebar.content",
      render: () => (
        <box flexDirection="column" paddingLeft={1} paddingRight={1} paddingTop={1} paddingBottom={1} gap={0}>
          <text fg={context.theme.text.base}>Infinite</text>
          {panelLines(status(), totalTokens(), updateInfo()?.ok && updateInfo()?.available ? { available: true, version: (updateInfo() as { version: string }).version } : null).map((line) => (
            <text fg={context.theme.text.muted}>{line}</text>
          ))}
        </box>
      ),
    })

    context.ui.slot({
      append: "session.composer.top",
      render: () => <text fg={status() ? context.theme.text.muted : context.theme.text.muted}>{label(status())}</text>,
    })

    const toast = (message: string, variant: "info" | "success" | "warning" | "error" = "info") =>
      context.ui.toast.show({ message, variant })

    // /infinite update and the palette command: re-check the signed manifest (or reuse the
    // background result), then offer Install only for a verified newer version. Release notes
    // are display-only; install authority always comes from the signed manifest (src/update.ts).
    const showUpdate = async () => {
      let res = updateInfo()
      if (!res || !res.ok) {
        res = await checkForUpdate(fetch, PLUGIN_VERSION)
        setUpdateInfo(res)
      }
      if (!res.ok) {
        await context.ui.dialog.alert({
          title: "Infinite: update",
          message: `Could not verify the signed update manifest (${res.error}).\n\nInstalled version: ${PLUGIN_VERSION}`,
        })
        return
      }
      if (!res.available) {
        await context.ui.dialog.alert({
          title: "Infinite: update",
          message: `Plugin is up to date (${PLUGIN_VERSION}).`,
        })
        return
      }
      const notes = await fetchReleaseNotes(fetch, res.version).catch(() => null)
      const notesText =
        notes && notes.ok
          ? `\n\n${notes.notes.name}${notes.notes.releasedAt ? ` (${notes.notes.releasedAt})` : ""}\n${notes.notes.description}`
          : ""
      const picked = await context.ui.dialog.select<string>({
        title: `Infinite: update ${res.version} available`,
        placeholder: `Installed ${PLUGIN_VERSION} · ${res.archiveName} (${(res.size / 1024 / 1024).toFixed(1)} MB)${notesText}`,
        options: [
          {
            title: `Install v${res.version}`,
            value: "install",
            description: "Download, verify SHA-256 against the signed manifest, then install. Restart OpenCode when it finishes.",
          },
          { title: "Not now", value: "cancel", description: "Keep the current version" },
        ],
      })
      if (picked !== "install") return
      try {
        startUpdate(res.version, res.sha256)
      } catch (error) {
        toast(`infinite: update failed to start (${error instanceof Error ? error.message : String(error)})`, "error")
        return
      }
      toast(`infinite: updating to v${res.version} in the background — restart OpenCode when it finishes`, "success")
    }

    const showStatus = async () => {
      const s = await getStatus()
      if (!s) {
        await context.ui.toast.show({ message: "infinite: sidecar is not running", variant: "error" })
        return
      }
      const tokens = await request<{ allTime?: { total: number }; ipTokens?: { total: number }; ip?: string }>("/tokens")
      const extra = tokens
        ? `\ntokens: total ${tokens.allTime?.total ?? 0} / IP ${tokens.ipTokens?.total ?? 0}${tokens.ip ? ` (${tokens.ip})` : ""}`
        : ""
      await context.ui.dialog.alert({ title: "OpenCode Infinite", message: `${statusText(s)}${extra}` })
    }

    const pickMode = async () => {
      const current = status()?.mode
      const picked = await context.ui.dialog.select<string>({
        title: "Infinite: connection mode",
        placeholder: "Pick a connection mode",
        current,
        options: MODES.map((m) => ({ title: m.label, value: m.id, description: m.hint })),
      })
      if (!picked) return
      const res = await post<{ ok?: boolean; mode?: string; ip?: string; message?: string }>(
        `/mode?mode=${encodeURIComponent(picked)}`,
      )
      if (!res) {
        toast("infinite: sidecar did not answer", "error")
        return
      }
      toast(
        res.ok === false ? `infinite: ${res.message ?? "mode failed"}` : `infinite: ${res.mode ?? picked}${res.ip ? ` ${res.ip}` : ""}`,
        res.ok === false ? "error" : "success",
      )
      await poll()
    }

    const rotate = async () => {
      const res = await post<{ ok?: boolean; ip?: string; message?: string }>("/new-ip")
      if (!res) {
        toast("infinite: sidecar did not answer", "error")
        return
      }
      toast(res.ok ? `infinite: new exit ${res.ip ?? "(unknown)"} — ${res.message ?? ""}` : `infinite: ${res.message ?? "rotation failed"}`, res.ok ? "success" : "error")
      await poll()
    }

    const setOptions = async (patch: Record<string, unknown>) => {
      const current = await request<Record<string, unknown>>("/options")
      if (!current || current.ok === false) {
        toast("infinite: sidecar did not answer", "error")
        return
      }
      const saved = await request<{ ok?: boolean; message?: string }>("/options", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ ...current, ...patch }),
      })
      if (!saved) {
        toast("infinite: sidecar did not answer", "error")
        return
      }
      toast(saved.ok === false ? `infinite: ${saved.message ?? "save failed"}` : "infinite: options saved", saved.ok === false ? "error" : "success")
      await poll()
    }

    const showTokens = async () => {
      const [tokens, usage] = await Promise.all([
        request<TokensPayload>("/tokens"),
        request<UsagePayloadLite>("/usage", undefined, 5000).catch(() => null),
      ])
      await context.ui.dialog.alert({ title: "Infinite: tokens", message: tokensText(tokens, usage) })
    }

    const runDictate = async () => {
      // Voice typing (Win+H) is Windows only, same gate as Desktop (init.js).
      if (typeof process !== "undefined" && process.platform !== "win32") {
        toast("infinite: voice typing (Win+H) is Windows only", "error")
        return
      }
      const res = await post<{ ok?: boolean; message?: string }>("/dictate", 15_000).catch(() => null)
      if (!res) {
        toast("infinite: sidecar did not answer", "error")
        return
      }
      toast(
        res.ok === false
          ? `infinite: ${res.message ?? "could not trigger Win+H"}`
          : "infinite: voice typing triggered (Win+H). Press Enter yourself to send.",
        res.ok === false ? "error" : "success",
      )
    }

    const showSettings = async () => {
      const s = await getStatus()
      if (!s) {
        toast("infinite: sidecar is not running", "error")
        return
      }
      const o = s.options || {}
      const on = (v?: boolean) => (v ? "on" : "off")
      type Opt = { value: string; label: string; hint?: string }
      const opts: Opt[] = [
        ...MODES.map((m) => ({ value: `mode:${m.id}`, label: `Mode: ${m.label}`, hint: m.hint })),
        { value: "opt:auto", label: `Auto-rotate: ${o.auto === false ? "off" : "on"}` },
        { value: "opt:autoRoute", label: `Auto route: ${on(o.autoRoute)}` },
        { value: "opt:rotateForever", label: `Rotate until it works: ${on(o.rotateForever)}` },
        { value: "opt:autoResumeGoal", label: `Auto-resume goal: ${on(o.autoResumeGoal)}` },
        { value: "opt:warpStable", label: `Warp stable: ${on(o.warpStable)}` },
        { value: "opt:failClosed", label: `Fail closed: ${on(o.failClosed)}` },
        { value: "opt:chainProxiesViaWarp", label: `Chain proxies via WARP: ${on(o.chainProxiesViaWarp)}` },
      ]
      const picked = await context.ui.dialog.select({ title: "Infinite settings", options: opts })
      if (!picked) return
      if (picked.startsWith("mode:")) {
        const mode = picked.slice(5)
        const res = await request<{ ok?: boolean; message?: string }>("/mode", { method: "POST", body: JSON.stringify({ mode }) }, 30_000)
        toast(res && res.ok !== false ? `infinite: switched to ${mode}` : `infinite: ${res?.message ?? "mode change failed"}`, res && res.ok !== false ? "success" : "error")
        await poll()
        return
      }
      const key = picked.slice(4) as keyof Options
      const current = s.options?.[key]
      const next = !(current === true)
      await setOptions({ [key]: next } as Partial<Options>)
    }

    const runSlash = async (raw?: string) => {
      try {
        const words = (raw ?? "").trim().toLowerCase().split(/\s+/).filter(Boolean)
        const arg = words[0] || "status"
        const rest = words[1]
        switch (arg) {
          case "status":
            await showStatus()
            break
          case "tokens":
            await showTokens()
            break
          case "dictate":
            await runDictate()
            break
          case "settings":
            await showSettings()
            break
          case "update":
            await showUpdate()
            break
          case "new-ip":
            await rotate()
            break
          case "mode":
            await pickMode()
            break
          case "fix": {
            const res = await post<{ ok?: boolean; message?: string; ip?: string }>("/auto-connect")
            toast(
              res
                ? res.ok === false
                  ? `infinite: ${res.message ?? "failed"}`
                  : `infinite: ${res.ip ?? ""} ${res.message ?? ""}`.trim()
                : "infinite: sidecar did not answer",
              res?.ok === false ? "error" : "success",
            )
            await poll()
            break
          }
          case "stop":
          case "cancel": {
            const res = await post<{ message?: string }>("/cancel", 10_000)
            toast(
              res ? `infinite: ${res.message ?? "rotation stopped"}` : "infinite: sidecar did not answer",
              res ? "info" : "error",
            )
            await poll()
            break
          }
          case "force-unlock": {
            const res = await post<{ result?: string; message?: string }>("/force-unlock", 10_000)
            toast(
              res
                ? `infinite: ${res.message ?? (res.result ? `unlocked (${res.result})` : "lock cleared")}`
                : "infinite: sidecar did not answer",
              res ? "info" : "error",
            )
            await poll()
            break
          }
          case "lock-holder": {
            const res = await request<{ result?: string; message?: string }>("/lock-holder", undefined, 10_000)
            if (!res) {
              toast("infinite: sidecar did not answer", "error")
              break
            }
            const holder = res.result || res.message || ""
            toast(holder ? `infinite: lock held by ${holder}` : "infinite: lock is free")
            break
          }
          case "auto-route": {
            const current = status()?.options?.autoRoute === true
            const next = rest === "on" ? true : rest === "off" ? false : !current
            const res = await post<{ ok?: boolean; message?: string }>(`/auto-route?on=${next ? 1 : 0}`, 30_000)
            if (!res) {
              toast("infinite: sidecar did not answer", "error")
              break
            }
            toast(`infinite: Auto route ${next ? "on" : "off"}${res.ok === false && res.message ? ` (${res.message})` : ""}`, res.ok === false ? "error" : "success")
            await poll()
            break
          }
          case "history": {
            const res = await request<{ ok?: boolean; history?: { at?: number; mode?: string; ok?: boolean; ip?: string }[] }>("/history", undefined, 10_000)
            if (!res || !Array.isArray(res.history)) {
              await context.ui.dialog.alert({ title: "Infinite history", message: res?.ok === false ? res.message ?? "History unavailable." : "History unavailable." })
              break
            }
            const items = res.history
            const text = items.length
              ? items
                  .slice()
                  .reverse()
                  .map((h) => `${h.at ? new Date(h.at).toLocaleTimeString() : "--:--"} · ${h.mode ?? "?"} · ${h.ok ? "ok" : "failed"}${h.ip ? ` · ${h.ip}` : ""}`)
                  .join("\n")
              : "No changes yet."
            await context.ui.dialog.alert({ title: "Infinite history", message: text })
            break
          }
          case "providers": {
            const res = await request<{
              ok?: boolean
              deepai?: boolean
              deepaiKey?: boolean
              omniroute?: boolean
              omnirouteKey?: boolean
              omnirouteUrl?: string
              message?: string
            }>("/providers", undefined, 15_000)
            if (!res || res.ok === false) {
              await context.ui.dialog.alert({ title: "Infinite providers", message: res?.message ?? "Provider status unavailable." })
              break
            }
            const text = [
              `DeepAI: ${res.deepai ? "configured" : "not configured"} (${res.deepaiKey ? "key saved" : "no key"})`,
              `OmniRoute: ${res.omniroute ? "configured" : "not configured"} (${res.omnirouteKey ? "key saved" : "no key"})${res.omnirouteUrl ? `\nURL: ${res.omnirouteUrl}` : ""}`,
              res.message ?? "",
            ]
              .filter(Boolean)
              .join("\n")
            await context.ui.dialog.alert({ title: "Infinite providers", message: text })
            break
          }
          case "check": {
            const res = await post<{ ok?: boolean; ip?: string; message?: string }>("/check-ip", 30_000)
            if (!res) {
              toast("infinite: sidecar did not answer", "error")
              break
            }
            toast(res.ok ? `infinite: exit ${res.ip ?? "(unknown)"}` : `infinite: ${res.message ?? "check failed"}`, res.ok ? "success" : "error")
            break
          }
          case "on":
          case "auto":
          case "off":
          case "none":
          case "direct":
          case "warp":
          case "tor":
          case "proxy":
          case "socks":
          case "mullvad":
          case "windscribe":
          case "psiphon":
          case "lantern":
          case "urnetwork": {
            const mode = arg === "off" || arg === "direct" || arg === "none" ? "NONE" : arg === "on" ? "AUTO" : arg.toUpperCase()
            const res = await post<{ ok?: boolean; mode?: string; ip?: string; message?: string }>(`/mode?mode=${encodeURIComponent(mode)}`)
            toast(
              res
                ? `infinite: ${res.ok === false ? res.message ?? "failed" : `${res.mode ?? mode}${res.ip ? ` ${res.ip}` : ""}`}`
                : "infinite: sidecar did not answer",
              res?.ok === false ? "error" : "success",
            )
            await poll()
            break
          }
          case "forget": {
            const res = await post<{ message?: string }>("/clear-burned", 20_000)
            toast(
              res ? `infinite: ${res.message ?? "used exits forgotten"}` : "infinite: sidecar did not answer",
              res ? "info" : "error",
            )
            await poll()
            break
          }
          case "diagnostics":
          case "diag": {
            const res = await request<{ ok?: boolean; result?: string; message?: string }>("/diagnostics", undefined, 15_000)
            const text = res ? (res.ok === false ? res.message ?? "diagnostics failed" : res.result ?? "(empty)") : "sidecar did not answer"
            await context.ui.dialog.alert({ title: "Infinite diagnostics", message: text })
            break
          }
          case "agents": {
            if (rest === "on" || rest === "off") {
              const res = await post<{ ok?: boolean; state?: { enabled?: boolean; active?: string }; message?: string }>(
                `/agents-md/enabled?value=${rest === "on" ? 1 : 0}`,
                20_000,
              )
              if (!res || res.ok === false) {
                toast(`infinite: ${res?.message ?? "Auto JB request failed"}`, "error")
                break
              }
              toast(`infinite: Auto JB ${res.state?.enabled ? "on" : "off"} (${res.state?.active ?? "default"})`)
            } else {
              const state = await request<{ ok?: boolean; enabled?: boolean; active?: string; content?: string; presets?: unknown[]; message?: string }>("/agents-md")
              if (!state || state.ok === false) {
                toast(state?.message ? `infinite: ${state.message}` : "infinite: Auto JB state unavailable", "error")
                break
              }
              toast(
                `infinite: Auto JB ${state.enabled ? "on" : "off"}, active ${state.active ?? "default"}, ${(state.content ?? "").length} chars, ${Array.isArray(state.presets) ? state.presets.length : 0} presets`,
              )
            }
            break
          }
          case "auto-rotate": {
            const current = status()?.options?.auto !== false
            await setOptions({ auto: !current })
            break
          }
          default:
            await showStatus()
        }
      } catch (error) {
        toast(`infinite: ${error instanceof Error ? error.message : "command failed"}`, "error")
      }
    }

    context.keymap.layer(() => ({
      mode: "global",
      commands: [
        {
          id: "opencode.infinite.status",
          title: "Infinite: status",
          group: "Infinite",
          slash: { name: "infinite-status" },
          palette: true,
          run: () => showStatus(),
        },
        {
          id: "opencode.infinite.new-ip",
          title: "Infinite: change exit IP now",
          group: "Infinite",
          slash: { name: "infinite-new-ip" },
          palette: true,
          run: () => rotate(),
        },
        {
          id: "opencode.infinite.mode",
          title: "Infinite: set connection mode",
          group: "Infinite",
          palette: true,
          run: () => pickMode(),
        },
        {
          id: "opencode.infinite.menu",
          title: "Infinite: command (status|new-ip|mode|fix|stop|force-unlock|lock-holder|auto-route|history|providers|check|auto|off|forget|diagnostics|agents|update)",
          group: "Infinite",
          slash: { name: "infinite", arguments: true },
          run: (input?: string) => runSlash(input),
        },
        {
          id: "opencode.infinite.history",
          title: "Infinite: connection history",
          group: "Infinite",
          palette: true,
          run: () => runSlash("history"),
        },
        {
          id: "opencode.infinite.providers",
          title: "Infinite: providers status",
          group: "Infinite",
          palette: true,
          run: () => runSlash("providers"),
        },
        {
          id: "opencode.infinite.force-unlock",
          title: "Infinite: force unlock rotation lock",
          group: "Infinite",
          palette: true,
          run: () => runSlash("force-unlock"),
        },
        {
          id: "opencode.infinite.auto-route",
          title: "Infinite: toggle auto route",
          group: "Infinite",
          palette: true,
          run: () => runSlash("auto-route"),
        },
        {
          id: "opencode.infinite.tokens",
          title: "Infinite: tokens usage",
          group: "Infinite",
          palette: true,
          run: () => showTokens(),
        },
        {
          id: "opencode.infinite.dictate",
          title: "Infinite: voice typing (Win+H)",
          group: "Infinite",
          palette: true,
          run: () => runDictate(),
        },
        {
          id: "opencode.infinite.settings",
          title: "Infinite: settings",
          group: "Infinite",
          palette: true,
          run: () => showSettings(),
        },
        {
          id: "opencode.infinite.update",
          title: "Infinite: check for updates",
          group: "Infinite",
          palette: true,
          run: () => showUpdate(),
        },
      ],
    }))

    return () => clearInterval(timer)
  },
})
