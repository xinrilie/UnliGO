// Plain Promise port of `packages/core/src/plugin/provider/omniroute.ts`.
// The user's own OmniRoute (or any OpenAI-compatible gateway): connecting asks for its
// API address and key, and the models are whatever that server lists at `<address>/models`.

import { createHash } from "node:crypto"
import type { Plugin } from "@opencode/plugin"
import { Integration, Model, Provider } from "@opencode/plugin"
import { activeCredential, credentialSettings } from "./credential-settings"

const providerID = Provider.ID.make("omniroute")
const integrationID = Integration.ID.make("omniroute")
const catalogKey = "omniroute-model-catalog"
// shortcut: gateways rarely report limits, so a listed model without one gets these; set them per model in config if they matter.
const DEFAULT_CONTEXT = 128_000
const DEFAULT_OUTPUT = 16_384
const MAX_CONTEXT = 2_000_000

type CatalogModel = { id: string; context: number }
type Catalog = { baseURL: string; models: CatalogModel[]; owner?: string }

type StorageLike = {
  get(key: string): Promise<unknown>
  set(key: string, value: unknown): Promise<void>
}

/** The address as typed, without trailing slashes; anything that is not a well-formed http(s) URL counts as none. */
export function baseURLOf(value: unknown): string | undefined {
  if (typeof value !== "string") return undefined
  const trimmed = value.trim().replace(/\/+$/, "")
  if (!trimmed || /\s/.test(trimmed)) return undefined
  try {
    const parsed = new URL(trimmed)
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return undefined
    if (!parsed.hostname) return undefined
    return trimmed
  } catch {
    return undefined
  }
}

function ownerOf(baseURL: string, apiKey: string): string {
  return createHash("sha256").update(`${baseURL}\n${apiKey}`).digest("hex")
}

function validContext(value: unknown): number | undefined {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value <= 0) return undefined
  return Math.min(value, MAX_CONTEXT)
}

function parseCatalog(value: unknown): Catalog | undefined {
  if (!value || typeof value !== "object") return undefined
  const raw = value as { baseURL?: unknown; models?: unknown; owner?: unknown }
  if (typeof raw.baseURL !== "string" || !Array.isArray(raw.models)) return undefined
  const models: CatalogModel[] = []
  for (const item of raw.models) {
    if (!item || typeof item !== "object") return undefined
    const model = item as { id?: unknown; context?: unknown }
    if (typeof model.id !== "string") return undefined
    const context = validContext(model.context)
    if (context === undefined) return undefined
    models.push({ id: model.id, context })
  }
  const owner = typeof raw.owner === "string" && /^[0-9a-f]{64}$/.test(raw.owner) ? raw.owner : undefined
  return { baseURL: raw.baseURL, models, ...(owner ? { owner } : {}) }
}

function parseListing(value: unknown): { id: string; context?: number }[] | undefined {
  if (!value || typeof value !== "object") return undefined
  const data = (value as { data?: unknown }).data
  if (!Array.isArray(data)) return undefined
  const out: { id: string; context?: number }[] = []
  for (const item of data) {
    if (!item || typeof item !== "object") return undefined
    const entry = item as { id?: unknown; context_length?: unknown }
    if (typeof entry.id !== "string") return undefined
    if (entry.context_length === undefined) {
      out.push({ id: entry.id })
      continue
    }
    out.push({ id: entry.id, context: validContext(entry.context_length) })
  }
  return out
}

function sameCatalog(a: Catalog, b: Catalog): boolean {
  return JSON.stringify(a) === JSON.stringify(b)
}

export async function setupOmniRoute(
  ctx: Pick<Plugin.Context, "storage" | "provider" | "integration" | "event">,
  signal?: AbortSignal,
): Promise<() => void> {
  const storage = ctx.storage as unknown as StorageLike
  const catalog: { current: Catalog } = {
    current: parseCatalog(await storage.get(catalogKey).catch(() => undefined)) ?? { baseURL: "", models: [] },
  }
  // The key method's form answer (the address) is stored as credential metadata beside the key.
  const account = await credentialSettings(
    ctx,
    integrationID,
    (value) => {
      if (value.type !== "key") return {}
      const baseURL = baseURLOf(value.metadata?.baseURL)
      return { apiKey: value.key, ...(baseURL ? { baseURL } : {}) }
    },
    signal,
  )

  const controller = new AbortController()
  const onAbort = () => controller.abort()
  if (signal) {
    if (signal.aborted) controller.abort()
    else signal.addEventListener("abort", onAbort, { once: true })
  }

  const clearCatalog = async (): Promise<void> => {
    const empty = catalog.current.models.length === 0 && !catalog.current.baseURL && !catalog.current.owner
    if (empty) return
    catalog.current = { baseURL: "", models: [] }
    await storage.set(catalogKey, catalog.current).catch(() => {})
    if (controller.signal.aborted) return
    await ctx.provider.reload().catch(() => {})
  }

  const resolveAccount = async (): Promise<{ baseURL: string; apiKey: string; identity: string } | null> => {
    const { credential } = await activeCredential(ctx, integrationID)
    if (controller.signal.aborted || credential?.type !== "key") return null
    const baseURL = baseURLOf(credential.metadata?.baseURL)
    if (!baseURL) return null
    const apiKey = credential.key ?? ""
    return { baseURL, apiKey, identity: ownerOf(baseURL, apiKey) }
  }

  const refreshOnce = async (): Promise<void> => {
    if (controller.signal.aborted) return
    const resolved = await resolveAccount()
    if (controller.signal.aborted) return
    if (!resolved) {
      await clearCatalog()
      return
    }
    const { baseURL, apiKey, identity } = resolved
    // A catalog belongs to the credential that fetched it. Clear it before probing a new/lost
    // account so a failed listing never leaves the previous account's models or baseURL exposed.
    if (catalog.current.models.length > 0 && catalog.current.owner !== identity) {
      await clearCatalog()
      if (controller.signal.aborted) return
    }
    const headers: Record<string, string> = { accept: "application/json" }
    if (apiKey) headers["Authorization"] = `Bearer ${apiKey}`
    const response = await fetch(`${baseURL}/models`, {
      headers,
      signal: AbortSignal.any([controller.signal, AbortSignal.timeout(30_000)]),
    })
    if (controller.signal.aborted) {
      await response.body?.cancel().catch(() => {})
      return
    }
    if (response.status !== 200) {
      await response.body?.cancel().catch(() => {})
      return
    }
    const listing = parseListing(await response.json().catch(() => undefined))
    if (!listing || controller.signal.aborted) return
    // Discard a response that arrives after the account or baseURL changed while it was in flight.
    const still = await resolveAccount()
    if (controller.signal.aborted || !still || still.identity !== identity) return
    const next: Catalog = {
      baseURL,
      owner: identity,
      models: listing
        .filter((item) => /^[^\s]{1,200}$/.test(item.id))
        .map((item) => ({ id: item.id, context: validContext(item.context) ?? DEFAULT_CONTEXT })),
    }
    if (next.models.length === 0 || sameCatalog(next, catalog.current)) return
    catalog.current = next
    await storage.set(catalogKey, next).catch(() => {})
    if (controller.signal.aborted) return
    await ctx.provider.reload().catch(() => {})
  }

  let refreshInFlight: Promise<void> | null = null
  let refreshPending = false
  const safeRefresh = (): Promise<void> => {
    if (controller.signal.aborted) return Promise.resolve()
    if (refreshInFlight) {
      refreshPending = true
      return refreshInFlight
    }
    refreshInFlight = (async () => {
      try {
        do {
          refreshPending = false
          await refreshOnce().catch((error) => {
            console.warn("[infinite] OmniRoute model list failed", error)
          })
        } while (refreshPending && !controller.signal.aborted)
      } finally {
        refreshInFlight = null
      }
    })()
    return refreshInFlight
  }

  void (async () => {
    try {
      for await (const raw of ctx.event.subscribe({
        types: ["credential.switched"],
        signal: controller.signal,
      })) {
        const event = raw as { data?: { integrationID?: string } }
        if (event.data?.integrationID !== integrationID) continue
        await safeRefresh()
      }
    } catch {
      // aborted on unload
    }
  })()
  void safeRefresh()

  await ctx.integration.transform((integrations) => {
    if (!integrations.get(integrationID))
      integrations.update(integrationID, (integration) => {
        integration.name = "OmniRoute"
      })
    integrations.method.update({
      integrationID,
      method: {
        type: "key",
        label: "API key",
        form: [
          {
            type: "string" as const,
            key: "baseURL",
            title: "Enter your OmniRoute API address",
            placeholder: "e.g. https://omniroute.example.com/v1",
            required: true,
          },
        ],
      },
    })
  })

  await ctx.provider.transform((providers) => {
    const settings = account.settings as Record<string, unknown>
    const apiKey = typeof settings.apiKey === "string" ? settings.apiKey : ""
    const settingsBaseURL = typeof settings.baseURL === "string" ? baseURLOf(settings.baseURL) : undefined
    const identity = settingsBaseURL && apiKey ? ownerOf(settingsBaseURL, apiKey) : undefined
    const catalogMatches =
      identity !== undefined && catalog.current.owner === identity && catalog.current.baseURL === settingsBaseURL
    const baseURL = settingsBaseURL || (catalogMatches ? catalog.current.baseURL : undefined)
    const models = catalogMatches ? catalog.current.models : []
    providers.add({
      info: {
        id: providerID,
        integrationID,
        name: "OmniRoute",
        activation: "auto",
        package: "@opencode/ai/providers/openai-compatible",
        settings: { provider: providerID, ...(baseURL ? { baseURL } : {}), ...settings },
      },
      models: models.map((model) => ({
        id: Model.ID.make(model.id),
        modelID: Model.ID.make(model.id),
        providerID,
        name: model.id,
        family: Model.Family.make("omniroute"),
        capabilities: { tools: true, input: ["text"], output: ["text"], temperature: true },
        compatibility: { supportsDeveloperRole: false, supportsEffortUpdates: false },
        variants: [],
        time: { released: 0 },
        cost: [],
        status: "active" as const,
        enabled: true,
        limit: { context: model.context, output: DEFAULT_OUTPUT },
      })),
    })
  })

  return () => {
    signal?.removeEventListener("abort", onAbort)
    controller.abort()
    account.stop()
  }
}
