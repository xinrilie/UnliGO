// Status dialog/panel content and token readouts for the Desktop GUI half. CommonJS, required
// by gui/init.js. Every value comes from the sidecar control API on 127.0.0.1:18130.

const fmt = require("./format");
const glass = require("./glass");

let _glassLook = null;
let _glassState = null;

function tc(ui, kind) {
    return glass.glassText(ui, kind, _glassLook, _glassState);
}

function card(ui, key, title, hint, children) {
    return glass.glassCard(ui, key, title, hint, children, _glassLook, _glassState);
}

function button(ui, key, text, opts) {
    const o = opts || {};
    const active = o.variant === "primary" || o.pressed === true;
    return glass.glassChip(ui, key, text, active, !!o.disabled, o.onPress, o.help, _glassLook, _glassState, {
        minW: o.minW !== undefined ? o.minW : active ? 76 : undefined,
    });
}

function statLine(ui, label, value, color) {
    return ui.row({ w: "full", gap: 8, align: "center" }, [
        ui.text(label, { size: 12, color: tc(ui, "weak"), w: 110, shrink: false }),
        ui.text(String(value ?? "-"), { size: 12, color: color || tc(ui, "base"), tabular: true, selectable: true, wrap: true }),
    ]);
}

function tokenCompact(value) {
    if (value === undefined || value === null || value === "" || !Number.isFinite(Number(value))) return "not available";
    return fmt.formatCompact(value);
}

function tokenExact(value) {
    if (value === undefined || value === null || value === "" || !Number.isFinite(Number(value))) return "not available";
    return fmt.formatExact(value);
}

// Compact metric tile for the 2-column token grid.
function statTile(ui, key, label, value, hint) {
    return ui.col(
        {
            key,
            w: "full",
            px: 12,
            py: 9,
            gap: 2,
            radius: 9,
            fill: "surface-1",
            border: "border-weak",
            borderWidth: 1,
        },
        [
            ui.text(label, { size: 11, color: tc(ui, "weak"), noWrap: true }),
            ui.text(String(value ?? "-"), {
                size: 13,
                weight: "semibold",
                color: tc(ui, "strong"),
                tabular: true,
                selectable: true,
                noWrap: true,
            }),
            hint ? ui.text(hint, { size: 11, color: tc(ui, "weak"), tabular: true, wrap: true }) : null,
        ].filter(Boolean),
    );
}

const ROUTE_INFO = {
    AUTO: ["Auto", "Tries WARP first, then Psiphon when WARP is rate-limited."],
    WARP: ["WARP", "Cloudflare WARP tunnel, built into OpenCode."],
    PSIPHON: ["Psiphon", "Psiphon tunnel used as fallback when WARP is rate-limited."],
    NONE: ["None", "Direct connection, no proxy."],
};

function routeReadiness(id, status, options) {
    const routes = (status && status.routes) || null;
    if (id === "NONE") return { ready: true, detail: "Direct connection, no proxy." };
    if (id === "AUTO") return { ready: true, detail: ROUTE_INFO.AUTO[1] };
    if (id === "WARP") {
        const ready = !!routes && routes.warp === true;
        return {
            ready,
            detail: ready
                ? "Built into OpenCode."
                : "Built-in WARP tunnel is not available.",
        };
    }
    if (id === "PSIPHON") {
        const ready = !!routes && routes.psiphon === true;
        return {
            ready,
            detail: ready
                ? "Installed and used when WARP is rate-limited."
                : "psiphon-tunnel-core.exe is missing; run install.ps1 to stage it.",
        };
    }
    return { ready: true, detail: ROUTE_INFO[id] ? ROUTE_INFO[id][1] : id };
}

function diagnosticsText(state, look) {
    const s = state.status;
    const o = state.options || {};
    const lines = ["OpenCode Infinite diagnostics"];
    if (s) {
        lines.push(`mode: ${s.mode} (active route ${s.active || "NONE"})`);
        lines.push(`exit IP: ${s.ip || "(none yet)"}`);
        lines.push(`proxy: ${s.proxy || "(direct)"}`);
        lines.push(`rotating: ${s.rotating ? "yes" : "no"}, recovering: ${s.recovering ? "yes" : "no"}, blocked: ${s.blocked ? "yes" : "no"}`);
        lines.push(`spent exits: ${s.burned}`);
        lines.push(`gate: ${s.gate}, control: ${s.control}`);
        if (s.message) lines.push(`message: ${s.message}`);
    } else {
        lines.push("sidecar: not answering on 127.0.0.1:18130");
    }
    lines.push(`options: auto=${o.auto !== false} attempts=${o.attempts ?? 15} country=${o.country || "(any)"} warpStable=${!!o.warpStable} failClosed=${!!o.failClosed} chainProxiesViaWarp=${!!o.chainProxiesViaWarp} rotateForever=${!!o.rotateForever} autoResumeGoal=${!!o.autoResumeGoal}`);
    lines.push(`look: showAllModes=${!!look.showAllModes} verboseStatus=${!!look.verboseStatus} winDictation=${!!look.winDictation}`);
    if (state.diagnostics) {
        lines.push("--- engine log ---");
        lines.push(String(state.diagnostics));
    }
    return lines.join("\n");
}

function renderStatus(view, env, kind) {
    const { ui, state, look, actions } = env;
    _glassLook = look || null;
    _glassState = state || null;
    const g = glass.palette(ui, _glassLook, _glassState);
    const s = state.status;
    const opt = state.options || {};
    const busy = !!state.busy;
    const compact = kind === "panel";
    if (!s) {
        return ui.col({ key: "inf-status-offline", w: "full", gap: 10, pad: 16 }, [
            ui.text("OpenCode Infinite", { size: 16, weight: "semibold" }),
            ui.text("Sidecar is not answering on 127.0.0.1:18130.", { size: 13, color: tc(ui, "danger") }),
            ui.text("Start the OpenCode server with the plugin enabled, or check that sidecar/bin/infinite-sidecar.exe exists.",
                { size: 12, color: tc(ui, "weak"), wrap: true }),
            ui.row({ w: "full", gap: 8 }, [
                button(ui, "inf-offline-refresh", "Retry", { variant: "primary", onPress: () => actions.load(true) }),
            ]),
        ]);
    }

    const sum = fmt.statusSummary(s, look);
    const actionNote = state.actionMessage || s.message || "";
    const modeLine = `${s.mode}${s.active && s.active !== s.mode ? ` \u00b7 active route ${s.active}` : ""}`;
    // Cooldown from sidecar: cooldownUntil timestamp + WARP registration block remaining
    const cdMs = fmt.cooldownRemaining(s);
    const cdLabel = cdMs > 0 ? fmt.formatCountdown(cdMs) : "";
    const modeLineFull = cdLabel ? `${modeLine} · cooldown ${cdLabel}` : modeLine;

    // Hero: state, exit IP, primary actions in one surface.
    const hero = ui.col(
        {
            key: "inf-status-hero",
            w: "full",
            px: 16,
            py: 14,
            gap: 12,
            radius: 12,
            fill: g.cardGradient[0],
            border: g.cardBorder,
            borderWidth: 1,
        },
        [
            ui.row({ w: "full", gap: 10, align: "center" }, [
                ui.box({ key: "inf-live-dot", w: 10, h: 10, radius: 5, fill: sum.dot, shrink: false }),
                ui.col({ grow: 1, minW: 0, gap: 2 }, [
                    ui.text(sum.text, { size: 15, weight: "semibold", color: tc(ui, "strong"), wrap: true }),
                    ui.text(modeLineFull, { size: 12, color: tc(ui, "weak"), wrap: true }),
                ]),
            ]),
            cdMs > 0
                ? ui.row({ key: "inf-status-cooldown", w: "full", gap: 8, align: "center" }, [
                      ui.box({ key: "inf-status-cooldown-dot", w: 8, h: 8, radius: 4, fill: ui.hex("#f59e0b"), shrink: false }),
                      ui.text(`Cooldown ${fmt.cooldownLabel(s)} \u00b7 sisa ${cdLabel}`, {
                          key: "inf-status-cooldown-text",
                          size: 12,
                          weight: "semibold",
                          color: ui.hex("#f59e0b"),
                          tabular: true,
                          wrap: true,
                      }),
                  ])
                : null,
            ui.row({ w: "full", gap: 10, align: "start" }, [
                ui.col({ grow: 1, minW: 0, gap: 2 }, [
                    ui.text("Exit IP", { size: 11, color: tc(ui, "weak") }),
                    ui.text(s.ip || "(none yet)", {
                        size: 14,
                        weight: "semibold",
                        color: s.ip ? tc(ui, "strong") : tc(ui, "weak"),
                        tabular: true,
                        selectable: true,
                        wrap: true,
                    }),
                ]),
                ui.col({ grow: 1, minW: 0, gap: 2 }, [
                    ui.text("Proxy", { size: 11, color: tc(ui, "weak") }),
                    ui.text(s.proxy || "(direct)", { size: 12, color: tc(ui, "base"), tabular: true, wrap: true }),
                ]),
            ]),
            ui.row({ key: "inf-status-actions", w: "full", gap: 6, wrap: true, align: "center" }, [
                button(ui, "inf-conn-fix", "Fix connection", {
                    variant: "primary",
                    disabled: busy || !!s.rotating,
                    help: "Finds a working route: runs auto-connect in Auto, otherwise rotates the current route.",
                    onPress: () => actions.fixConnection(),
                }),
                button(ui, "inf-newip", "Change IP", {
                    disabled: busy,
                    help: "Same connection, a different exit IP, checked before it is used. Keeps your chat and sign-in.",
                    onPress: () => actions.newIp(),
                }),
                button(ui, "inf-conn-stop", "Stop", {
                    help: "Stops the running connection change so another mode can be chosen without waiting for the lock.",
                    onPress: () => actions.stopRotation(),
                }),
                button(ui, "inf-checkip", "Check IP", {
                    disabled: busy,
                    help: "Probes the exit IP currently in use.",
                    onPress: () => actions.checkIp(),
                }),
                button(ui, "inf-status-refresh", "Refresh", { onPress: () => actions.load(true) }),
                button(ui, "inf-status-copy", "Copy diagnostics", {
                    help: "Copies the mode, the options, the route list and the engine log as text.",
                    onPress: () => actions.copyDiagnostics(),
                }),
            ]),
            actionNote
                ? ui.text(actionNote, { size: 12, color: s.ok === false || state.actionOk === false ? tc(ui, "danger") : tc(ui, "weak"), wrap: true })
                : null,
        ].filter(Boolean),
    );

    const routes = fmt.MODES.map(([id, label]) => {
        const info = routeReadiness(id, s, opt);
        const active = (s.mode || "NONE") === id;
        return ui.row(
            {
                key: `inf-diag-${id}`,
                w: "full",
                px: 16,
                py: 10,
                gap: 10,
                align: "center",
                fill: active ? g.rowActiveFill : undefined,
                hover: active ? undefined : g.rowHover,
                hoverTransition: 0.15,
            },
            [
                ui.box({
                    key: `inf-diag-dot-${id}`,
                    w: 3,
                    h: 24,
                    radius: 999,
                    fill: active ? ui.hex(g.accent) : ui.hex("#00000000"),
                    shrink: false,
                }),
                ui.col({ grow: 1, minW: 0, gap: 2 }, [
                    ui.row({ gap: 7, align: "center" }, [
                        ui.text(label, { size: 13, weight: active ? "semibold" : "medium", color: tc(ui, "strong") }),
                        active ? ui.text("in use", { size: 11, weight: "medium", color: tc(ui, "success") }) : null,
                        busy ? ui.text("busy", { size: 11, weight: "medium", color: tc(ui, "warning") }) : null,
                    ].filter(Boolean)),
                    ui.text(info.detail, { size: 12, color: tc(ui, "weak"), wrap: true }),
                ]),
                active
                    ? null
                    : !info.ready
                      ? ui.text("Not available", { size: 12, color: tc(ui, "weak") })
                      : button(ui, `inf-use-${id}`, "Use", {
                            disabled: busy && id !== "NONE",
                            onPress: () => actions.setMode(id),
                        }),
            ].filter(Boolean),
        );
    });

    const history = state.history || [];
    const historyLines = history.length
        ? history.slice().reverse().map((h, i) =>
              ui.text(fmt.historyLine(h), { key: `inf-hist-${i}`, size: 12, color: h.ok ? tc(ui, "weak") : tc(ui, "danger"), wrap: true }),
          )
        : [ui.text("No changes yet.", { size: 12, color: tc(ui, "weak") })];

    const t = state.tokens || null;
    const tokenLines = t
        ? [
              statLine(ui, "All time", `${tokenCompact(t.allTime?.total)} (${tokenExact(t.allTime?.total)})`),
              statLine(ui, "Input", tokenExact(t.allTime?.input)),
              statLine(ui, "Output", tokenExact(t.allTime?.output)),
              statLine(ui, "Reasoning", tokenExact(t.allTime?.reasoning)),
              statLine(ui, "Cache read", tokenExact(t.allTime?.cacheRead)),
              statLine(ui, "This IP", `${tokenCompact(t.ipTokens?.total)} (${tokenExact(t.ipTokens?.total)})${t.ip ? ` \u00b7 ${t.ip}` : ""}`),
              statLine(ui, "IP changes", t.ipCount != null && Number.isFinite(Number(t.ipCount)) ? t.ipCount : "not available"),
              statLine(ui, "Open limit events", t.openLimitEvents != null ? t.openLimitEvents : 0),
              statLine(ui, "Last recovery", fmt.formatDuration(t.latestRecoveryMs)),
              statLine(ui, "Avg recovery", fmt.formatDuration(t.avgRecoveryMs)),
              statLine(ui, "Cooldown", cdLabel ? `${cdLabel} (${fmt.cooldownLabel(s)})` : "none", cdMs > 0 ? tc(ui, "warning") : undefined),
          ]
        : [ui.text("Token statistics not loaded yet.", { size: 12, color: tc(ui, "weak") })];

    const limitEvents = t && Array.isArray(t.limitEvents) ? t.limitEvents : [];
    const limitLines = limitEvents.length
        ? limitEvents.slice(-8).reverse().map((e, i) =>
              ui.text(fmt.limitEventLine(e), { key: `inf-limit-${i}`, size: 12, color: e.recoveredAt ? tc(ui, "weak") : tc(ui, "warning"), wrap: true }),
          )
        : [ui.text("No limit events recorded yet.", { size: 12, color: tc(ui, "weak") })];

    const perExit = t && Array.isArray(t.perExit) ? t.perExit : [];
    const exitLines = perExit.length
        ? perExit.slice(0, 8).map((e, i) => {
              const rate = Number(e.successRate);
              const pct = Number.isFinite(rate) ? `${Math.round(rate * 100)}%` : "n/a";
              return ui.text(`${e.ip || "unknown"} \u00b7 ok ${e.ok ?? 0}/${e.total ?? 0} \u00b7 ${pct}`, {
                  key: `inf-exit-${i}`,
                  size: 12,
                  color: tc(ui, "weak"),
                  tabular: true,
                  wrap: true,
              });
          })
        : [ui.text("No exit history yet.", { size: 12, color: tc(ui, "weak") })];

    const detailsChildren = [
        statLine(ui, "Spent exits", s.burned),
        statLine(ui, "Rotating", s.rotating ? "yes" : "no"),
        statLine(ui, "Recovering", s.recovering ? "yes" : "no"),
        statLine(ui, "Cooldown", cdLabel ? `${cdLabel} (${fmt.cooldownLabel(s)})` : "none", cdMs > 0 ? tc(ui, "warning") : undefined),
        statLine(ui, "Gate", s.gate || "http://127.0.0.1:18120"),
        statLine(ui, "WARP tunnel", s.warp ? "ready" : "not available"),
    ];

    const children = [
        hero,
        card(ui, "inf-card-routes", "Routes", "What works on this computer, and the fix if something does not.", [
            ui.col({ w: "full", gap: 0 }, routes),
        ]),
        card(ui, "inf-card-live", "Live route", "Engine state behind the summary.", detailsChildren),
        card(ui, "inf-card-tokens", "Tokens", "Usage the engine watched on this machine.", tokenLines),
        card(ui, "inf-card-limit-events", "Limit events & recovery", "Provider limit hits and how long recovery took.", limitLines),
        card(ui, "inf-card-exit-health", "Exit health", "Success rate per exit IP from connection history.", exitLines),
        card(ui, "inf-card-history", "Recent connection changes", "The last ten changes on this computer.", historyLines),
        card(ui, "inf-card-shortcuts", "More", "", [
            ui.row({ w: "full", gap: 6, wrap: true, align: "center" }, [
                button(ui, "inf-open-settings", "Settings", { onPress: () => actions.openSettingsTab("basic") }),
                button(ui, "inf-open-usage", "Usage", { onPress: () => actions.openUsage() }),
                button(ui, "inf-open-providers", "Providers", { onPress: () => actions.openSettingsTab("providers") }),
                button(ui, "inf-toggle-all", look.showAllModes ? "Hide WARP in bar" : "Show WARP in bar", {
                    onPress: () => actions.toggleLook({ showAllModes: !look.showAllModes }),
                }),
                look.winDictation ? button(ui, "inf-dictate", "Voice typing (Win+H)", { onPress: () => actions.dictate() }) : null,
            ].filter(Boolean)),
        ]),
        state.diagnostics
            ? card(ui, "inf-card-diaglog", "Engine log", "", [
                  ui.text(String(state.diagnostics), { size: 11, mono: true, color: tc(ui, "weak"), selectable: true, wrap: true }),
              ])
            : null,
    ].filter(Boolean);

    const content = ui.col({ key: "inf-status-root", w: "full", gap: 12, pad: compact ? 12 : 14, scrollY: !compact }, children);
    if (compact) {
        return glass.wrapSurface(
            ui,
            "inf-status-panel-glass",
            look,
            state,
            null,
            ui.col({ key: "inf-status-panel-scroll", w: "full", grow: 1, minH: 0, scrollY: true }, [content]),
            { radius: 0, borderWidth: 0 },
        );
    }
    return content;
}

// --- Usage dashboard: tokens / requests over the last 30 local days from opencode.db ---

const USAGE_ORANGE = "#f97316";
const USAGE_PLOT_H = 176;
const USAGE_COL_W = 15;
const USAGE_COL_GAP = 7;
const USAGE_AXIS_W = 46;
const USAGE_INTERVALS = 4;
const USAGE_METRICS = [
    { id: "tokens", label: "Tokens", title: "Tokens" },
    { id: "requests", label: "Requests", title: "API requests" },
];
const USAGE_MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
const USAGE_MODEL_COLORS = [
    "#f97316",
    "#3b82f6",
    "#22c55e",
    "#a855f7",
    "#06b6d4",
    "#ec4899",
    "#eab308",
    "#ef4444",
    "#14b8a6",
    "#8b5cf6",
    "#84cc16",
    "#f43f5e",
];

// Stable model -> swatch color map; overall payload order first, then any day-only models.
function usageModelColors(payload) {
    const out = Object.create(null);
    let next = 0;
    const add = (value) => {
        const name = String(value || "unknown");
        if (out[name] === undefined) out[name] = USAGE_MODEL_COLORS[next++ % USAGE_MODEL_COLORS.length];
    };
    const models = payload && Array.isArray(payload.models) ? payload.models : [];
    for (const m of models) add(m && m.model);
    const daily = payload && Array.isArray(payload.daily) ? payload.daily : [];
    for (const day of daily) {
        const list = day && Array.isArray(day.models) ? day.models : [];
        for (const m of list) add(m && m.model);
    }
    return out;
}

function usageNum(value) {
    const n = Number(value);
    return Number.isFinite(n) ? n : 0;
}

function usageMetricMeta(metric) {
    return USAGE_METRICS.find((m) => m.id === metric) || USAGE_METRICS[0];
}

function usageMetricValue(value) {
    return fmt.formatExact(usageNum(value));
}

function usageAxisLabel(metric, value) {
    const n = usageNum(value);
    if (n === 0) return "0";
    if (metric === "tokens") return fmt.formatCompact(n);
    return Math.abs(n) >= 10000 ? fmt.formatCompact(n) : fmt.formatExact(n);
}

// Four intervals between zero and a 1/2/2.5/5/10-step top, so the tick labels stay readable.
function usageScale(maxValue, intervals) {
    const count = intervals && intervals > 0 ? Math.round(intervals) : USAGE_INTERVALS;
    const max = usageNum(maxValue);
    if (!(max > 0)) {
        const ticks = [];
        for (let i = 0; i <= count; i += 1) ticks.push(i);
        return { max: count, step: 1, ticks };
    }
    const raw = max / count;
    const exp = Math.floor(Math.log10(raw));
    const base = Math.pow(10, exp);
    const frac = raw / base;
    const nice = frac <= 1 ? 1 : frac <= 2 ? 2 : frac <= 2.5 ? 2.5 : frac <= 5 ? 5 : 10;
    const step = Number((nice * base).toPrecision(12));
    const ticks = [];
    for (let i = 0; i <= count; i += 1) ticks.push(Number((step * i).toPrecision(12)));
    return { max: Number((step * count).toPrecision(12)), step, ticks };
}

function usageBarHeight(value, scaleMax, plotHeight) {
    const n = usageNum(value);
    const top = usageNum(scaleMax);
    const h = plotHeight === undefined ? USAGE_PLOT_H : plotHeight;
    if (!(n > 0) || !(top > 0)) return 0;
    return Math.max(3, Math.min(h, Math.round((n / top) * h)));
}

function usageDateParts(date) {
    const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(String(date || ""));
    if (!m) return null;
    return { y: Number(m[1]), m: Number(m[2]), d: Number(m[3]) };
}

function usageShortDate(date) {
    const p = usageDateParts(date);
    return p ? `${String(p.m).padStart(2, "0")}/${String(p.d).padStart(2, "0")}` : String(date || "");
}

function usageLongDate(date) {
    const p = usageDateParts(date);
    if (!p) return String(date || "");
    return `${USAGE_MONTHS[Math.max(0, Math.min(11, p.m - 1))]} ${p.d}, ${p.y}`;
}

function usageLabelIndexes(count) {
    const out = [];
    if (!(count > 0)) return out;
    const stride = count > 20 ? 5 : count > 10 ? 3 : count > 5 ? 2 : 1;
    for (let i = 0; i < count; i += stride) out.push(i);
    const last = count - 1;
    if (out[out.length - 1] === last) return out;
    if (last - out[out.length - 1] >= Math.max(2, stride - 1)) out.push(last);
    else out[out.length - 1] = last;
    return out;
}

// Models that contributed to `metric` on that day, largest first; zero rows are dropped.
function usageDayModels(day, metric) {
    const key = metric === "requests" ? "requests" : "tokens";
    const list = day && Array.isArray(day.models) ? day.models.slice() : [];
    return list
        .filter((m) => m && usageNum(m[key]) > 0)
        .sort(
            (a, b) =>
                usageNum(b[key]) - usageNum(a[key]) ||
                usageNum(b.requests) - usageNum(a.requests) ||
                String(a.model || "").localeCompare(String(b.model || "")),
        );
}

function usageBarNode(ui, key, height) {
    const rect = ui.box({ key: `${key}-rect`, w: USAGE_COL_W, h: height, radius: 3, fill: ui.hex(USAGE_ORANGE) });
    if (height <= 3) return ui.box({ key, w: USAGE_COL_W, h: height }, [rect]);
    // Square foot over the rounded rect flattens the bottom corners while the top stays rounded.
    return ui.box({ key, w: USAGE_COL_W, h: height }, [
        rect,
        ui.box({ key: `${key}-foot`, pin: { left: 0, right: 0, bottom: 0 }, h: 3, fill: ui.hex(USAGE_ORANGE) }),
    ]);
}

// The host tooltip card is p.layer1, so text here follows the theme palette only (no custom ink).
function usageTooltipContent(ui, g, day, metric, seq, modelColors) {
    const total = usageNum(day[metric]);
    const models = usageDayModels(day, metric);
    const shown = models.slice(0, 8);
    const palette = modelColors || Object.create(null);
    const kids = [
        ui.text(usageLongDate(day.date), { key: `inf-usage-tip-${seq}-date`, size: 11, color: g.textWeak, noWrap: true }),
        ui.text(usageMetricValue(total), {
            key: `inf-usage-tip-${seq}-total`,
            size: 14,
            weight: "semibold",
            color: g.textStrong,
            tabular: true,
            noWrap: true,
        }),
    ];
    if (shown.length) {
        kids.push(ui.box({ key: `inf-usage-tip-${seq}-rule`, w: "full", h: 1, fill: g.divider }));
        shown.forEach((m, i) => {
            kids.push(
                ui.row({ key: `inf-usage-tip-${seq}-row-${i}`, gap: 6, align: "center", shrink: false }, [
                    ui.box({
                        key: `inf-usage-tip-${seq}-sw-${i}`,
                        w: 8,
                        h: 8,
                        radius: 2,
                        fill: ui.hex(palette[String(m.model || "unknown")] || USAGE_ORANGE),
                        shrink: false,
                    }),
                    ui.text(String(m.model || "unknown"), {
                        key: `inf-usage-tip-${seq}-m-${i}`,
                        size: 12,
                        color: g.textBase,
                        noWrap: true,
                        truncate: true,
                        maxW: 168,
                        shrink: false,
                    }),
                    ui.text(usageMetricValue(m[metric]), {
                        key: `inf-usage-tip-${seq}-v-${i}`,
                        size: 12,
                        color: g.textBase,
                        tabular: true,
                        shrink: false,
                        noWrap: true,
                    }),
                ]),
            );
        });
        if (models.length > shown.length) {
            kids.push(ui.text(`+${models.length - shown.length} more models`, { key: `inf-usage-tip-${seq}-more`, size: 11, color: g.textWeak }));
        }
    } else {
        kids.push(ui.text("No usage recorded", { key: `inf-usage-tip-${seq}-none`, size: 11, color: g.textWeak, noWrap: true }));
    }
    return ui.col({ key: `inf-usage-tip-${seq}`, gap: 5, minW: 176, maxW: 280 }, kids);
}

function usageKpiCard(ui, g, ink, key, label, value, unit) {
    return ui.col(
        {
            key,
            w: "full",
            minW: 0,
            clip: true,
            gap: 5,
            pad: 16,
            radius: 12,
            fill: g.cardGradient[0],
            border: g.cardBorder,
            borderWidth: 1,
        },
        [
            ui.text(label, { key: `${key}-label`, size: 12, color: g.textWeak, noWrap: true }),
            ui.row({ key: `${key}-value-row`, w: "full", gap: 6, align: "center", wrap: true }, [
                ui.text(value, {
                    key: `${key}-value`,
                    size: 24,
                    weight: "semibold",
                    color: ink ? ui.hex(ink) : g.textStrong,
                    tabular: true,
                    noWrap: true,
                    selectable: true,
                }),
                unit
                    ? ui.text(unit, { key: `${key}-unit`, size: 12, color: g.textWeak, noWrap: true })
                    : null,
            ].filter(Boolean)),
        ],
    );
}

function usageChartCard(ui, g, ink, payload, metric, errorText, actions) {
    const meta = usageMetricMeta(metric);
    const total = payload ? usageNum(payload.totals && payload.totals[metric]) : 0;
    const header = ui.row({ key: "inf-usage-head", w: "full", gap: 10, align: "center", wrap: true }, [
        ui.row({ key: "inf-usage-head-title", gap: 8, align: "center", grow: 1, minW: 180 }, [
            ui.text(meta.title, { key: "inf-usage-head-label", size: 13, weight: "medium", color: g.textBase, noWrap: true }),
            payload
                ? ui.text(usageMetricValue(total), {
                      key: "inf-usage-head-total",
                      size: 18,
                      weight: "semibold",
                      color: ink ? ui.hex(ink) : g.textStrong,
                      tabular: true,
                      noWrap: true,
                      selectable: true,
                  })
                : null,
        ].filter(Boolean)),
        ui.row(
            { key: "inf-usage-metrics", gap: 6, align: "center", shrink: false },
            USAGE_METRICS.map((m) =>
                button(ui, `inf-usage-metric-${m.id}`, m.label, {
                    pressed: metric === m.id,
                    minW: 62,
                    onPress: () => actions.setUsageMetric && actions.setUsageMetric(m.id),
                }),
            ),
        ),
    ]);

    const kids = [header];
    let body = null;
    if (!payload) {
        if (errorText) {
            body = ui.col({ key: "inf-usage-state-error", w: "full", align: "center", justify: "center", gap: 8, py: 26 }, [
                ui.text("Could not load usage", { key: "inf-usage-error-title", size: 13, weight: "semibold", color: g.textDanger }),
                ui.text(errorText, { key: "inf-usage-error-text", size: 12, color: g.textWeak, wrap: true, textAlign: "center" }),
                button(ui, "inf-usage-retry", "Retry", { onPress: () => actions.loadUsage && actions.loadUsage(true) }),
            ]);
        } else {
            body = ui.col({ key: "inf-usage-state-loading", w: "full", h: 140, align: "center", justify: "center" }, [
                ui.text("Loading usage\u2026", { key: "inf-usage-loading-label", size: 12, color: g.textWeak }),
            ]);
        }
    } else {
        if (errorText) {
            kids.push(ui.text(`Refresh failed: ${errorText}`, { key: "inf-usage-stale", size: 11, color: g.textWarning, wrap: true }));
        }
        const daily = Array.isArray(payload.daily) ? payload.daily : [];
        const maxValue = daily.reduce((m, d) => Math.max(m, usageNum(d && d[metric])), 0);
        const modelColors = usageModelColors(payload);
        if (!(maxValue > 0)) {
            const noun = metric === "tokens" ? "tokens" : "API requests";
            body = ui.col({ key: "inf-usage-state-empty", w: "full", h: 140, align: "center", justify: "center" }, [
                ui.text(`No ${noun} recorded in the last ${payload.days || daily.length} days.`, {
                    key: "inf-usage-empty-label",
                    size: 12,
                    color: g.textWeak,
                    wrap: true,
                    textAlign: "center",
                }),
            ]);
        } else {
            const scale = usageScale(maxValue, USAGE_INTERVALS);
            const ticks = scale.ticks;
            const axis = ui.box(
                { key: "inf-usage-axis", w: USAGE_AXIS_W, h: USAGE_PLOT_H, shrink: false },
                ticks.map((t, i) => {
                    const y = USAGE_PLOT_H - (usageNum(t) / scale.max) * USAGE_PLOT_H;
                    const top = Math.max(0, Math.min(USAGE_PLOT_H - 12, Math.round(y) - 6));
                    return ui.text(usageAxisLabel(metric, t), {
                        key: `inf-usage-axis-${i}`,
                        w: USAGE_AXIS_W,
                        size: 10,
                        color: g.textWeak,
                        tabular: true,
                        textAlign: "end",
                        noWrap: true,
                        pin: { left: 0, top },
                    });
                }),
            );

            const gridlines = ticks.map((t, i) => {
                const y = USAGE_PLOT_H - (usageNum(t) / scale.max) * USAGE_PLOT_H;
                return ui.box({
                    key: `inf-usage-grid-${i}`,
                    h: 1,
                    pin: { left: 0, right: 0, top: Math.max(0, Math.min(USAGE_PLOT_H - 1, y)) },
                    fill: i === 0 ? g.divider : g.hairline,
                });
            });

            const columns = daily.map((day, i) => {
                const value = usageNum(day && day[metric]);
                const h = usageBarHeight(value, scale.max, USAGE_PLOT_H);
                const trigger = ui.col(
                    { key: `inf-usage-col-${i}`, w: USAGE_COL_W, h: USAGE_PLOT_H, justify: "end", align: "center" },
                    h > 0 ? [usageBarNode(ui, `inf-usage-bar-${i}`, h)] : [],
                );
                const tip = usageTooltipContent(ui, g, day || {}, metric, i, modelColors);
                return ui.tooltip({ key: `inf-usage-col-${i}-tip`, side: "top", align: "center", gap: 6 }, [trigger, tip]);
            });

            const bars = ui.row(
                {
                    key: "inf-usage-bars",
                    w: "full",
                    h: USAGE_PLOT_H,
                    gap: USAGE_COL_GAP,
                    justify: "center",
                    align: "end",
                },
                columns,
            );

            const plot = ui.box({ key: "inf-usage-plot", w: "full", minW: 0, h: USAGE_PLOT_H }, [...gridlines, bars]);

            const labelSet = new Set(usageLabelIndexes(daily.length));
            const labels = ui.row(
                { key: "inf-usage-labels", w: "full", h: 14, gap: USAGE_COL_GAP, justify: "center", align: "center" },
                daily.map((day, i) =>
                    ui.box({ key: `inf-usage-label-cell-${i}`, w: USAGE_COL_W, h: 14, align: "center", justify: "center" }, [
                        labelSet.has(i)
                            ? ui.text(usageShortDate(day && day.date), {
                                  key: `inf-usage-label-${i}`,
                                  w: 34,
                                  shrink: false,
                                  size: 10,
                                  color: g.textWeak,
                                  tabular: true,
                                  noWrap: true,
                                  textAlign: "center",
                              })
                            : null,
                    ].filter(Boolean)),
                ),
            );

            body = ui.row({ key: "inf-usage-chart", w: "full", gap: 10, align: "start" }, [
                axis,
                ui.col({ key: "inf-usage-chart-main", grow: 1, minW: 0, gap: 6 }, [plot, labels]),
            ]);
        }
    }

    return ui.box(
        {
            key: "inf-usage-chart-card",
            w: "full",
            clip: true,
            radius: 12,
            fill: g.cardGradient[0],
            border: g.cardBorder,
            borderWidth: 1,
        },
        [ui.col({ key: "inf-usage-chart-inner", w: "full", gap: 12, pad: 16 }, [...kids, body].filter(Boolean))],
    );
}

function renderTokens(view, env) {
    const { ui, state, look, actions } = env;
    _glassLook = look || null;
    _glassState = state || null;
    const g = glass.palette(ui, _glassLook, _glassState);
    const ink = glass.inkOf(_glassLook);
    const t = state.tokens;
    const rawUsage = state.usage;
    const usage = rawUsage && rawUsage.ok === true && rawUsage.totals && Array.isArray(rawUsage.daily) ? rawUsage : null;
    const usageError = state.usageError ? String(state.usageError) : "";
    const metric = state.usageMetric === "requests" ? "requests" : "tokens";
    const totals = usage ? usage.totals : null;
    const allTimeTokens = t && t.allTime && Number.isFinite(Number(t.allTime.total)) ? fmt.formatExact(t.allTime.total) : "\u2014";
    const todayUsage = fmt.todayUsage(usage);
    const todayTokens = todayUsage && Number.isFinite(Number(todayUsage.tokens)) ? fmt.formatExact(todayUsage.tokens) : "\u2014";

    const kpiRow = ui.col({ key: "inf-usage-kpis", w: "full", cols: 3, gap: 10 }, [
        usageKpiCard(ui, g, ink, "inf-usage-kpi-requests", "API requests", totals ? fmt.formatExact(totals.requests) : "\u2014", "requests"),
        usageKpiCard(ui, g, ink, "inf-usage-kpi-today", "Tokens today", todayTokens, "tokens"),
        usageKpiCard(ui, g, ink, "inf-usage-kpi-tokens", "Tokens spend", allTimeTokens, "all-time tokens"),
    ]);

    const chartCard = usageChartCard(ui, g, ink, usage, metric, usageError, actions);

    const tiles = t
        ? [
              statTile(ui, "inf-tk-total", "All time", tokenCompact(t.allTime?.total), tokenExact(t.allTime?.total)),
              statTile(ui, "inf-tk-ip", "This IP", tokenCompact(t.ipTokens?.total), `${tokenExact(t.ipTokens?.total)}${t.ip ? ` \u00b7 ${t.ip}` : ""}`),
              statTile(ui, "inf-tk-input", "Input", tokenCompact(t.allTime?.input), tokenExact(t.allTime?.input)),
              statTile(ui, "inf-tk-output", "Output", tokenCompact(t.allTime?.output), tokenExact(t.allTime?.output)),
              statTile(ui, "inf-tk-reasoning", "Reasoning", tokenCompact(t.allTime?.reasoning), tokenExact(t.allTime?.reasoning)),
              statTile(ui, "inf-tk-cache-read", "Cache read", tokenCompact(t.allTime?.cacheRead), tokenExact(t.allTime?.cacheRead)),
          ]
        : [ui.text("Token statistics not loaded yet.", { size: 12, color: tc(ui, "weak") })];

    const limitEvents = t && Array.isArray(t.limitEvents) ? t.limitEvents : [];
    const limitLines = limitEvents.length
        ? limitEvents.slice(-10).reverse().map((e, i) =>
              ui.text(fmt.limitEventLine(e), { key: `inf-tk-limit-${i}`, size: 12, color: e.recoveredAt ? tc(ui, "weak") : tc(ui, "warning"), wrap: true }),
          )
        : [ui.text("No limit events recorded yet.", { size: 12, color: tc(ui, "weak") })];

    const perExit = t && Array.isArray(t.perExit) ? t.perExit : [];
    const exitLines = perExit.length
        ? perExit.slice(0, 12).map((e, i) => {
              const rate = Number(e.successRate);
              const pct = Number.isFinite(rate) ? `${Math.round(rate * 100)}%` : "n/a";
              return ui.text(`${e.ip || "unknown"} \u00b7 ok ${e.ok ?? 0}/${e.total ?? 0} \u00b7 ${pct}`, {
                  key: `inf-tk-exit-${i}`,
                  size: 12,
                  color: tc(ui, "weak"),
                  tabular: true,
                  wrap: true,
              });
          })
        : [ui.text("No exit history yet.", { size: 12, color: tc(ui, "weak") })];

    const summary = t
        ? [
              ui.col({ key: "inf-tk-summary", w: "full", cols: 4, gap: 8 }, [
                  statTile(ui, "inf-tk-ipcount", "IP changes", t.ipCount != null && Number.isFinite(Number(t.ipCount)) ? t.ipCount : "not available", "Exit switches this run"),
                  statTile(ui, "inf-tk-open-limits", "Open limit events", t.openLimitEvents != null ? t.openLimitEvents : 0, "Still recovering"),
                  statTile(ui, "inf-tk-latest-rec", "Last recovery", fmt.formatDuration(t.latestRecoveryMs), "Most recent limit recovery"),
                  statTile(ui, "inf-tk-avg-rec", "Avg recovery", fmt.formatDuration(t.avgRecoveryMs), "Across recovered events"),
              ]),
          ]
        : [];

    const refresh = () => (actions.refreshTokens ? actions.refreshTokens() : actions.loadTokens());
    const sidecarHeader = ui.row({ w: "full", gap: 8, align: "center", wrap: true }, [
        ui.col({ key: "inf-tk-sidecar-title", gap: 2, grow: 1, minW: 160 }, [
            ui.text("Sidecar counters", { key: "inf-tk-sidecar-title-text", size: 13, weight: "semibold", color: ink ? ui.hex(ink) : g.textStrong }),
            ui.text("All-time token counters and recovery stats from the local sidecar.", { key: "inf-tk-sidecar-hint", size: 11, color: g.textWeak, wrap: true }),
        ]),
        button(ui, "inf-tokens-refresh", "Refresh", { onPress: refresh }),
        button(ui, "inf-tokens-reset-ip", "Start a new IP bucket", {
            disabled: true,
            help: "The fork resets the IP bucket when the exit IP changes; the sidecar follows the same rule.",
        }),
    ]);

    return ui.col({ key: "inf-tokens-body", w: "full", gap: 12 }, [
        kpiRow,
        chartCard,
        ui.col({ key: "inf-tokens-sidecar", w: "full", gap: 10 }, [
            sidecarHeader,
            t ? ui.col({ key: "inf-tokens-grid", w: "full", cols: 3, gap: 8 }, tiles) : tiles[0],
            ...summary,
            t ? card(ui, "inf-tk-limit-card", "Limit events & recovery", "Provider limit hits and recovery durations.", limitLines) : null,
            t ? card(ui, "inf-tk-exit-card", "Exit health", "Success rate per exit IP.", exitLines) : null,
        ].filter(Boolean)),
    ].filter(Boolean));
}

module.exports = { renderStatus, renderTokens, diagnosticsText, ROUTE_INFO, _usage: {
    usageScale,
    usageAxisLabel,
    usageBarHeight,
    usageMetricValue,
    usageShortDate,
    usageLongDate,
    usageLabelIndexes,
    usageDayModels,
    usageModelColors,
} };
