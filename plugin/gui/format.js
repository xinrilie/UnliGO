// Display helpers shared by the Desktop GUI half: the fork's mode list, token counters and
// connection history labels. CommonJS, required by init/settings/status modules.

// Hardened build: WARP with Psiphon fallback when WARP is rate-limited. Keep the picker,
// status routes and bottom bar aligned with the engine instead of advertising disabled modes.
const MODES = [
    ["AUTO", "Auto", "Tries WARP first, then Psiphon when WARP is rate-limited."],
    ["WARP", "WARP", "Cloudflare WARP tunnel, built into OpenCode."],
    ["PSIPHON", "Psiphon", "Psiphon tunnel used as fallback when WARP is rate-limited."],
    ["NONE", "None", "Direct connection, no proxy."],
];

const MODE_LABELS = Object.fromEntries(MODES.map(([id, label]) => [id, label]));

// The bottom bar keeps Auto first and None beside it; the WARP toggle adds WARP directly.
const BAR_MODES_BASIC = ["AUTO", "NONE"];
const BAR_MODES_ALL = ["AUTO", "WARP", "PSIPHON", "NONE"];

function modeLabel(id) {
    return MODE_LABELS[id] || id || "None";
}

// Dot-grouped integer for the Desktop UI (204.694.891, matching the reference header pills).
// A missing or non-finite value is not zero.
function formatExact(value) {
    if (value === undefined || value === null || value === "") return "-";
    const num = Number(value);
    if (!Number.isFinite(num)) return "-";
    const n = Math.round(num);
    return String(n).replace(/\B(?=(\d{3})+(?!\d))/g, ".");
}

function localDayKey(date) {
    const d = date instanceof Date ? date : new Date(date);
    const pad = (n) => String(n).padStart(2, "0");
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
}

// The usage RPC fills a contiguous local-day series ending today. Return today's row, falling
// back to the last row only when its timestamp is still the same local day.
function todayUsage(usage) {
    if (!usage || usage.ok !== true || !Array.isArray(usage.daily)) return null;
    const todayKey = localDayKey(new Date());
    for (let i = usage.daily.length - 1; i >= 0; i -= 1) {
        const day = usage.daily[i];
        if (day && day.date === todayKey) return day;
    }
    const last = usage.daily[usage.daily.length - 1];
    if (!last || !Number.isFinite(Number(last.ts))) return null;
    return localDayKey(new Date(Number(last.ts))) === todayKey ? last : null;
}

function usageTodayTokens(usage) {
    const day = todayUsage(usage);
    if (!day) return null;
    const n = Number(day.tokens);
    return Number.isFinite(n) ? n : null;
}

// One decimal b/m/k, matching `format_compact`. Promote the unit when rounding crosses 1000
// (999,950 must read "1m", not "1000k").
function formatCompact(value) {
    const num = Number(value);
    if (value === undefined || value === null || value === "" || !Number.isFinite(num)) return "-";
    const n = num;
    const abs = Math.abs(n);
    const units = [
        [1e9, "b"],
        [1e6, "m"],
        [1e3, "k"],
    ];
    for (let i = 0; i < units.length; i += 1) {
        const [div, suffix] = units[i];
        if (abs >= div) {
            const rounded = (n / div).toFixed(1);
            if (Math.abs(Number(rounded)) >= 1000 && i > 0) {
                const [higherDiv, higherSuffix] = units[i - 1];
                return trimZero((n / higherDiv).toFixed(1)) + higherSuffix;
            }
            return trimZero(rounded) + suffix;
        }
    }
    return String(Math.round(n));
}

function trimZero(text) {
    return text.endsWith(".0") ? text.slice(0, -2) : text;
}

// What the bottom-right pill reads, mirroring `bottom_bar`'s verbose and short forms.
function statusSummary(status, look) {
    if (!status) return { dot: "status-danger", text: "Sidecar offline" };
    const busy = !!status.rotating || !!status.recovering;
    const mode = status.mode || "NONE";
    const isAuto = mode === "AUTO";
    // Auto keeps the active route in `active`; direct-armed Auto has no tunnel yet and reports
    // active=NONE, so show it as plain Auto with the Direct state instead of "Auto / None".
    const active = !isAuto && status.active && status.active !== mode ? ` / ${modeLabel(status.active)}` : "";
    const modeText = isAuto
      ? status.active === "NONE"
        ? "Auto"
        : `Auto / ${modeLabel(status.active || "WARP")}`
      : modeLabel(mode);
    const direct = mode === "NONE" || status.active === "NONE";
    const blocked = !!status.blocked;
    // A saved route with a local proxy URL but no verified exit is not connected: the bug report
    // showed "Auto / WARP" green while proxy 40000 was dead and no IP ever answered.
    const routeDown = !direct && !status.ip;
    const dot = busy
        ? "status-warning"
        : blocked
          ? "status-danger"
          : status.ip
            ? "status-success"
            : routeDown
              ? "status-warning"
              : "text-faint";
    if (look && look.verboseStatus) {
        const parts = [modeText + active];
        if (status.ip) parts.push(`IP ${status.ip}`);
        if (blocked) parts.push("Blocked (fail-closed)");
        if (status.message) parts.push(status.message);
        else if (busy) parts.push(busyWord(status));
        return { dot, text: parts.join(" \u00b7 ") };
    }
    const state = busy
        ? busyWord(status)
        : blocked
          ? "Blocked"
          : direct
            ? "Direct"
            : status.ip
              ? "Connected"
              : "Not connected";
    return { dot, text: `${modeText} \u00b7 ${state}` };
}

function busyWord(status) {
    const attempt = status.attempt;
    // Recovering without a live rotation means the retry timer is sleeping, not that an IP is
    // being changed right now.
    if (status.recovering && !status.rotating) {
        return attempt ? `Waiting to retry (attempt ${attempt})\u2026` : "Waiting to retry\u2026";
    }
    if (status.recovering) {
        if (status.forever || !status.budget) {
            return attempt ? `Changing IP (attempt ${attempt})\u2026` : "Changing IP\u2026";
        }
        return attempt ? `Changing IP (${attempt}/${status.budget})\u2026` : "Changing IP\u2026";
    }
    if (status.rotating) {
        return attempt ? `Testing IP (attempt ${attempt})\u2026` : "Changing IP\u2026";
    }
    return "Connecting\u2026";
}

function timeLabel(ms) {
    const n = Number(ms);
    if (!Number.isFinite(n) || n <= 0) return "--:--";
    const d = new Date(n);
    const pad = (x) => String(x).padStart(2, "0");
    const today = new Date();
    const sameDay = d.toDateString() === today.toDateString();
    const clock = `${pad(d.getHours())}:${pad(d.getMinutes())}`;
    return sameDay ? clock : `${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${clock}`;
}

function historyLine(h) {
    const outcome = h.ok ? "ok" : "failed";
    const ip = h.ip ? ` \u00b7 IP ${h.ip}` : "";
    return `${timeLabel(h.at)} \u00b7 ${h.mode || "?"} \u00b7 ${outcome}${ip}`;
}

function formatDuration(ms) {
    const n = Number(ms);
    if (ms === undefined || ms === null || ms === "" || !Number.isFinite(n) || n <= 0) return "n/a";
    if (n < 1000) return `${Math.round(n)}ms`;
    if (n < 60000) return `${(n / 1000).toFixed(1)}s`;
    return `${(n / 60000).toFixed(1)}m`;
}

// Countdown label for WARP 429 / auto-rotate cooldown: 12m 05s, 1h 03m, 45s.
function formatCountdown(ms) {
    const n = Number(ms);
    if (!Number.isFinite(n) || n <= 0) return "";
    const total = Math.ceil(n / 1000);
    const h = Math.floor(total / 3600);
    const m = Math.floor((total % 3600) / 60);
    const s = total % 60;
    if (h > 0) return `${h}h ${String(m).padStart(2, "0")}m`;
    if (m > 0) return `${m}m ${String(s).padStart(2, "0")}s`;
    return `${s}s`;
}

// Remaining cooldown from the sidecar status payload. Prefer cooldownUntil so the number
// ticks down on every re-render between polls, falling back to cooldownMs.
function cooldownRemaining(status) {
    if (!status) return 0;
    const until = Number(status.cooldownUntil);
    if (Number.isFinite(until) && until > 0) {
        const rem = until - Date.now();
        return rem > 0 ? rem : 0;
    }
    const ms = Number(status.cooldownMs);
    return Number.isFinite(ms) && ms > 0 ? ms : 0;
}

// Human label for why rotation is cooling down, from /status.cooldownReason.
function cooldownLabel(status) {
    const reason = status && status.cooldownReason ? String(status.cooldownReason) : "";
    if (reason === "warp429") return "WARP 429";
    if (reason === "pause") return "auto-rotate pause";
    if (reason === "retry") return "retry wait";
    return "cooldown";
}

function limitEventLine(e) {
    const when = timeLabel(e.at);
    const kind = e.kind || "limit";
    const session = e.sessionID ? ` \u00b7 ${e.sessionID}` : "";
    if (e.recoveredAt) {
        return `${when} \u00b7 ${kind} \u00b7 recovered in ${formatDuration(e.recoveryMs)}${e.reason ? ` (${e.reason})` : ""}${session}`;
    }
    return `${when} \u00b7 ${kind} \u00b7 open${session}`;
}

module.exports = {
    MODES,
    MODE_LABELS,
    BAR_MODES_BASIC,
    BAR_MODES_ALL,
    modeLabel,
    formatExact,
    formatCompact,
    localDayKey,
    todayUsage,
    usageTodayTokens,
    statusSummary,
    busyWord,
    timeLabel,
    historyLine,
    formatDuration,
    formatCountdown,
    cooldownRemaining,
    cooldownLabel,
    limitEventLine,
};
