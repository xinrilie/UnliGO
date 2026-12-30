// The Infinite settings dialog: macOS Settings / Linear-style 2-pane layout with a pinned left
// navigation sidebar and clean divider-separated grouped rows on the right.
// CommonJS: required by gui/init.js.

const fmt = require("./format");
const glass = require("./glass");
const lookMod = require("./look");
const updateMod = require("./update");

// Current render context populated by renderSettings so helpers stay concise.
let _glassLook = lookMod.DEFAULT_LOOK;
let _glassState = null;

function tc(ui, kind) {
    return glass.glassText(ui, kind, _glassLook, _glassState);
}

function titleStyle(ui, extra) {
    return { size: 13, weight: "semibold", color: tc(ui, "strong"), ...(extra || {}) };
}

function group(ui, key, title, hint, rows) {
    return glass.sectionGroup(ui, key, title, hint, rows, _glassLook, _glassState);
}

function row(ui, key, title, description, control) {
    return glass.settingRow(ui, key, title, description, control, _glassLook, _glassState);
}

function block(ui, key, children) {
    return glass.settingBlock(ui, key, children);
}

function toggleRow(ui, id, title, description, checked, onChange, disabled) {
    return glass.inlineToggleRow(ui, id, title, description, checked, onChange, disabled, _glassLook, _glassState);
}

function pageHead(ui, key, title, description) {
    return glass.pageHeader(ui, key, title, description, _glassLook, _glassState);
}

function statRow(ui, key, label, value) {
    return glass.statGridRow(ui, key, label, value, _glassLook, _glassState);
}

function button(ui, key, text, opts) {
    const o = opts || {};
    const active = o.variant === "primary" || o.pressed === true;
    return glass.glassChip(ui, key, text, active, !!o.disabled, o.onPress, o.help, _glassLook, _glassState, {
        minW: o.minW !== undefined ? o.minW : active ? 68 : undefined,
    });
}

function chip(ui, key, label, active, disabled, onPress, help) {
    return glass.glassChip(ui, key, label, active, disabled, onPress, help, _glassLook, _glassState);
}

function opacitySlider(ui, key, value, max, disabled, onChange) {
    const g = glass.palette(ui, _glassLook, _glassState);
    const v = Math.max(0, Math.min(max, Math.round(Number(value) || 0)));
    const pct = (v / max) * 100;
    const apply = (ev) => {
        const fx = ev && Number(ev.fx);
        if (!Number.isFinite(fx)) return;
        onChange(Math.round(Math.max(0, Math.min(1, fx)) * max));
    };
    return ui.row({ key: key + "-row", w: "full", gap: 12, align: "center" }, [
        ui.row({
            key,
            role: "slider",
            label: "Wallpaper opacity",
            help: `${v}% (0-${max}%)`,
            w: "full",
            grow: 1,
            minW: 0,
            h: 24,
            gap: 0,
            align: "center",
            cursor: disabled ? "not-allowed" : "pointer",
            opacity: disabled ? 0.5 : 1,
            disabled: !!disabled,
            onDrag: disabled ? undefined : apply,
            onPress: disabled ? undefined : apply,
        }, [
            ui.box({ key: key + "-fill", h: 6, radius: 999, fill: g.accent, grow: Math.max(pct, 0.0001), minW: 0 }),
            ui.box({
                key: key + "-thumb",
                w: 16,
                h: 16,
                radius: 999,
                fill: ui.hex("#ffffff"),
                border: g.accent,
                borderWidth: 2,
                shadow: "raised",
                shrink: false,
            }),
            ui.box({ key: key + "-rest", h: 6, radius: 999, fill: g.switchOffFill, grow: Math.max(100 - pct, 0.0001), minW: 0 }),
        ]),
        ui.text(`${v}%`, { key: key + "-value", size: 12, weight: "semibold", color: tc(ui, "base"), minW: 38 }),
    ]);
}

function checkboxRow(ui, key, label, checked, onChange, disabled) {
    return ui.row(
        { key, w: "full", gap: 10, align: "center" },
        [
            ui.text(label, { size: 13, color: tc(ui, "base"), grow: 1, minW: 0 }),
            glass.glassSwitch(ui, `${key}-switch`, label, checked, onChange, disabled, _glassLook, _glassState),
        ],
    );
}

function field(ui, editor, placeholder, opts) {
    const o = opts || {};
    return ui.field({
        key: o.key,
        editor,
        placeholder,
        help: o.help || o.label || placeholder,
        secure: !!o.secure,
        multiline: !!o.multiline,
        mono: !!o.mono,
        disabled: !!o.disabled,
        w: o.w,
        minH: o.minH,
        h: o.h,
    });
}

function multilineField(ui, opts) {
    const o = opts || {};
    const inner = ui.field({
        key: o.key,
        editor: o.editor,
        placeholder: o.placeholder,
        help: o.help || o.label || o.placeholder,
        multiline: true,
        mono: o.mono !== false,
        disabled: !!o.disabled,
        opacity: o.disabled ? 0.55 : 1,
        h: o.h,
        w: "full",
    });
    return glass.glassMultilineShell(
        ui,
        o.key ? `${o.key}-shell` : undefined,
        inner,
        { w: o.w || "full", disabled: !!o.disabled },
        _glassLook,
        _glassState,
    );
}

function readEditor(editors, name) {
    const ed = editors[name];
    return ed ? ed.Text() : "";
}

function setEditor(editors, name, text) {
    const ed = editors[name];
    if (ed && ed.Text() !== text) ed.SetText(text || "");
}

function swatches(ui, editors, name, onPick) {
    return ui.row({ w: "full", gap: 6, wrap: true, align: "center" }, lookMod.SWATCHES.map(([label, hex]) =>
        ui.box({
            key: `${name}-sw-${hex}`,
            w: 20,
            h: 20,
            radius: 10,
            fill: ui.hex(hex),
            border: tc(ui, "weak"),
            borderWidth: 1,
            label,
            help: `${label} ${hex}`,
            cursor: "pointer",
            pressScale: 0.9,
            onPress: () => {
                setEditor(editors, name, hex);
                onPick(hex);
            },
        }),
    ));
}

function colorBlock(ui, editors, name, title, hint, onApply, onClear) {
    return block(ui, `inf-color-${name}`, [
        ui.row({ w: "full", gap: 12, wrap: true, align: "center" }, [
            ui.col({ grow: 1, minW: 0, gap: 2 }, [
                ui.text(title, titleStyle(ui)),
                hint ? ui.text(hint, { size: 12, color: tc(ui, "weak"), wrap: true }) : null,
            ].filter(Boolean)),
            ui.row({ gap: 6, align: "center", shrink: false }, [
                ui.box({ w: 112 }, [field(ui, editors[name], "#rrggbb", { label: title, w: "full" })]),
                button(ui, `${name}-apply`, "Apply", { variant: "primary", onPress: () => onApply(readEditor(editors, name).trim()) }),
                button(ui, `${name}-theme`, "Default", { onPress: () => onClear() }),
            ]),
        ]),
        swatches(ui, editors, name, (hex) => onApply(hex)),
    ]);
}

// ---------------------------------------------------------------- Sidebar

function sidebar(ui, state, actions) {
    const active = state.settingsTab || "basic";
    const pick = (id) => actions.setSettingsTab(id);
    const s = state.status;
    const sum = fmt.statusSummary(s, _glassLook);
    const g = glass.palette(ui, _glassLook, _glassState);

    const statusBadge = ui.col(
        {
            key: "inf-sb-status",
            w: "full",
            px: 10,
            py: 9,
            gap: 3,
            radius: 10,
            fill: g.rowFill,
            hover: g.rowHover,
            align: "start",
            role: "button",
            label: sum.text,
            help: "Open Status dialog",
            cursor: "pointer",
            hoverTransition: 0.15,
            onPress: () => actions.openStatus(),
        },
        [
            ui.row({ w: "full", gap: 7, align: "center" }, [
                ui.box({ key: "inf-sb-dot", w: 8, h: 8, radius: 4, fill: sum.dot, shrink: false }),
                ui.text(s ? (s.mode || "NONE") : "Offline", {
                    size: 12,
                    weight: "semibold",
                    color: tc(ui, "strong"),
                    noWrap: true,
                    grow: 1,
                }),
            ]),
            ui.text(s && s.ip ? s.ip : s ? sum.text : "Sidecar offline", {
                size: 11,
                color: tc(ui, "weak"),
                tabular: true,
                truncate: true,
                maxLines: 1,
            }),
        ],
    );

    const brand = ui.col({ key: "inf-sb-brand", w: "full", px: 10, pb: 8, gap: 1 }, [
        ui.text("Infinite", { size: 16, weight: "semibold", color: tc(ui, "strong") }),
        ui.text("Made by R1ch4rd and jekooo", { size: 11, color: tc(ui, "weak") }),
    ]);

    const upd = state.update || {};
    const currentVersion = "v" + updateMod.VERSION;
    const updateAvailable = !!(upd.available && upd.version && upd.sha256);
    let updateControl = null;
    if (upd.status === "installed") {
        updateControl = ui.text("Restart OpenCode", {
            key: "inf-sb-update-state",
            size: 11,
            color: tc(ui, "weak"),
            noWrap: true,
            shrink: false,
        });
    } else if (upd.status === "installing") {
        updateControl = ui.text("Updating...", {
            key: "inf-sb-update-state",
            size: 11,
            color: tc(ui, "weak"),
            noWrap: true,
            shrink: false,
        });
    } else if (updateAvailable) {
        updateControl = ui.box(
            {
                key: "inf-sb-update",
                role: "button",
                label: "Update available",
                help: "Review what's new in v" + upd.version + " before installing",
                px: 9,
                py: 4,
                radius: 7,
                fill: g.accentSoft,
                hover: g.rowActiveHover,
                border: g.rowActiveBorder,
                borderWidth: 1,
                cursor: "pointer",
                pressScale: 0.97,
                hoverTransition: 0.15,
                shrink: false,
                align: "center",
                justify: "center",
                onPress: () => actions.openUpdateNotes(),
            },
            [
                ui.text("Update available", {
                    size: 11,
                    weight: "semibold",
                    color: g.accent,
                    noWrap: true,
                }),
            ],
        );
    }
    const versionRow = ui.row(
        {
            key: "inf-sb-version-row",
            w: "full",
            px: 10,
            pt: 4,
            gap: 6,
            align: "center",
        },
        [
            ui.text(currentVersion, {
                key: "inf-sb-version",
                size: 11,
                color: tc(ui, "weak"),
                tabular: true,
                noWrap: true,
                grow: 1,
                label: "Plugin version " + currentVersion,
                help: updateAvailable ? "Plugin version " + currentVersion + "; v" + upd.version + " is available." : "Plugin version " + currentVersion,
            }),
            updateControl,
        ].filter(Boolean),
    );

    return glass.sidebarPanel(ui, "inf-settings-sidebar", [
        brand,
        glass.navGroup(ui, "inf-nav-conn", "Connection", [
            ["basic", "General"],
            ["advanced", "WARP & Routing"],
        ], active, pick, _glassLook, _glassState),
        glass.navGroup(ui, "inf-nav-int", "Integrations", [
            ["providers", "Providers"],
        ], active, pick, _glassLook, _glassState),
        glass.navGroup(ui, "inf-nav-look", "Appearance", [
            ["personalization", "Personalize"],
        ], active, pick, _glassLook, _glassState),
        glass.navGroup(ui, "inf-nav-sys", "System", [
            ["system", "History & Reset"],
        ], active, pick, _glassLook, _glassState),
        ui.box({ grow: 1, minH: 8 }),
        statusBadge,
        versionRow,
    ], _glassLook, _glassState);
}

// ---------------------------------------------------------------- General (basic)

function basicPage(view, env) {
    const { ui, state, look, editors, actions } = env;
    const opt = state.options || {};
    const busy = !!state.busy;

    return ui.col({ key: "inf-tab-basic", w: "full", gap: 22 }, [
        pageHead(ui, "inf-head-basic", "General",
            "Auto-rotation behavior, exit country, speed checks, and bar layout."),
        group(ui, "inf-card-limit", "Auto-rotate", "", [
            toggleRow(ui, "inf-t-auto", "Auto-rotate on free limit",
                "Changes the exit IP and retries the same request when provider.free-limit fires.",
                opt.auto !== false, (on) => actions.saveOptions({ auto: on }), busy),
            toggleRow(ui, "inf-t-autoroute", "Auto route failover",
                "When a route runs out of clean exits, AUTO advances to the next configured route.",
                !!opt.autoRoute, (on) => actions.setAutoRoute(on), busy),
            toggleRow(ui, "inf-cb-auto-resume-goal", "Auto-resume paused goal",
                "Resumes a goal paused by a free limit after finding a clean IP.",
                !!opt.autoResumeGoal, (on) => actions.saveOptions({ autoResumeGoal: on }), busy),
        ]),
        group(ui, "inf-card-attempts", "Rotation tuning", "", [
            row(ui, "inf-row-country", "Exit country",
                "Two-letter code (e.g. ES, DE). Leave empty for any country.", [
                    ui.box({ w: 88, shrink: false }, [field(ui, editors.country, "Any", { label: "Country", w: "full" })]),
                    button(ui, "inf-country-save", "Save", {
                        variant: "primary",
                        minW: 68,
                        disabled: busy,
                        onPress: () => actions.saveOptions({ country: readEditor(editors, "country").trim().toUpperCase() }),
                    }),
                ]),
            row(ui, "inf-row-attempts", "Attempts per rotation",
                "IPs to test before stopping (15-50, default 15).", [
                    ui.box({ w: 72, shrink: false }, [field(ui, editors.attempts, "15", { label: "Attempts", w: "full", disabled: !!opt.rotateForever })]),
                    button(ui, "inf-attempts-save", "Save", {
                        variant: "primary",
                        minW: 68,
                        disabled: busy || !!opt.rotateForever,
                        onPress: () => {
                            const raw = parseInt(readEditor(editors, "attempts").trim(), 10);
                            const attempts = Number.isFinite(raw) ? Math.max(15, Math.min(50, raw)) : 15;
                            actions.saveOptions({ attempts });
                        },
                    }),
                ]),
            toggleRow(ui, "inf-cb-rotate-forever", "Rotate until it works",
                "Keeps rotating indefinitely until a clean IP succeeds.",
                !!opt.rotateForever, (on) => actions.saveOptions({ rotateForever: on }), busy),
        ]),
        group(ui, "inf-card-modes", "Interface", "", [
            toggleRow(ui, "inf-t-all", "Show extra routes in bottom bar",
                look.showAllModes
                    ? "WARP and Psiphon are shown beside Auto and None in the bottom bar."
                    : "Only Auto and None show in the bottom bar.",
                look.showAllModes, (on) => actions.toggleLook({ showAllModes: on })),
            toggleRow(ui, "inf-t-verbose", "Full status detail",
                "Shows IP, timings, and resumed state in the bottom-right corner.",
                look.verboseStatus, (on) => actions.toggleLook({ verboseStatus: on })),
            toggleRow(ui, "inf-t-dictate", "Voice dictation (Win+H)",
                "Shows the microphone shortcut in Status, the bottom bar, and composer pill.",
                look.winDictation, (on) => actions.toggleLook({ winDictation: on })),
        ]),
    ]);
}

// ---------------------------------------------------------------- WARP & Routing (advanced)

function warpPage(view, env) {
    const { ui, state, actions } = env;
    const opt = state.options || {};
    const busy = !!state.busy;

    return ui.col({ key: "inf-tab-advanced", w: "full", gap: 22 }, [
        pageHead(ui, "inf-head-warp", "WARP & Routing",
            "Control WARP hardening, tunnel failures, and chaining. The WARP tunnel is built into OpenCode; Psiphon is the fallback when WARP is rate-limited."),
        group(ui, "inf-card-warp", "WARP", "", [
            toggleRow(ui, "inf-t-warp-stable", "Reinforced WARP for restrictive networks",
                "Fixes WARP dropping on some Wi-Fi networks: more Cloudflare endpoints, safe MTU, and key recovery.",
                !!opt.warpStable, (on) => actions.saveOptions({ warpStable: on }), busy),
        ]),
        group(ui, "inf-card-routing", "Routing", "", [
            toggleRow(ui, "inf-t-failclosed", "Fail closed",
                "Requests fail instead of leaking directly if the tunnel drops.",
                !!opt.failClosed, (on) => actions.saveOptions({ failClosed: on }), busy),
        ]),
    ]);
}

// ---------------------------------------------------------------- Personalize

function personalizationPage(view, env) {
    const { ui, state, look, editors, actions } = env;
    const theme = state.theme || { name: "Theme", scheme: "dark" };

    return ui.col({ key: "inf-tab-personalization", w: "full", gap: 22 }, [
        pageHead(ui, "inf-head-pers", "Personalize",
            "App-wide theme color via OpenCode's native themes."),
        group(ui, "inf-pers-theme", "Theme", "", [
            row(ui, "inf-pers-theme-cur", "Active OpenCode theme",
                "Switch between built-in themes, 8 Infinite presets, or Infinite Custom in Settings -> Appearance -> Theme.",
                ui.text(`${theme.name || "Theme"} (${theme.scheme || "dark"})`, {
                    size: 12,
                    weight: "semibold",
                    color: tc(ui, "strong"),
                })),
        ]),
        group(ui, "inf-pers-colors", "Primary color (whole OpenCode)",
            "Updates the 'Infinite Custom' theme live and colors plugin switches and active pills.", [
                colorBlock(ui, editors, "accentColor", "Primary color",
                    "Pick a color, then select 'Infinite Custom' in Settings -> Appearance -> Theme.",
                    (hex) => {
                        actions.toggleLook({ accentColor: hex });
                        if (!state.theme || state.theme.id !== "opencode-infinite:custom") {
                            actions.toast("Saved. Select 'Infinite Custom' once in Settings -> Appearance -> Theme to auto-apply to all of OpenCode.");
                        }
                    },
                    () => actions.toggleLook({ accentColor: "" })),
                colorBlock(ui, editors, "textColor", "Text color",
                    "Optional override for plugin text and 'Infinite Custom' ink.",
                    (hex) => actions.toggleLook({ textColor: hex }),
                    () => actions.toggleLook({ textColor: "" })),
            ]),
        group(ui, "inf-wall", "Wallpaper · Desktop",
            "Subtle overlay image over the interface. Choose a local PNG or JPEG up to 11 MiB.", [
                block(ui, "inf-wall-content", [
                    ui.row({ w: "full", gap: 8, wrap: true, align: "center" }, [
                        button(ui, "wall-choose", state.wallPicking ? "Opening picker…" : look.bgPath ? "Change image…" : "Choose image…", {
                            variant: "primary",
                            disabled: !!state.wallPicking,
                            onPress: () => actions.chooseWallpaper(),
                        }),
                        button(ui, "wall-clear", "Clear", {
                            disabled: !look.bgPath && state.wallOpacity === 0,
                            onPress: () => actions.saveWallpaper(""),
                        }),
                    ]),
                    ui.text(look.bgPath || "No image selected", {
                        size: 12,
                        color: look.bgPath ? tc(ui, "base") : tc(ui, "weak"),
                        selectable: !!look.bgPath,
                        wrap: true,
                    }),
                    ...(state.wallImage ? [ui.image({
                        src: state.wallImage.src,
                        w: "full",
                        h: 140,
                        fit: "contain",
                        preview: false,
                    })] : []),
                    ui.row({ w: "full", gap: 8, wrap: true, align: "center" }, ["fill", "fit"].map((mode) =>
                        button(ui, "wall-scale-" + mode, mode === "fill" ? "Cover" : "Fit", {
                            pressed: look.bgFit === mode,
                            disabled: !look.bgPath,
                            onPress: () => actions.toggleLook({ bgFit: mode }),
                        }))),
                    opacitySlider(ui, "wall-opacity-slider", state.wallOpacity, 60, !look.bgPath, (n) => actions.wallOpacity(n)),
                    ui.text(
                        state.hostLookOk === false
                            ? state.hostLookNote
                            : state.wallMessage || state.hostLookNote || "Choose an image, then drag the slider to set overlay opacity.",
                        {
                            size: 12,
                            color: state.hostLookOk === false ? tc(ui, "danger") : tc(ui, "weak"),
                            wrap: true,
                        },
                    ),
                ]),
            ]),
        group(ui, "inf-pers-look", "Backup & reset", "", [
            block(ui, "inf-look-blk", [
                multilineField(ui, {
                    key: "inf-look-json",
                    editor: editors.lookJson,
                    placeholder: "{\"accentColor\":\"#38bdf8\", ...}",
                    help: "Look JSON",
                    mono: true,
                    h: 92,
                    w: "full",
                }),
                ui.row({ w: "full", gap: 8, wrap: true, align: "center" }, [
                    button(ui, "inf-look-export", "Export", { onPress: () => actions.exportLook() }),
                    button(ui, "inf-look-import", "Import", { onPress: () => actions.importLook(readEditor(editors, "lookJson")) }),
                    button(ui, "inf-look-reset", "Reset look", { onPress: () => actions.resetLook() }),
                    state.lookNote
                        ? ui.text(state.lookNote, { size: 12, color: state.lookNoteOk === false ? tc(ui, "danger") : tc(ui, "weak") })
                        : null,
                ].filter(Boolean)),
            ]),
        ]),
    ]);
}

// ---------------------------------------------------------------- Providers

function providersPage(view, env) {
    const { ui, state, editors, actions } = env;
    const prov = state.providers || {};
    const busy = !!state.busy;

    const deepListed = prov.deepai === true;
    const deepKey = prov.deepaiKey === true;
    const omniListed = prov.omniroute === true;
    const omniKey = prov.omnirouteKey === true;

    const deepLabel = !deepListed ? "not listed" : deepKey ? "connected" : "sign in needed";
    const omniLabel = !omniListed ? "not listed" : omniKey ? "configured" : "key needed";

    const deepRows = [
        row(ui, "inf-deepai-row", `DeepAI · ${deepLabel}`,
            "Browser sign-in saves the account key automatically.", [
                button(ui, "inf-deepai-login", busy ? "Waiting…" : deepKey ? "Sign in again" : "Login with DeepAI", {
                    variant: "primary",
                    disabled: busy,
                    onPress: () => actions.deepaiLogin(),
                }),
                button(ui, "inf-deepai-manual", state.deepaiManualKey ? "Hide key" : "Use API key", {
                    disabled: busy,
                    onPress: () => actions.toggleDeepaiManualKey(),
                }),
            ]),
    ];
    if (state.deepaiManualKey) {
        deepRows.push(block(ui, "inf-deepai-key-blk", [
            field(ui, editors.deepaiKey,
                deepKey ? "Leave empty to keep the saved key" : "DeepAI API key",
                { key: "inf-f-deepai", secure: true, w: "full" }),
        ]));
    }

    return ui.col({ key: "inf-tab-providers", w: "full", gap: 22 }, [
        pageHead(ui, "inf-head-prov", "Providers",
            "Connect DeepAI or any OpenAI-compatible OmniRoute endpoint."),
        group(ui, "inf-card-deepai", "DeepAI", "", deepRows),
        group(ui, "inf-card-omniroute", `OmniRoute · ${omniLabel}`, "", [
            block(ui, "inf-omni-blk", [
                ui.text("Endpoint URL", titleStyle(ui)),
                field(ui, editors.omniUrl, prov.omnirouteUrl || "http://127.0.0.1:20128/v1", { label: "OmniRoute URL", w: "full" }),
                ui.text("API key", titleStyle(ui)),
                field(ui, editors.omniKey,
                    omniKey ? "Leave empty to keep the saved key" : "OmniRoute API key",
                    { key: "inf-f-omni-key", secure: true, w: "full" }),
                checkboxRow(ui, "inf-omni-refresh", "Refresh OmniRoute models after saving",
                    state.refreshOmni !== false, (on) => actions.setRefreshOmni(on), busy),
            ]),
        ]),
        ui.row({ w: "full", gap: 8, wrap: true, align: "center" }, [
            button(ui, "inf-prov-save", busy ? "Saving…" : "Save providers", {
                variant: "primary",
                disabled: busy,
                onPress: () => actions.saveProviders({
                    deepaiKey: readEditor(editors, "deepaiKey").trim(),
                    omnirouteUrl: readEditor(editors, "omniUrl").trim(),
                    omnirouteKey: readEditor(editors, "omniKey").trim(),
                    refreshOmni: state.refreshOmni !== false,
                }),
            }),
            button(ui, "inf-prov-refresh", "Refresh", {
                disabled: busy,
                onPress: () => actions.providersLoad(),
            }),
            button(ui, "inf-prov-ensure", "Ensure", {
                disabled: busy,
                onPress: () => actions.ensureProviders(),
                help: "Writes any missing provider config into opencode.json.",
            }),
            state.providersNote
                ? ui.text(String(state.providersNote), {
                    size: 12,
                    color: state.providersNoteOk ? tc(ui, "weak") : tc(ui, "danger"),
                    wrap: true,
                })
                : null,
        ].filter(Boolean)),
    ]);
}

// ---------------------------------------------------------------- History & Reset (system)

function systemPage(view, env) {
    const { ui, state, actions } = env;
    const busy = !!state.busy;
    const history = state.history || [];

    const historyRows = history.length
        ? history.slice().reverse().map((h, i) =>
            ui.box({ key: `inf-hist-row-${i}`, w: "full", px: 14, py: 8 }, [
                ui.text(fmt.historyLine(h), {
                    key: `inf-hist-${i}`,
                    size: 12,
                    color: h.ok ? tc(ui, "base") : tc(ui, "danger"),
                }),
            ]))
        : [ui.box({ key: "inf-hist-empty", w: "full", px: 14, py: 12 }, [
            ui.text("No connection changes recorded yet.", { size: 12, color: tc(ui, "weak") }),
        ])];

    return ui.col({ key: "inf-tab-system", w: "full", gap: 22 }, [
        pageHead(ui, "inf-head-sys", "History & Reset",
            "Maintenance tools, used exit pool, rotation lock, and recent connection changes."),
        group(ui, "inf-card-maint", "Maintenance", "", [
            row(ui, "inf-card-used", "Used exit IPs",
                `IPs spent this run: ${(state.status && state.status.burned) || 0}. Forget to reuse them immediately.`,
                button(ui, "inf-clear-burned", "Forget used IPs", { onPress: () => actions.clearBurned() })),
            row(ui, "inf-card-lock", "Rotation lock",
                state.lockHolder ? `Held by: ${state.lockHolder}` : "Idle (click Check to refresh).", [
                    button(ui, "inf-lock-check", "Check lock", { onPress: () => actions.loadLockHolder() }),
                    button(ui, "inf-lock-force", "Force unlock", { onPress: () => actions.forceUnlock() }),
                ]),
            row(ui, "inf-card-reset", "Restore defaults",
                "Turns Auto-rotate on and clears look overrides.",
                button(ui, "inf-restore-defaults", "Restore defaults", {
                    disabled: busy,
                    onPress: () => actions.restoreDefaults(),
                })),
        ]),
        group(ui, "inf-card-history", "Recent connection changes",
            "Last ten changes on this computer.", historyRows),
    ]);
}

// ---------------------------------------------------------------- Dispatch

function renderPage(view, env, tab) {
    switch (tab) {
        case "advanced": return warpPage(view, env);
        case "personalization": return personalizationPage(view, env);
        case "providers": return providersPage(view, env);
        case "system": return systemPage(view, env);
        default: return basicPage(view, env);
    }
}

function renderSettings(view, env) {
    const { ui, state, look, actions } = env;
    _glassLook = look || lookMod.DEFAULT_LOOK;
    _glassState = state || null;
    const ink = glass.palette(ui, _glassLook, _glassState);
    const active = state.settingsTab || "basic";

    const rightPane = ui.col(
        {
            key: `inf-pane-${active}`,
            grow: 1,
            minW: 0,
            h: "full",
            minH: 0,
            scrollY: true,
            px: 30,
            py: 22,
            color: ink.textBase,
            align: "start",
        },
        [
            ui.col({ key: `inf-pane-inner-${active}`, w: "full", maxW: 760, gap: 22 }, [
                renderPage(view, env, active),
            ]),
        ],
    );

    return ui.row(
        {
            key: "inf-settings-root",
            w: "full",
            grow: 1,
            minH: 0,
            h: "full",
            gap: 0,
        },
        [sidebar(ui, state, actions), rightPane],
    );
}

function releaseDateLabel(raw) {
    const m = /^(\d{4})-(\d{2})-(\d{2})/.exec(String(raw || ""));
    return m ? `${m[1]}-${m[2]}-${m[3]}` : "";
}

function renderUpdate(view, env) {
    const { ui, state, look, actions } = env;
    _glassLook = look || lookMod.DEFAULT_LOOK;
    _glassState = state || null;
    const g = glass.palette(ui, _glassLook, _glassState);
    const upd = state.update || {};
    const notes = state.updateNotes || {};
    const target = notes.version || upd.version || "";
    const installing = upd.status === "installing";
    const installed = upd.status === "installed";
    const notesReady = notes.status === "ready" && !!notes.description;
    const notesFailed = notes.status === "error";

    let scrollBody;
    if (notesReady) {
        const meta = [];
        if (notes.name) meta.push(notes.name);
        const date = releaseDateLabel(notes.releasedAt);
        if (date) meta.push("Released " + date);
        const markdown =
            typeof ui.markdown === "function"
                ? ui.markdown({
                      key: "inf-update-markdown",
                      source: notes.description,
                      w: "full",
                      size: 13,
                      lineHeight: 21,
                  })
                : ui.text(notes.description, {
                      key: "inf-update-text",
                      size: 12,
                      color: g.textBase,
                      selectable: true,
                      wrap: true,
                  });
        scrollBody = ui.col(
            {
                key: "inf-update-scroll",
                w: "full",
                grow: 1,
                minH: 0,
                scrollY: true,
                px: 24,
                py: 18,
                gap: 10,
            },
            [
                meta.length
                    ? ui.text(meta.join(" \u00b7 "), {
                          key: "inf-update-meta",
                          size: 11,
                          color: g.textWeak,
                          wrap: true,
                      })
                    : null,
                markdown,
            ].filter(Boolean),
        );
    } else if (notesFailed) {
        const fallbackUrl = updateMod.parseVersion(target) ? updateMod.releaseUrl(target) : "";
        scrollBody = ui.col(
            {
                key: "inf-update-scroll",
                w: "full",
                grow: 1,
                minH: 0,
                scrollY: true,
                px: 24,
                py: 20,
                gap: 8,
            },
            [
                ui.text("Could not load release notes", { size: 14, weight: "semibold", color: g.textStrong }),
                ui.text(notes.error || "GitLab did not answer.", { size: 12, color: g.textWeak, wrap: true }),
                ui.text("You can retry, open the release page, or still install v" + target + " from the signed manifest.", {
                    size: 12,
                    color: g.textWeak,
                    wrap: true,
                }),
                ui.text(notes.url || fallbackUrl, {
                    size: 11,
                    mono: true,
                    color: g.textWeak,
                    selectable: true,
                    wrap: true,
                }),
            ],
        );
    } else {
        scrollBody = ui.col(
            {
                key: "inf-update-scroll",
                w: "full",
                grow: 1,
                minH: 0,
                scrollY: true,
                px: 24,
                py: 22,
                gap: 8,
            },
            [ui.text("Loading release notes for v" + target + "...", { size: 13, color: g.textWeak })],
        );
    }

    let statusLine;
    let statusColor = g.textWeak;
    if (installed) {
        statusLine = "v" + (upd.version || target) + " installed. Restart OpenCode to use it.";
        statusColor = g.textSuccess;
    } else if (installing) {
        statusLine = "Downloading and installing v" + (upd.version || target) + "...";
    } else if (upd.error) {
        statusLine = upd.error;
        statusColor = g.textDanger;
    } else {
        statusLine = "The archive SHA-256 is verified against the signed manifest before installing.";
    }

    const buttons = [];
    if (notesFailed && updateMod.parseVersion(target)) {
        buttons.push(
            button(ui, "inf-update-retry", "Retry", {
                help: "Load the release notes again",
                onPress: () => void actions.loadUpdateNotes(target),
            }),
        );
    }
    if (updateMod.parseVersion(target)) {
        buttons.push(
            button(ui, "inf-update-release-page", "GitLab release", {
                help: "Open the release page in your browser",
                onPress: () => actions.openReleasePage(),
            }),
        );
    }
    if (!installed) {
        buttons.push(
            button(ui, "inf-update-later", "Later", {
                onPress: () => actions.closeDialog(),
            }),
        );
    }
    if (installed) {
        buttons.push(
            button(ui, "inf-update-done", "Close", {
                variant: "primary",
                onPress: () => actions.closeDialog(),
            }),
        );
    } else if (installing) {
        buttons.push(button(ui, "inf-update-install", "Updating...", { disabled: true }));
    } else if (upd.available && upd.version && upd.sha256) {
        buttons.push(
            button(ui, "inf-update-install", "Install v" + upd.version, {
                variant: "primary",
                help: "Download and install v" + upd.version + " after verifying the signed manifest",
                onPress: () => actions.installUpdate(),
            }),
        );
    }

    const footer = ui.col(
        {
            key: "inf-update-footer",
            w: "full",
            gap: 10,
            px: 24,
            py: 14,
            fill: g.headerFill[0],
        },
        [
            ui.text(statusLine, { key: "inf-update-status", size: 11, color: statusColor, wrap: true }),
            ui.row({ key: "inf-update-actions", w: "full", gap: 8, wrap: true, align: "center", justify: "end" }, buttons),
        ],
    );

    return ui.col(
        {
            key: "inf-update-root",
            w: "full",
            h: "full",
            grow: 1,
            minH: 0,
            gap: 0,
        },
        [scrollBody, ui.box({ key: "inf-update-rule", w: "full", h: 1, fill: g.dividerSoft }), footer],
    );
}

// Settings search index entries.
const SEARCH_ENTRIES = [
    { id: "inf-t-auto", title: "Auto-rotate on free limit", description: "Change IP when a limit error shows up", keywords: "infinite auto rotate retry" },
    { id: "inf-row-country", title: "Exit country", description: "Two-letter proxy country", keywords: "infinite country geo" },
    { id: "inf-row-attempts", title: "Attempts per rotation", description: "IPs to try per rotation", keywords: "infinite attempts rotate until it works" },
    { id: "inf-t-all", title: "Show extra routes in bottom bar", description: "Bottom bar connection modes", keywords: "infinite warp psiphon modes bar" },
    { id: "inf-card-warp", title: "WARP engine", description: "Automatic, built-in tunnel, Cloudflare app", keywords: "infinite warp engine advanced" },
    { id: "inf-card-providers", title: "Providers", description: "DeepAI and OmniRoute", keywords: "infinite providers deepai omniroute key" },
    { id: "inf-pers-colors", title: "Primary color", description: "Theme color for all of OpenCode", keywords: "infinite look accent color theme" },
    { id: "inf-card-history", title: "Recent connection changes", description: "Last ten changes", keywords: "infinite history reset lock" },
];

module.exports = { renderSettings, renderUpdate, SEARCH_ENTRIES, setEditor, readEditor };
