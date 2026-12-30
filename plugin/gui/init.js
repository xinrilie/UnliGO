// OpenCode Desktop half of the OpenCode Infinite plugin (Psychoscript, CommonJS).
// Keeps the fork's surfaces on top of the plugin API: bottom bar, live route status, settings
// dialog with all tabs, status dialog/panel, token readout, composer pill, titlebar pill, commands
// and Win+H voice dictation. All connection work goes through the sidecar on 127.0.0.1:18130.

const plugin = require("@opencode/plugin");
const ui = require("@opencode/ui");

const api = require("./api");
const fmt = require("./format");
const glass = require("./glass");
const lookMod = require("./look");
const settings = require("./settings");
const statusView = require("./status");
const themes = require("./themes");
const updateMod = require("./update");

const POLL_MS = 4000;
const EXTRAS_EVERY = 4; // polls between token/history refreshes (~16 s)
const USAGE_DAYS = 30;
const USAGE_REFRESH_MS = 60000; // local opencode.db scan is heavier than a sidecar poll
const UPDATE_CHECK_MS = 6 * 60 * 60 * 1000;
const UPDATE_RETRY_MS = 5 * 60 * 1000;

module.exports = plugin.defineWindow((ctx) => {
    const Store = ctx.GetService("Store");
    const Theme = ctx.GetService("Theme");
    const Toast = ctx.GetService("Toast");
    const Dialog = ctx.GetService("Dialog");
    const Menu = ctx.GetService("Menu");
    const System = ctx.GetService("System");
    const App = ctx.GetService("App");
    const Server = ctx.GetService("Server");
    let Workspace = null;
    try {
        Workspace = ctx.GetService("Workspace");
    } catch {
        Workspace = null;
    }
    let Process = null;
    try {
        Process = ctx.GetService("Process");
    } catch {
        Process = null;
    }
    // The control API wants a bearer token this half cannot read from disk, so it comes from the
    // server plugin over RPC. The first control call waits for it; a failed fetch is retried by the
    // next poll rather than latching.
    api.configure(ctx.GetService("Http"), async () => {
        const res = await Server.RpcAsync("opencode.infinite", "control", {});
        const value = res && res.ok && res.json && res.json.output ? res.json.output.token : null;
        if (typeof value !== "string" || !value) {
            const why = res && res.error ? res.error : res && res.status ? "HTTP " + res.status : "no answer";
            throw new Error("infinite: the server plugin did not answer with a control token (" + why + ")");
        }
        return value;
    });

    const lookValue = Store.Value(lookMod.STORE_KEY, lookMod.DEFAULT_LOOK);
    const DEFAULT_PREFS = {
        zoom: 100,
        sounds: { agent: true, permissions: true, questions: true, errors: true, interface: true },
    };
    const prefsValue = Store.Value("infinite.prefs", DEFAULT_PREFS);
    const initialPrefs = prefsValue.Get() || {};
    const changed = ctx.CreateSignal();

    // Host-owned editors: created once, in a fixed order, so hot reload keeps their text.
    const editors = {
        country: ctx.CreateEditor(""),
        attempts: ctx.CreateEditor("15"),
        deepaiKey: ctx.CreateEditor(""),
        omniUrl: ctx.CreateEditor(""),
        omniKey: ctx.CreateEditor(""),
        accentColor: ctx.CreateEditor(""),
        textColor: ctx.CreateEditor(""),
        composerColor: ctx.CreateEditor(""),
        composerBorder: ctx.CreateEditor(""),
        recoveryColor: ctx.CreateEditor(""),
        uiFont: ctx.CreateEditor(""),
        codeFont: ctx.CreateEditor(""),
        terminalFont: ctx.CreateEditor(""),
        modalW: ctx.CreateEditor("1120"),
        modalH: ctx.CreateEditor("840"),
        lookJson: ctx.CreateEditor(""),
    };

    const state = {
        status: null,
        options: {},
        history: [],
        tokens: null,
        usage: null,
        usageError: "",
        usageMetric: "tokens",
        usageFetchedAt: 0,
        providers: null,
        providersNote: "",
        providersNoteOk: true,
        deepaiManualKey: false,
        diagnostics: null,
        busy: false,
        settingsTab: "basic",
        lookNote: "",
        lookNoteOk: true,
        hostLookPath: "",
        hostLookNote: "",
        hostLookOk: true,
        hostLookLoaded: false,
        wallOpacity: 0,
        wallImage: null,
        wallMessage: "",
        wallPicking: false,
        update: {
            status: "idle",
            available: false,
            version: "",
            sha256: "",
            error: "",
            message: "",
        },
        updateNotes: {
            version: "",
            status: "idle",
            name: "",
            releasedAt: "",
            description: "",
            url: "",
            error: "",
        },
        actionMessage: "",
        actionOk: true,
        lockHolder: "",
        refreshOmni: true,
        zoom: Number.isFinite(Number(initialPrefs.zoom)) ? Number(initialPrefs.zoom) : 100,
        sounds: {
            ...DEFAULT_PREFS.sounds,
            ...(initialPrefs.sounds && typeof initialPrefs.sounds === "object" ? initialPrefs.sounds : {}),
        },
        theme: { name: "Theme", scheme: "dark" },
        hydrated: false,
        sidecarInstanceId: "",
        sidecarOffline: false,
        pollCount: 0,
        disposed: false,
    };

    // One request per surface at a time: the poll, the startup bootstrap and a tab open can
    // all ask for the same state, and the sidecar may start after the plugin does.
    let providersLoading = false;
    let hostLookLoading = false;
    let usageLoading = false;
    let sidecarGeneration = 0;
    let busyCount = 0;
    let pollFailures = 0;
    let loadQueue = Promise.resolve();
    let timer = null;
    let updateTimer = null;
    let updateChecking = false;
    let lastUpdateCheck = 0;
    let themeChangedOff = null;
    let lookChangedOff = null;

    function currentLook() {
        return lookMod.normalize(lookValue.Get());
    }

    let hostLookQueue = Promise.resolve();

    function hostLookError(error) {
        return String(error && error.message ? error.message : error || "look file request failed");
    }

    // Writes are serialized so rapid slider/color clicks cannot land out of order in the host
    // look file. Only host-owned fields go over the wire; fonts stay in the plugin Store.
    function queueHostLook(patch) {
        const body = lookMod.hostPatch(patch);
        if (!Object.keys(body).length) return hostLookQueue;
        hostLookQueue = hostLookQueue
            .catch(() => null)
            .then(async () => {
                if (state.disposed) return;
                const res = await api.setLook(body);
                if (state.disposed) return;
                if (!res || !res.ok) throw new Error((res && res.message) || "Rune look file was not written");
                state.hostLookPath = res.path || state.hostLookPath;
                state.hostLookNote = "Saved to the Infinite look file.";
                state.hostLookOk = true;
                changed.Fire();
            })
            .catch((error) => {
                if (state.disposed) return;
                state.hostLookNote = `Rune look file: ${hostLookError(error)}`;
                state.hostLookOk = false;
                changed.Fire();
            });
        return hostLookQueue;
    }

    function toast(message, variant) {
        if (variant === "error") Toast.Error("OpenCode Infinite", message);
        else Toast.Success("OpenCode Infinite", message);
    }

    function themeInfo() {
        try {
            const info = Theme.Current();
            const scheme = (info && info.scheme) || (Theme.IsDark() ? "dark" : "light");
            if (info && typeof info === "object") {
                state.theme = { id: info.id || "", name: info.name || "Theme", scheme };
            }
            if (typeof Theme.Resolve === "function") {
                const tok = (name) => {
                    try {
                        return Theme.Resolve(name);
                    } catch {
                        return "";
                    }
                };
                state.themeColors = {
                    bgBase: tok("bg-base"),
                    bgWeak: tok("bg-weak"),
                    surface1: tok("surface-1"),
                    surface2: tok("surface-2"),
                    borderBase: tok("border-base"),
                    borderWeak: tok("border-weak"),
                    accent: tok("accent"),
                    textStrong: tok("text-strong"),
                    textBase: tok("text-base"),
                    textWeak: tok("text-weak"),
                    danger: tok("status-danger"),
                    success: tok("status-success"),
                    warning: tok("status-warning"),
                };
            }
        } catch {
            // Theme is read-only on the plugin API; keep whatever was read last.
        }
    }

    let customThemeContrib = null;
    let lastCustomThemeKey = "";
    function syncCustomTheme() {
        const look = currentLook();
        const key = `${look.accentColor || ""}|${look.textColor || ""}`;
        if (key === lastCustomThemeKey) return;
        lastCustomThemeKey = key;
        customThemeContrib = themes.registerCustomTheme(ctx, customThemeContrib, look.accentColor, look.textColor);
    }

    themes.registerThemes(ctx);
    syncCustomTheme();
    themeInfo();
    try {
        if (Theme.Changed && typeof Theme.Changed.Connect === "function") {
            themeChangedOff = Theme.Changed.Connect(() => {
                themeInfo();
                changed.Fire();
                // A theme switch can tear down the overlay slot and leave state.wallImage
                // pointing at a path the host no longer paints. Re-fetch when the cached
                // image is missing or stale so the wallpaper comes back on its own.
                if (
                    typeof actions.previewWall === "function" &&
                    lookMod.wallpaperNeedsLoad({
                        bgPath: currentLook().bgPath,
                        wallOpacity: state.wallOpacity,
                        wallImagePath: state.wallImage && state.wallImage.path,
                    })
                ) {
                    void actions.previewWall();
                }
            });
        }
    } catch {
        // Older hosts may not expose Theme.Changed.
    }

    function setEditor(name, text) {
        editors[name].SetText(text == null ? "" : String(text));
    }

    function syncEditor(name, text) {
        const value = text == null ? "" : String(text);
        const ed = editors[name];
        if (ed.Focused()) return;
        if (ed.Text() !== value) ed.SetText(value);
    }

    function syncEditorsFromState() {
        const o = state.options || {};
        syncEditor("country", o.country || "");
        syncEditor("attempts", String(o.attempts ?? 15));
        const look = currentLook();
        syncEditor("accentColor", look.accentColor);
        syncEditor("textColor", look.textColor);
        syncEditor("composerColor", look.composerColor);
        syncEditor("composerBorder", look.composerBorder);
        syncEditor("recoveryColor", look.recoveryColor);
        syncEditor("uiFont", look.uiFont);
        syncEditor("codeFont", look.codeFont);
        syncEditor("terminalFont", look.terminalFont);
        syncEditor("modalW", String(Math.round(look.modalW)));
        syncEditor("modalH", String(Math.round(look.modalH)));
    }

    // ------------------------------------------------------------ actions

    const env = {
        ui,
        state,
        get look() {
            return currentLook();
        },
        editors,
        actions: {},
    };

    const actions = env.actions;

    actions.toast = toast;

    // Checks the signed plugin-update manifest on GitLab. Failures are kept out of the UI
    // (version row only) and never offer an update unless the RSA signature verifies.
    actions.checkUpdate = async (force) => {
        if (state.disposed || updateChecking) return;
        if (state.update.status === "installing" || state.update.status === "installed") return;
        const now = Date.now();
        if (!force && now - lastUpdateCheck < UPDATE_RETRY_MS) return;
        lastUpdateCheck = now;
        updateChecking = true;
        try {
            const res = await updateMod.checkForUpdate(ctx.GetService("Http"), updateMod.VERSION);
            if (state.disposed) return;
            if (!res || !res.ok) {
                state.update.error = String((res && res.error) || "update check failed");
                state.update.status = state.update.available ? "available" : "error";
            } else if (res.available) {
                state.update.status = "available";
                state.update.available = true;
                state.update.version = res.version;
                state.update.sha256 = res.sha256;
                state.update.error = "";
            } else {
                state.update.status = "current";
                state.update.available = false;
                state.update.version = "";
                state.update.sha256 = "";
                state.update.error = "";
            }
            changed.Fire();
        } catch (error) {
            if (state.disposed) return;
            state.update.error = hostLookError(error);
            state.update.status = state.update.available ? "available" : "error";
            changed.Fire();
        } finally {
            updateChecking = false;
        }
    };

    actions.installUpdate = () => {
        if (state.disposed) return;
        const upd = state.update;
        if (upd.status === "installing" || upd.status === "installed" || !upd.available || !upd.version || !upd.sha256) return;
        if (!Process || typeof Process.Spawn !== "function") {
            upd.error = "host Process service is unavailable";
            toast("Update could not start: the app has no Process service.", "error");
            changed.Fire();
            return;
        }
        const target = upd.version;
        try {
            const handle = updateMod.startUpdate(Process, target, upd.sha256);
            upd.status = "installing";
            upd.error = "";
            upd.message = "Downloading and installing v" + target;
            changed.Fire();
            toast("Updating to v" + target + ". Restart OpenCode when it finishes.");
            if (handle && handle.Exited && typeof handle.Exited.Connect === "function") {
                handle.Exited.Connect((exit) => {
                    if (state.disposed) return;
                    const code = exit && typeof exit.code === "number" ? exit.code : -1;
                    if (code === 0) {
                        state.update.status = "installed";
                        state.update.available = false;
                        state.update.message = "v" + target + " installed. Restart OpenCode to use it.";
                        toast("v" + target + " installed. Restart OpenCode to use it.");
                    } else {
                        state.update.status = "available";
                        const why = exit && exit.error ? String(exit.error) : "exit code " + code;
                        state.update.error = "update failed (" + why + ")";
                        state.update.message = "";
                        toast("Update failed (" + why + "). See %TEMP%\\opencode-infinite-update.log", "error");
                    }
                    changed.Fire();
                });
            }
        } catch (error) {
            upd.status = "available";
            upd.error = hostLookError(error);
            toast("Update could not start: " + hostLookError(error), "error");
            changed.Fire();
        }
    };

    actions.loadUpdateNotes = async (version) => {
        if (state.disposed) return;
        const target = String(version || (state.update && state.update.version) || "").trim();
        if (!updateMod.parseVersion(target)) return;
        const notes = state.updateNotes;
        if (notes.status === "loading" && notes.version === target) return;
        notes.version = target;
        notes.status = "loading";
        notes.name = "";
        notes.releasedAt = "";
        notes.description = "";
        notes.error = "";
        notes.url = updateMod.releaseUrl(target);
        changed.Fire();
        try {
            const res = await updateMod.fetchReleaseNotes(ctx.GetService("Http"), target);
            if (state.disposed || state.updateNotes.version !== target) return;
            if (res && res.ok && res.notes) {
                notes.name = res.notes.name || "";
                notes.releasedAt = res.notes.releasedAt || "";
                notes.description = res.notes.description || "";
                notes.url = res.notes.url || notes.url;
                notes.error = "";
                notes.status = "ready";
            } else {
                notes.status = "error";
                notes.error = String((res && res.error) || "release notes could not be loaded");
            }
        } catch (error) {
            if (state.disposed || state.updateNotes.version !== target) return;
            notes.status = "error";
            notes.error = hostLookError(error);
        }
        changed.Fire();
    };

    actions.openUpdateNotes = () => {
        const upd = state.update || {};
        if (!upd.available || !upd.version) return;
        const notes = state.updateNotes;
        const sameVersion = notes.version === upd.version;
        if (!sameVersion || notes.status === "idle" || notes.status === "error") {
            void actions.loadUpdateNotes(upd.version);
        }
        Dialog.Open("update");
        changed.Fire();
    };

    actions.openReleasePage = () => {
        const notes = state.updateNotes || {};
        const target = notes.version || (state.update && state.update.version) || "";
        if (!updateMod.parseVersion(target)) return;
        const url = notes.url || updateMod.releaseUrl(target);
        try {
            if (typeof System.OpenExternal === "function") System.OpenExternal(url);
        } catch (error) {
            toast("Could not open the release page: " + hostLookError(error), "error");
        }
    };

    actions.closeDialog = () => Dialog.Close();

    function refreshSettingsTab(tab) {
        if (tab === "personalization") void actions.loadHostLook();
        else if (tab === "providers") void actions.providersLoad();
    }

    actions.setSettingsTab = (tab) => {
        state.settingsTab = tab;
        refreshSettingsTab(tab);
        changed.Fire();
    };

    actions.openSettingsTab = (tab) => {
        state.settingsTab = tab;
        refreshSettingsTab(tab);
        void actions.checkUpdate();
        Dialog.Open("settings");
        changed.Fire();
    };

    actions.openStatus = () => {
        void actions.load(true);
        Dialog.Open("status");
    };

    actions.openUsage = () => {
        void actions.loadTokens();
        void actions.loadUsage(true);
        Dialog.Open("tokens");
        changed.Fire();
    };

    actions.toggleLook = (patch) => {
        const next = { ...currentLook(), ...patch };
        lookValue.Set(next);
        queueHostLook(patch);
        changed.Fire();
    };

    const wallpaperValue = Store.Value("infinite.wallpaper.opacity", 0);
    const WALL_MAX_OPACITY = 60;
    let wallpaperRequest = 0;
    let wallpaperLoadingPath = "";
    state.wallOpacity = Math.min(WALL_MAX_OPACITY, Math.max(0, Math.round(Number(wallpaperValue.Get()) || 0)));
    state.wallImage = null;
    state.wallMessage = "";
    require("./wallpaper").wallpaperSlot(ctx, ui, () => {
        changed.Version();
        const image = state.wallImage;
        const look = currentLook();
        if (!state.wallOpacity || !image || image.path !== look.bgPath) return null;
        return {
            src: image.src,
            fit: look.bgFit === "fit" ? "contain" : "cover",
            opacity: state.wallOpacity / 100,
        };
    });

    actions.wallOpacity = (value) => {
        const next = Math.max(0, Math.min(WALL_MAX_OPACITY, Math.round(Number(value) || 0)));
        if (next === state.wallOpacity) return;
        state.wallOpacity = next;
        wallpaperValue.Set(next);
        if (next <= 0) {
            wallpaperRequest += 1;
            state.wallMessage = currentLook().bgPath ? "Wallpaper hidden. Drag the slider to show it." : "Wallpaper off.";
        } else if (state.wallImage && state.wallImage.path === currentLook().bgPath) {
            state.wallImage.opacity = next / 100;
            state.wallMessage = "Image loaded";
        } else {
            void actions.previewWall();
        }
        changed.Fire();
    };

    actions.previewWall = async () => {
        const path = currentLook().bgPath;
        if (!path || state.wallOpacity <= 0) {
            if (state.wallImage) state.wallImage = null;
            state.wallMessage = path ? "Wallpaper hidden. Drag the slider to show it." : "Wallpaper off.";
            changed.Fire();
            return;
        }
        if (state.wallImage && state.wallImage.path === path) {
            state.wallImage.opacity = state.wallOpacity / 100;
            state.wallMessage = "Image loaded";
            changed.Fire();
            return;
        }
        if (wallpaperLoadingPath === path) {
            changed.Fire();
            return;
        }
        const id = ++wallpaperRequest;
        wallpaperLoadingPath = path;
        state.wallMessage = "Loading image…";
        changed.Fire();
        try {
            await hostLookQueue;
            if (state.disposed || id !== wallpaperRequest) return;
            if (currentLook().bgPath !== path) return;
            const data = await api.wallpaperData();
            if (state.disposed || id !== wallpaperRequest || currentLook().bgPath !== path) return;
            if (!data || !data.ok || data.path !== path || !data.dataUrl) {
                throw new Error(data?.message || "Check the saved path and sidecar.");
            }
            state.wallImage = { path, src: data.dataUrl, opacity: state.wallOpacity / 100 };
            state.wallMessage = "Image loaded";
        } catch (error) {
            if (state.disposed || id !== wallpaperRequest) return;
            // Keep the last good image for this path: a transient sidecar hiccup must not
            // blank a wallpaper that was already showing. It is retried on the next load.
            if (!state.wallImage || state.wallImage.path !== path) state.wallImage = null;
            state.wallMessage = `Preview failed: ${hostLookError(error)}`;
        } finally {
            if (wallpaperLoadingPath === path) wallpaperLoadingPath = "";
        }
        changed.Fire();
    };

    actions.saveWallpaper = (raw) => {
        const bgPath = lookMod.normalizeBgPath(raw);
        if (raw && (!bgPath || !/\.(png|jpe?g)$/i.test(bgPath))) {
            const message = "Choose a PNG or JPEG image.";
            state.wallMessage = message;
            toast(message, "error");
            changed.Fire();
            return;
        }
        if (!bgPath) {
            wallpaperRequest += 1;
            state.wallImage = null;
            state.wallOpacity = 0;
            wallpaperValue.Set(0);
            state.wallMessage = "Wallpaper cleared.";
            actions.toggleLook({ bgPath: "" });
            changed.Fire();
            return;
        }
        const patch = { bgPath };
        if (currentLook().bgFit !== "fit") patch.bgFit = "fit";
        actions.toggleLook(patch);
        if (state.wallOpacity <= 0) {
            state.wallOpacity = 20;
            wallpaperValue.Set(20);
        }
        void actions.previewWall();
        changed.Fire();
    };

    actions.chooseWallpaper = async () => {
        if (state.disposed || state.wallPicking) return;
        if (!Workspace || typeof Workspace.PickFileAsync !== "function") {
            const message = "This OpenCode build has no native file picker. Update OpenCode to choose a wallpaper.";
            state.wallMessage = message;
            toast(message, "error");
            changed.Fire();
            return;
        }
        state.wallPicking = true;
        state.wallMessage = "Opening image picker…";
        changed.Fire();
        let picked = null;
        try {
            picked = await Workspace.PickFileAsync({
                title: "Choose wallpaper image",
                extensions: ["png", "jpg", "jpeg"],
            });
        } catch (error) {
            if (state.disposed) return;
            state.wallPicking = false;
            const message = `Could not open the image picker: ${hostLookError(error)}`;
            state.wallMessage = message;
            toast(message, "error");
            changed.Fire();
            return;
        }
        if (state.disposed) return;
        state.wallPicking = false;
        const list = Array.isArray(picked) ? picked : picked ? [picked] : [];
        const chosen = typeof list[0] === "string" ? list[0].trim() : "";
        if (!chosen) {
            state.wallMessage = currentLook().bgPath ? "Image selection cancelled." : "No image selected.";
            changed.Fire();
            return;
        }
        actions.saveWallpaper(chosen);
    };

    actions.loadHostLook = async () => {
        if (state.disposed || hostLookLoading) return;
        hostLookLoading = true;
        const generation = sidecarGeneration;
        const before = JSON.stringify(currentLook());
        let res = null;
        try {
            res = await api.look();
        } catch (error) {
            if (state.disposed || generation !== sidecarGeneration) return;
            state.hostLookNote = `Rune look file: ${hostLookError(error)}`;
            state.hostLookOk = false;
            state.hostLookLoaded = false;
            changed.Fire();
            return;
        } finally {
            hostLookLoading = false;
        }
        if (state.disposed || generation !== sidecarGeneration) return;
        const validLook = !!(res && res.look && typeof res.look === "object" && !Array.isArray(res.look));
        if (!res || !res.ok || !validLook) {
            state.hostLookNote = `Rune look file: ${(res && (res.message || (res.ok && "it did not return a look object"))) || "could not read it"}`;
            state.hostLookOk = false;
            state.hostLookLoaded = false;
            changed.Fire();
            return;
        }
        const initialRead = !state.hostLookLoaded;
        state.hostLookLoaded = true;
        state.hostLookPath = res.path || state.hostLookPath;
        state.hostLookNote = "";
        state.hostLookOk = true;
        if (res.exists) {
            const host = lookMod.hostPatch(res.look);
            if (Object.keys(host).length && JSON.stringify(currentLook()) === before) {
                lookValue.Set(lookMod.normalize({ ...currentLook(), ...host }));
                syncEditorsFromState();
            }
        } else {
            queueHostLook(currentLook());
        }
        if (
            lookMod.wallpaperNeedsLoad({
                bgPath: currentLook().bgPath,
                wallOpacity: state.wallOpacity,
                wallImagePath: state.wallImage && state.wallImage.path,
            })
        ) {
            void actions.previewWall();
        }
        changed.Fire();
    };

    actions.applyFonts = (fonts) => {
        actions.toggleLook(fonts);
        toast("Fonts saved with your look.");
    };

    actions.setZoom = (pct) => {
        state.zoom = pct;
        prefsValue.Set({ zoom: state.zoom, sounds: state.sounds });
        changed.Fire();
        toast(`Zoom preference saved: ${pct}%. The app's own zoom stays on the app.`);
    };

    actions.setSound = (id, on) => {
        state.sounds = { ...state.sounds, [id]: on };
        prefsValue.Set({ zoom: state.zoom, sounds: state.sounds });
        changed.Fire();
    };

    actions.setRefreshOmni = (on) => {
        state.refreshOmni = on !== false;
        changed.Fire();
    };

    actions.applyModalSize = () => {
        const w = Number.parseInt(editors.modalW.Text().trim(), 10);
        const h = Number.parseInt(editors.modalH.Text().trim(), 10);
        const modalW = Number.isFinite(w) ? lookMod.clamp(w, 420, 1280) : 1120;
        const modalH = Number.isFinite(h) ? lookMod.clamp(h, 320, 960) : 840;
        actions.toggleLook({ modalW, modalH });
        setEditor("modalW", String(Math.round(modalW)));
        setEditor("modalH", String(Math.round(modalH)));
        toast(`Window size saved: ${Math.round(modalW)} x ${Math.round(modalH)}.`);
    };

    actions.exportLook = () => {
        setEditor("lookJson", JSON.stringify(currentLook(), null, 2));
        state.lookNote = "Look exported to the text box. Copy it to a file to keep it.";
        state.lookNoteOk = true;
        changed.Fire();
    };

    actions.importLook = (text) => {
        try {
            const parsed = JSON.parse(String(text || ""));
            if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) throw new Error("JSON object expected");
            const next = lookMod.normalize(parsed);
            lookValue.Set(next);
            syncEditorsFromState();
            queueHostLook(next);
            state.wallImage = null;
            if (!next.bgPath) {
                state.wallOpacity = 0;
                wallpaperValue.Set(0);
                state.wallMessage = "";
            } else if (state.wallOpacity > 0) {
                void actions.previewWall();
            }
            state.lookNote = "Imported locally. Check host save status.";
            state.lookNoteOk = true;
            toast("Look imported.");
        } catch (error) {
            state.lookNote = `Import failed: ${String(error && error.message ? error.message : error)}`;
            state.lookNoteOk = false;
            toast(state.lookNote, "error");
        }
        changed.Fire();
    };

    actions.resetLook = () => {
        wallpaperRequest += 1;
        state.wallImage = null;
        state.wallOpacity = 0;
        wallpaperValue.Set(0);
        state.wallMessage = "";
        lookValue.Set({ ...lookMod.DEFAULT_LOOK });
        syncEditorsFromState();
        queueHostLook(lookMod.DEFAULT_LOOK);
        syncCustomTheme();
        state.lookNote = "Look back to defaults.";
        state.lookNoteOk = true;
        changed.Fire();
    };

    async function runAction(fn, fallbackMessage) {
        busyCount += 1;
        state.busy = true;
        changed.Fire();
        try {
            const result = await fn();
            return result;
        } catch (error) {
            if (state.disposed) return null;
            const message = String(error && error.message ? error.message : error || fallbackMessage || "request failed");
            state.actionMessage = message;
            state.actionOk = false;
            toast(message, "error");
            return null;
        } finally {
            busyCount = Math.max(0, busyCount - 1);
            if (!state.disposed) {
                state.busy = busyCount > 0;
                changed.Fire();
            }
        }
    }

    const runLoad = async (full) => {
        if (state.disposed) return;
        const res = await api.status().catch(() => null);
        if (state.disposed) return;
        state.pollCount += 1;
        if (res && res.ok) {
            pollFailures = 0;
            const previousInstance = state.sidecarInstanceId;
            const nextInstance = typeof res.instanceId === "string" ? res.instanceId : "";
            const instanceChanged = !!previousInstance && !!nextInstance && nextInstance !== previousInstance;
            const cameBackOnline = !!previousInstance && state.sidecarOffline;
            if (instanceChanged || cameBackOnline) {
                // The sidecar is a new process (or came back after being offline): drop the
                // per-connection caches so providers and host look rehydrate from it.
                sidecarGeneration += 1;
                state.providers = null;
                state.hostLookLoaded = false;
                state.wallImage = null;
                wallpaperRequest += 1;
                state.tokens = null;
                state.history = [];
                state.hydrated = false;
            }
            if (nextInstance) state.sidecarInstanceId = nextInstance;
            state.sidecarOffline = false;
            state.status = res;
            state.options = res.options || state.options || {};
            if (full || !state.hydrated) {
                state.hydrated = true;
                syncEditorsFromState();
            }
            // The plugin can wake before the sidecar listens, or the sidecar can restart.
            // Hydrate each surface as soon as status answers, then leave it to its own actions.
            if (!state.providers && !providersLoading) void actions.providersLoad();
            if (!state.hostLookLoaded) void actions.loadHostLook();
            if (!state.tokens) void actions.loadTokens();
        } else {
            // A single missed poll can be a restart or a slow answer; keep the last known state
            // briefly instead of flashing the whole UI to "offline", and only clear after three.
            pollFailures += 1;
            if (pollFailures >= 3) {
                state.status = null;
                state.sidecarOffline = true;
            }
        }
        changed.Fire();
        if (res && res.ok && (full || state.pollCount % EXTRAS_EVERY === 0)) {
            await Promise.all([
                actions.loadTokens(),
                actions.loadUsage(),
                actions.loadHistory(),
            ]);
        }
    };

    // One request chain for the poll, the startup bootstrap and explicit refreshes, so a slow
    // full refresh cannot land after a newer poll or overwrite its state.
    actions.load = (full) => {
        const next = loadQueue.catch(() => null).then(() => runLoad(full));
        loadQueue = next;
        return next;
    };

    actions.loadTokens = async () => {
        if (state.disposed) return;
        const res = await api.tokens().catch(() => null);
        if (state.disposed) return;
        if (res && res.ok) {
            if (JSON.stringify(state.tokens) === JSON.stringify(res)) return;
            state.tokens = res;
            changed.Fire();
        }
    };

    // Requests/tokens per day and model come from the local opencode.db through the server
    // plugin's `usage` RPC. The sidecar /tokens counters stay alongside as all-time context.
    actions.loadUsage = async (force) => {
        if (state.disposed || usageLoading) return;
        const now = Date.now();
        if (!force && state.usage && now - state.usageFetchedAt < USAGE_REFRESH_MS) return;
        usageLoading = true;
        try {
            const res = await Server.RpcAsync("opencode.infinite", "usage", { days: USAGE_DAYS });
            if (state.disposed) return;
            const raw = res && res.ok && res.json && res.json.output ? res.json.output.json : null;
            let payload = null;
            if (typeof raw === "string" && raw.length) {
                try {
                    payload = JSON.parse(raw);
                } catch {
                    payload = null;
                }
            }
            if (payload && payload.ok === true && payload.totals && Array.isArray(payload.daily)) {
                const before = JSON.stringify([state.usage, state.usageError]);
                state.usage = payload;
                state.usageError = "";
                state.usageFetchedAt = Date.now();
                if (before !== JSON.stringify([state.usage, state.usageError])) changed.Fire();
                return;
            }
            const why = payload && payload.error
                ? String(payload.error)
                : res && res.error
                  ? String(res.error)
                  : res && res.status
                    ? `HTTP ${res.status}`
                    : "no answer from the server plugin";
            if (state.usageError !== why) {
                state.usageError = why;
                state.usageFetchedAt = Date.now();
                changed.Fire();
            }
        } catch (error) {
            if (state.disposed) return;
            const why = hostLookError(error);
            if (state.usageError !== why) {
                state.usageError = why;
                state.usageFetchedAt = Date.now();
                changed.Fire();
            }
        } finally {
            usageLoading = false;
        }
    };

    actions.setUsageMetric = (metric) => {
        if (metric !== "tokens" && metric !== "requests") return;
        if (state.usageMetric === metric) return;
        state.usageMetric = metric;
        changed.Fire();
    };

    actions.refreshTokens = () => {
        void actions.loadTokens();
        void actions.loadUsage(true);
    };

    actions.loadHistory = async () => {
        if (state.disposed) return;
        const res = await api.history().catch(() => null);
        if (state.disposed) return;
        if (res && res.ok) {
            state.history = Array.isArray(res.history) ? res.history : [];
            changed.Fire();
        }
    };

    actions.saveOptions = async (patch) => {
        const known = { ...(state.options || {}), ...(patch || {}) };
        const res = await runAction(() => api.setOptions(patch, state.options || {}), "could not save options");
        if (state.disposed) return false;
        if (!res || res.ok === false) {
            if (res && res.message) toast(res.message, "error");
            return false;
        }
        state.options = res.options || known;
        const full = await api.status().catch(() => null);
        if (state.disposed) return false;
        if (full && full.ok) state.status = full;
        changed.Fire();
        return true;
    };

    actions.restoreDefaults = async () => {
        const res = await runAction(() => api.defaults(), "could not restore defaults");
        if (state.disposed) return;
        if (!res || res.ok === false) {
            const msg = (res && res.message) || "Could not restore defaults.";
            state.actionMessage = msg;
            state.actionOk = false;
            if (res && res.message) toast(res.message, "error");
            changed.Fire();
            return;
        }
        state.options = res.options || state.options;
        state.actionMessage = "Defaults restored.";
        state.actionOk = true;
        syncEditorsFromState();
        await actions.load(true);
        if (state.disposed) return;
        toast("Defaults restored.");
    };

    actions.newIp = async () => {
        state.actionMessage = "Getting a new IP\u2026";
        state.actionOk = true;
        const res = await runAction(() => api.newIp(), "rotation failed");
        if (state.disposed) return;
        if (!res) return;
        state.actionMessage = res.ok
            ? `New exit IP: ${res.ip || "(checking)"} \u2014 ${res.message || "ok"}`
            : `No clean exit: ${res.message || "rotation failed"}`;
        state.actionOk = res.ok !== false;
        state.diagnostics = null;
        await actions.load(true);
    };

    actions.fixConnection = async () => {
        const mode = state.status && state.status.mode;
        state.actionMessage = "Finding a working route\u2026";
        state.actionOk = true;
        const res = await runAction(() => (mode === "AUTO" ? api.autoConnect() : api.newIp()), "fix failed");
        if (state.disposed) return;
        if (!res) return;
        state.actionMessage = res.ok === false
            ? `Fix failed: ${res.message || "no working route"}`
            : `Route ready: ${res.ip || res.message || "ok"}`;
        state.actionOk = res.ok !== false;
        await actions.load(true);
    };

    actions.stopRotation = async () => {
        const res = await runAction(() => api.cancel(), "could not stop");
        if (state.disposed) return;
        if (!res || res.ok === false) {
            if (res) {
                state.actionMessage = res.message || "Could not stop rotation.";
                state.actionOk = false;
                changed.Fire();
            }
            return;
        }
        state.actionMessage = res.message || "Rotation cancelled.";
        state.actionOk = true;
        changed.Fire();
        await actions.load(true);
    };

    actions.stopRotateForever = async () => {
        const res = await runAction(() => api.stopForever(), "could not stop");
        if (state.disposed) return;
        if (!res || res.ok === false) {
            if (res) {
                state.actionMessage = res.message || "Could not stop continuous rotation.";
                state.actionOk = false;
                changed.Fire();
            }
            return;
        }
        state.actionMessage = res.message || "Stopped continuous rotation.";
        state.actionOk = true;
        changed.Fire();
        await actions.load(true);
    };

    actions.checkIp = async () => {
        const res = await runAction(() => api.checkIp(), "check failed");
        if (state.disposed) return;
        if (!res) return;
        state.actionMessage = res.ok ? `Current exit IP: ${res.ip || "(unknown)"}` : `Check failed: ${res.message || "no answer"}`;
        state.actionOk = res.ok === true;
        changed.Fire();
    };

    actions.clearBurned = async () => {
        const res = await runAction(() => api.clearBurned(), "could not forget exits");
        if (state.disposed) return;
        if (!res || res.ok === false) {
            if (res) {
                state.actionMessage = res.message || "Could not forget used exits.";
                state.actionOk = false;
                changed.Fire();
            }
            return;
        }
        state.actionMessage = res.message || "Used exits forgotten.";
        state.actionOk = true;
        changed.Fire();
        await actions.load(true);
    };

    actions.setAutoRoute = async (on) => {
        const res = await runAction(() => api.setAutoRoute(on), "could not toggle auto route");
        if (state.disposed || !res) return;
        if (res.ok === false) {
            state.actionMessage = res.message || `Could not turn auto route ${on ? "on" : "off"}.`;
            state.actionOk = false;
            changed.Fire();
            return;
        }
        state.actionMessage = `Auto route ${on ? "on" : "off"}.`;
        state.actionOk = true;
        await actions.load(true);
    };

    actions.loadLockHolder = async () => {
        if (state.disposed) return;
        const res = await api.lockHolder().catch(() => null);
        if (state.disposed) return;
        state.lockHolder = res && res.ok !== false && typeof res.result === "string" ? res.result : "";
        changed.Fire();
    };

    actions.forceUnlock = async () => {
        const res = await runAction(() => api.forceUnlock(), "could not unlock");
        if (state.disposed) return;
        if (!res) return;
        if (res.ok === false) {
            state.actionMessage = res.message || "Could not unlock rotation.";
            state.actionOk = false;
            changed.Fire();
            return;
        }
        const cleared = String(res.result ?? res.message ?? "").trim();
        state.lockHolder = "";
        state.actionMessage = cleared ? `Unlocked (${cleared}).` : "Rotation lock cleared.";
        state.actionOk = true;
        toast(state.actionMessage);
        changed.Fire();
        await actions.load(true);
    };

    actions.setMode = async (mode) => {
        state.actionMessage = `Switching connection (${fmt.modeLabel(mode) || mode})\u2026`;
        state.actionOk = true;
        const res = await runAction(() => api.setMode(mode), "mode switch failed");
        if (state.disposed) return;
        if (!res) return;
        state.actionMessage = res.ok === false
            ? `Could not set ${fmt.modeLabel(mode)}: ${res.message || "failed"}`
            : `${fmt.modeLabel(res.mode || mode)}${res.ip ? ` \u2014 ${res.ip}` : ""}${res.message ? ` (${res.message})` : ""}`;
        state.actionOk = res.ok !== false;
        await actions.load(true);
    };

    actions.copyDiagnostics = async () => {
        if (state.disposed) return;
        const diag = await api.diagnostics().catch(() => null);
        if (state.disposed) return;
        if (diag && (diag.ok !== false)) {
            state.diagnostics = String(diag.result ?? diag.message ?? "");
        }
        const text = statusView.diagnosticsText(state, currentLook());
        try {
            System.CopyText(text);
            state.actionMessage = "Diagnostics copied.";
            state.actionOk = true;
            toast("Diagnostics copied to the clipboard.");
        } catch (error) {
            state.actionMessage = `Copy failed: ${String(error && error.message ? error.message : error)}`;
            state.actionOk = false;
            toast(state.actionMessage, "error");
        }
        changed.Fire();
    };

    function setProvidersNote(ok, message) {
        state.providersNote = String(message || "");
        state.providersNoteOk = !!ok;
    }

    // The sidecar's provider status is a flat object of boolean flags plus the OmniRoute URL.
    // Anything else (an `{ ok: false, message }` error body from the sidecar or a proxy) must
    // never be cached as provider state.
    function isProviderStatus(res) {
        return !!res && typeof res === "object" && !Array.isArray(res)
            && typeof res.deepai === "boolean"
            && typeof res.deepaiKey === "boolean"
            && typeof res.omniroute === "boolean"
            && typeof res.omnirouteKey === "boolean";
    }

    actions.toggleDeepaiManualKey = () => {
        state.deepaiManualKey = !state.deepaiManualKey;
        changed.Fire();
    };

    actions.providersLoad = async () => {
        if (providersLoading || state.disposed) return;
        providersLoading = true;
        const generation = sidecarGeneration;
        try {
            const res = await api.providers().catch(() => null);
            if (state.disposed || generation !== sidecarGeneration) return;
            if (!res || res.ok === false || !isProviderStatus(res)) {
                const message = (res && typeof res === "object" && res.message)
                    || (res && res.ok === false ? "Could not load provider settings." : "Providers: unexpected status reply from the sidecar.");
                // Leave providers null so the next status poll retries instead of caching the error.
                state.providers = null;
                setProvidersNote(false, message);
                changed.Fire();
                return;
            }
            state.providers = res;
            setProvidersNote(true, "");
            if (res.omnirouteUrl) syncEditor("omniUrl", res.omnirouteUrl);
            changed.Fire();
        } finally {
            providersLoading = false;
        }
    };

    actions.ensureProviders = async () => {
        const res = await runAction(() => api.ensureProviders(), "ensure providers failed");
        if (state.disposed) return;
        if (!res) return;
        const ok = res.ok !== false;
        const msg = res.message || (ok ? "Providers ensured." : "Ensure failed.");
        state.actionMessage = msg;
        state.actionOk = ok;
        await actions.providersLoad();
        if (state.disposed) return;
        setProvidersNote(ok, msg);
        toast(msg, ok ? "ok" : "error");
        changed.Fire();
    };

    actions.saveProviders = async (body) => {
        const res = await runAction(() => api.saveProviders(body), "saving providers failed");
        if (state.disposed) return;
        if (!res) return;
        if (res.ok === false) {
            const msg = res.message || "Saving providers failed.";
            setProvidersNote(false, msg);
            toast(msg, "error");
            changed.Fire();
            return;
        }
        if (body.deepaiKey) setEditor("deepaiKey", "");
        if (body.omnirouteKey) setEditor("omniKey", "");
        if (body.omnirouteUrl) setEditor("omniUrl", body.omnirouteUrl);
        await actions.providersLoad();
        if (state.disposed) return;
        const msg = res.message || "Providers saved.";
        setProvidersNote(true, msg);
        toast(msg);
        changed.Fire();
    };

    actions.deepaiLogin = async () => {
        const res = await runAction(() => api.deepaiLogin(), "DeepAI login failed");
        if (state.disposed) return;
        if (!res) return;
        const ok = res.ok !== false;
        const msg = res.message || (ok ? "DeepAI login done." : "DeepAI login failed.");
        await actions.providersLoad();
        if (state.disposed) return;
        setProvidersNote(ok, msg);
        toast(msg, ok ? "ok" : "error");
        changed.Fire();
    };

    actions.dictate = async () => {
        if (state.disposed) return;
        if (App.Platform !== "windows") {
            toast("Voice typing (Win+H) is Windows only.", "error");
            return;
        }
        try {
            const res = await api.dictate();
            if (state.disposed) return;
            if (res && res.ok === false) {
                toast(res.message || "Could not trigger Win+H.", "error");
                return;
            }
            state.actionMessage = "Voice typing triggered (Win+H). Press Enter yourself to send.";
            state.actionOk = true;
            changed.Fire();
        } catch (error) {
            if (state.disposed) return;
            toast(`Could not trigger Win+H: ${String(error && error.message ? error.message : error)}`, "error");
        }
    };

    // ------------------------------------------------------------ render coordinators

    function editorVersion(ed) {
        try {
            return ed && typeof ed.Version === "function" ? ed.Version() : 0;
        } catch {
            return 0;
        }
    }

    function version() {
        const th = state.theme ? `${state.theme.id || ""}:${state.theme.scheme || ""}` : "";
        const wall = `${state.wallOpacity}:${state.wallImage ? state.wallImage.path : ""}:${state.wallMessage}:${state.wallPicking ? 1 : 0}`;
        const upd = state.update || {};
        const updateKey = `${upd.status || ""}:${upd.available ? 1 : 0}:${upd.version || ""}`;
        return `${changed.Version()}:${state.pollCount}:${state.settingsTab}:${state.busy ? 1 : 0}:${th}:${wall}:${updateKey}`;
    }

    function ink(look) {
        return glass.inkOf(look);
    }

    function visibleModes(look) {
        return look.showAllModes ? fmt.BAR_MODES_ALL : fmt.BAR_MODES_BASIC;
    }

    function barButtons(view) {
        const look = env.look;
        const s = state.status;
        const opt = state.options || {};
        const g = glass.palette(ui, look, state);
        const busy = state.busy || !!(s && (s.rotating || s.recovering));
        const sum = fmt.statusSummary(s, look);

        const modesRow = ui.row(
            {
                key: "infinite-mode-group",
                gap: 2,
                wrap: true,
                align: "center",
                pad: 2,
                radius: 9,
                fill: g.rowFill,
                border: g.hairlineSoft,
                borderWidth: 1,
                shrink: false,
            },
            visibleModes(look).map((id) => {
                const active = s ? (s.mode || "NONE") === id : id === "NONE";
                const locked = busy && id !== "NONE";
                return glass.glassChip(
                    ui,
                    `inf-mode-${id}`,
                    fmt.modeLabel(id),
                    active,
                    locked,
                    () => {
                        if (!locked) void actions.setMode(id);
                    },
                    fmt.MODES.find((m) => m[0] === id)?.[2],
                    look,
                    state,
                    { px: 10, py: 4 },
                );
            }),
        );

        const advancedButton = glass.glassChip(
            ui,
            "inf-adv-toggle",
            look.showAllModes ? "Hide routes" : "Routes in bar",
            look.showAllModes,
            false,
            () => actions.toggleLook({ showAllModes: !look.showAllModes }),
            look.showAllModes
                ? "Show only Auto and None in the bottom bar"
                : "Show WARP and Psiphon beside Auto and None in the bottom bar",
            look,
            state,
            { px: 10, py: 4 },
        );

        const autoOn = opt.auto !== false;
        const autoButton = ui.row(
            {
                key: "inf-auto-toggle",
                role: "button",
                label: `Auto-rotate ${autoOn ? "on" : "off"}`,
                help: "Rotates the IP when a limit error shows up or the connection drops. Keeps your session.",
                gap: 6,
                px: 10,
                py: 5,
                radius: 8,
                align: "center",
                fill: g.rowFill,
                hover: g.rowHover,
                hoverTransition: 0.15,
                pressScale: 0.98,
                shrink: false,
                onPress: () => void actions.saveOptions({ auto: !autoOn }),
            },
            [
                ui.box({
                    key: "inf-auto-dot",
                    w: 7,
                    h: 7,
                    radius: 4,
                    fill: autoOn ? ui.hex(g.textSuccess) : g.textWeak,
                    shrink: false,
                }),
                ui.text("Auto-rotate", {
                    size: 12,
                    weight: autoOn ? "medium" : "regular",
                    color: ink(look) || (autoOn ? g.textBase : g.textWeak),
                    noWrap: true,
                }),
            ],
        );

        const barCdMs = fmt.cooldownRemaining(s);
        const barCdLabel = barCdMs > 0 ? fmt.formatCountdown(barCdMs) : "";
        const barStatusText = barCdLabel ? `${sum.text} \u00b7 cooldown ${barCdLabel}` : sum.text;
        const statusPill = ui.row(
            {
                key: "infinite-bar-status",
                role: "button",
                label: barStatusText,
                help: "Open the Status dialog: live route, exit IP, route list",
                gap: 7,
                px: 10,
                py: 5,
                radius: 8,
                align: "center",
                fill: g.rowFill,
                hover: g.rowHover,
                hoverTransition: 0.15,
                pressScale: 0.98,
                shrink: false,
                onPress: () => actions.openStatus(),
            },
            [
                ui.box({ key: "infinite-status-dot", w: 8, h: 8, radius: 4, fill: sum.dot, shrink: false }),
                ui.text(barStatusText, {
                    size: 12,
                    weight: "medium",
                    color: ink(look) || g.textBase,
                    truncate: true,
                    maxLines: 1,
                }),
            ],
        );

        const usageButton = glass.glassChip(
            ui,
            "inf-usage-btn",
            "Usage",
            false,
            false,
            () => actions.openUsage(),
            "Open the usage dialog: tokens today, all-time spend, daily history and per-exit counters.",
            look,
            state,
            { px: 10, py: 4 },
        );

        const settingsButton = glass.glassChip(
            ui,
            "inf-settings-btn",
            "Settings",
            false,
            false,
            () => actions.openSettingsTab(state.settingsTab || "basic"),
            "Connection options, appearance and window size.",
            look,
            state,
            { px: 10, py: 4 },
        );

        const dictateButton = look.winDictation
            ? glass.glassChip(
                  ui,
                  "inf-dictate-btn",
                  "Mic",
                  false,
                  false,
                  () => void actions.dictate(),
                  "Dictate with Windows voice typing (Win+H), then press Enter to send.",
                  look,
                  state,
                  { px: 10, py: 4 },
              )
            : null;

        return [
            ui.row({ key: "inf-bar-left", gap: 6, align: "center", wrap: true, shrink: false }, [
                modesRow,
                advancedButton,
                autoButton,
            ].filter(Boolean)),
            ui.spacer({}),
            ui.row({ key: "inf-bar-right", gap: 6, align: "center", wrap: true }, [
                statusPill,
                usageButton,
                settingsButton,
                dictateButton,
            ].filter(Boolean)),
        ];
    }

    // ------------------------------------------------------------ plugin contributions

    ctx.Disposing.Connect(() => {
        state.disposed = true;
        if (timer) {
            clearInterval(timer);
            timer = null;
        }
        if (updateTimer) {
            clearInterval(updateTimer);
            updateTimer = null;
        }
        try {
            if (typeof themeChangedOff === "function") themeChangedOff();
        } catch {
            // host subscription already gone
        }
        themeChangedOff = null;
        try {
            if (typeof lookChangedOff === "function") lookChangedOff();
        } catch {
            // host subscription already gone
        }
        lookChangedOff = null;
    });

    lookChangedOff = lookValue.Changed.Connect(() => {
        if (state.disposed) return;
        syncEditorsFromState();
        syncCustomTheme();
        changed.Fire();
    });

    ctx.AddSlot({
        id: "bar",
        at: "window.bottom",
        order: 10,
        render: (view) =>
            view.Memo("infinite-bottom-bar", version(), () => {
                const look = env.look;
                const g = glass.palette(ui, look, state);
                return ui.col({ key: "inf-bar", w: "full", color: ink(look) || "text-base" }, [
                    ui.divider({}),
                    ui.row(
                        {
                            key: "infinite-bar-row",
                            w: "full",
                            minH: 44,
                            px: 12,
                            py: 7,
                            gap: 8,
                            wrap: true,
                            align: "center",
                            fill: g.barBg,
                        },
                        barButtons(view),
                    ),
                ]);
            }),
    });

    ctx.AddSlot({
        id: "tokens",
        at: "session.header",
        order: 0,
        render: (view, props) =>
            view.Memo(
                "infinite-header-tokens",
                `${version()}:${props.compact ? 1 : 0}:${state.tokens ? state.tokens.allTime?.total : "x"}:${state.usage ? state.usage.totals?.tokens : "u"}:${state.usageFetchedAt}`,
                () => {
                    const look = env.look;
                    const g = glass.palette(ui, look, state);
                    const inkColor = ink(look);
                    const t = state.tokens;
                    const usage = state.usage && state.usage.ok === true && Array.isArray(state.usage.daily) ? state.usage : null;
                    const today = fmt.todayUsage(usage);
                    const todayTokens = today ? Number(today.tokens) : null;
                    const spendTokens = t && t.allTime && Number.isFinite(Number(t.allTime.total)) ? Number(t.allTime.total) : null;
                    const allExact = spendTokens === null ? "\u2014" : fmt.formatExact(spendTokens);
                    const todayExact = todayTokens === null || !Number.isFinite(todayTokens) ? "\u2014" : fmt.formatExact(todayTokens);
                    const todayRequests = today && Number.isFinite(Number(today.requests)) ? Number(today.requests) : null;
                    const todayTip = today
                        ? `Tokens today: ${todayExact} tokens \u00b7 ${fmt.formatExact(todayRequests || 0)} requests \u00b7 input ${fmt.formatExact(today.input)} \u00b7 output ${fmt.formatExact(today.output)} \u00b7 reasoning ${fmt.formatExact(today.reasoning)} \u00b7 cache read ${fmt.formatExact(today.cacheRead)} \u00b7 click for full usage`
                        : "Tokens today: loading local usage history \u00b7 click for full usage";
                    const spendTip = spendTokens === null
                        ? "Tokens spend: loading all-time counters from the sidecar \u00b7 click for full usage"
                        : `Tokens spend (all time): ${allExact} tokens${t.allTime ? ` \u00b7 input ${fmt.formatExact(t.allTime.input)} \u00b7 output ${fmt.formatExact(t.allTime.output)} \u00b7 reasoning ${fmt.formatExact(t.allTime.reasoning)} \u00b7 cache read ${fmt.formatExact(t.allTime.cacheRead)}` : ""} \u00b7 click for full usage`;
                    const orangeText = g.dark ? "#fdba74" : "#b45309";
                    const orangeFill = g.dark ? "#f59e0b24" : "#f59e0b1a";
                    const orangeBorder = g.dark ? "#f59e0b66" : "#f59e0b80";
                    const orangeDot = g.dark ? "#f59e0b" : "#d97706";
                    const greenText = g.dark ? "#6ee7b7" : "#047857";
                    const greenFill = g.dark ? "#10b98124" : "#10b9811a";
                    const greenBorder = g.dark ? "#10b98166" : "#10b98180";
                    const greenDot = g.dark ? "#34d399" : "#059669";

                    const usagePill = (key, dotColor, fill, border, textColor, text, help) =>
                        ui.row(
                            {
                                key,
                                role: "button",
                                label: help,
                                help,
                                h: 24,
                                px: 8,
                                gap: 6,
                                radius: 7,
                                align: "center",
                                fill: ui.hex(fill),
                                hover: ui.hex(g.dark ? "#ffffff12" : "#0000000d"),
                                border: ui.hex(border),
                                borderWidth: 1,
                                hoverTransition: 0.15,
                                pressScale: 0.97,
                                shrink: false,
                                onPress: () => actions.openUsage(),
                            },
                            [
                                ui.box({ key: `${key}-dot`, w: 8, h: 8, radius: 4, fill: ui.hex(dotColor), shrink: false }),
                                ui.text(text, {
                                    key: `${key}-text`,
                                    size: 11,
                                    weight: "semibold",
                                    color: ui.hex(textColor),
                                    tabular: true,
                                    noWrap: true,
                                }),
                            ],
                        );

                    const caption = props.compact
                        ? null
                        : ui.row({ key: "inf-usage-caption", gap: 5, align: "center", shrink: false }, [
                              ui.box({ key: "inf-usage-coin", w: 8, h: 8, radius: 4, fill: ui.hex(g.dark ? "#fbbf24" : "#d97706"), shrink: false }),
                              ui.text("Usage Tokens", {
                                  key: "inf-usage-caption-text",
                                  size: 11,
                                  weight: "medium",
                                  color: inkColor ? ui.hex(inkColor) : g.textBase,
                                  noWrap: true,
                              }),
                          ]);

                    const todayLabel = props.compact ? `${todayExact} Today` : `${todayExact} Tokens Today`;
                    const spendLabel = props.compact ? `${allExact} Spend` : `${allExact} Tokens Spend`;
                    const autoOn = !state.options || state.options.auto !== false;
                    const unlimited = ui.row(
                        {
                            key: "inf-usage-unlimited",
                            gap: 4,
                            align: "center",
                            shrink: false,
                            label: autoOn ? "Unlimited: auto-rotate is on" : "Unlimited: auto-rotate is off",
                            help: autoOn
                                ? "OpenCode Infinite: auto-rotates the exit IP through WARP (Psiphon fallback) when a free limit hits."
                                : "OpenCode Infinite: auto-rotate is currently off. Open Usage to check settings.",
                        },
                        [
                            ui.text("\u221e", { key: "inf-usage-inf", size: 13, weight: "medium", color: g.textWeak, noWrap: true }),
                            ui.text("unlimited", { key: "inf-usage-inf-text", size: 11, weight: "medium", color: g.textWeak, noWrap: true }),
                        ],
                    );

                    return ui.row(
                        { key: "infinite-tokens", gap: 6, align: "center", wrap: false, shrink: false },
                        [
                            caption,
                            usagePill("inf-usage-today", orangeDot, orangeFill, orangeBorder, orangeText, todayLabel, todayTip),
                            usagePill("inf-usage-spend", greenDot, greenFill, greenBorder, greenText, spendLabel, spendTip),
                            unlimited,
                        ].filter(Boolean),
                    );
                },
            ),
    });

    ctx.AddDialog({
        id: "settings",
        title: "Infinite settings",
        size: "x-large",
        render: (view) =>
            view.Memo("infinite-settings-dialog", version(), () => {
                let body;
                try {
                    body = settings.renderSettings(view, env);
                } catch (err) {
                    const detail = String(err && err.stack ? err.stack : err && err.message ? err.message : err);
                    body = ui.col({ key: "inf-settings-err", w: "full", gap: 8, pad: 16 }, [
                        ui.text("Settings render error:", { size: 13, weight: "medium", color: "status-danger" }),
                        ui.text(detail, { size: 12, mono: true, color: "text-base", selectable: true, wrap: true }),
                    ]);
                }
                return glass.wrapSurface(
                    ui,
                    "inf-settings-dialog-wrap",
                    env.look,
                    state,
                    glass.glassHeader(
                        ui,
                        "inf-settings-header",
                        "Infinite settings",
                        "Connection modes, auto-rotate, providers and personalization.",
                        env.look,
                        state,
                    ),
                    ui.col({ key: "inf-settings-dialog-body", w: "full", grow: 1, minH: 0 }, [body]),
                    { radius: 18 },
                );
            }),
    });

    ctx.AddDialog({
        id: "update",
        title: "Plugin update",
        size: "large",
        render: (view) =>
            view.Memo("infinite-update-dialog", version(), () => {
                let body;
                try {
                    body = settings.renderUpdate(view, env);
                } catch (err) {
                    const detail = String(err && err.stack ? err.stack : err && err.message ? err.message : err);
                    body = ui.col({ key: "inf-update-err", w: "full", gap: 8, pad: 16 }, [
                        ui.text("Update notes render error:", { size: 13, weight: "medium", color: "status-danger" }),
                        ui.text(detail, { size: 12, mono: true, color: "text-base", selectable: true, wrap: true }),
                    ]);
                }
                const upd = state.update || {};
                const target = (state.updateNotes && state.updateNotes.version) || upd.version || "";
                return glass.wrapSurface(
                    ui,
                    "inf-update-dialog-wrap",
                    env.look,
                    state,
                    glass.glassHeader(
                        ui,
                        "inf-update-header",
                        target ? "Update to v" + target : "Plugin update",
                        target
                            ? "You are on v" + updateMod.VERSION + ". Review what changes in v" + target + " before installing."
                            : "Review the release changes before installing.",
                        env.look,
                        state,
                    ),
                    ui.col({ key: "inf-update-dialog-body", w: "full", grow: 1, minH: 0 }, [body]),
                    { radius: 18 },
                );
            }),
    });

    ctx.AddPanel({
        id: "infinite",
        title: "Infinite",
        description: "Live route, exit IP, connection modes, usage and history.",
        icon: "globe",
        render: (view) => view.Memo("infinite-panel", version(), () => statusView.renderStatus(view, env, "panel")),
    });

    ctx.AddDialog({
        id: "status",
        title: "OpenCode Infinite",
        size: "x-large",
        render: (view) =>
            view.Memo("infinite-status-dialog", version(), () =>
                glass.wrapSurface(
                    ui,
                    "inf-status-dialog-wrap",
                    env.look,
                    state,
                    glass.glassHeader(
                        ui,
                        "inf-status-header",
                        "Status",
                        "What works on this computer, and the fix if something does not.",
                        env.look,
                        state,
                    ),
                    ui.col({ key: "inf-status-dialog-body", w: "full", grow: 1, minH: 0, scrollY: true, pad: 14 }, [
                        statusView.renderStatus(view, env, "dialog"),
                    ]),
                    { radius: 18 },
                ),
            ),
    });

    ctx.AddDialog({
        id: "tokens",
        title: "Infinite token usage",
        size: "x-large",
        render: (view) =>
            // No view.Memo here: the tooltip children must be rebuilt whenever the host re-renders
            // this surface for a tooltip dep, or hovered columns never deposit their card.
            glass.wrapSurface(
                ui,
                "inf-tokens-dialog-wrap",
                env.look,
                state,
                glass.glassHeader(
                    ui,
                    "inf-tokens-header",
                    "Usage",
                    "Tokens today, all-time spend, and API requests over the last 30 days from local session history.",
                    env.look,
                    state,
                ),
                ui.col({ key: "inf-tokens-dialog-body", w: "full", grow: 1, minH: 0, scrollY: true, pad: 14 }, [
                    statusView.renderTokens(view, env),
                ]),
                { radius: 18 },
            ),
    });

    ctx.AddComposerPill({
        id: "infinite",
        order: 40,
        show: () => {
            const look = env.look;
            const s = state.status;
            if (!s) {
                return {
                    label: "Infinite offline",
                    icon: "globe",
                    tone: "danger",
                    title: "OpenCode Infinite: sidecar offline",
                };
            }
            const sum = fmt.statusSummary(s, look);
            const busy = !!s.rotating || !!s.recovering;
            const cdMs = fmt.cooldownRemaining(s);
            const cdLabel = cdMs > 0 ? fmt.formatCountdown(cdMs) : "";
            const baseLabel = s.ip ? `${sum.text} \u00b7 ${s.ip}` : sum.text;
            const label = cdLabel ? `${baseLabel} \u00b7 cooldown ${cdLabel}` : baseLabel;
            return {
                label,
                icon: "globe",
                tone: sum.dot === "status-danger" ? "danger" : busy || sum.dot === "status-warning" || cdMs > 0 ? "warning" : "success",
                title: `OpenCode Infinite: ${sum.text}${cdLabel ? ` \u00b7 cooldown ${cdLabel}` : ""}`,
            };
        },
        renderMenu: (view) => {
            return view.Memo("infinite-pill-menu", version(), () => {
                const look = env.look;
                const s = state.status;
                const opt = state.options || {};
                const g = glass.palette(ui, look, state);
                const sum = fmt.statusSummary(s, look);
                const autoOn = opt.auto !== false;
                const close = () => ctx.GetService("Popover").Close();
                const act = (key, text, onPress, active, disabled) =>
                    glass.glassChip(ui, key, text, !!active, !!disabled, () => {
                        close();
                        onPress();
                    }, undefined, look, state, { minW: active ? 96 : undefined });
                const modes = fmt.MODES;
                const children = [
                    ui.row({ w: "full", gap: 8, align: "center" }, [
                        ui.box({ w: 8, h: 8, radius: 4, fill: sum.dot, shrink: false }),
                        ui.text(sum.text, { size: 13, weight: "semibold", color: ink(look) || g.textStrong, wrap: true, grow: 1 }),
                    ]),
                    s && s.ip
                        ? ui.text(`Exit IP ${s.ip}${s.proxy ? ` \u00b7 ${s.proxy}` : ""}`, { size: 12, color: g.textWeak, tabular: true, wrap: true })
                        : null,
                    s && s.message ? ui.text(s.message, { size: 12, color: g.textWeak, wrap: true }) : null,
                    s && fmt.cooldownRemaining(s) > 0
                        ? ui.text(`Cooldown ${fmt.cooldownLabel(s)} \u00b7 sisa ${fmt.formatCountdown(fmt.cooldownRemaining(s))}`, {
                              size: 12,
                              weight: "semibold",
                              color: g.textWeak,
                              tabular: true,
                              wrap: true,
                          })
                        : null,
                    ui.row({ w: "full", gap: 6, wrap: true, align: "center" }, [
                        act("inf-pill-newip", "Change IP", () => void actions.newIp(), true, state.busy || !!(s && s.rotating)),
                        act("inf-pill-status", "Status", () => actions.openStatus(), false),
                        act("inf-pill-usage", "Usage", () => actions.openUsage(), false),
                        act("inf-pill-settings", "Settings", () => actions.openSettingsTab(state.settingsTab || "basic"), false),
                        look.winDictation ? act("inf-pill-dictate", "Voice typing", () => void actions.dictate(), false) : null,
                    ].filter(Boolean)),
                    ui.row(
                        { w: "full", gap: 10, align: "center", px: 4, py: 2 },
                        [
                            ui.text("Auto-rotate", { size: 12, weight: "medium", color: g.textBase, grow: 1 }),
                            glass.glassSwitch(ui, "inf-pill-auto-switch", "Auto-rotate", autoOn, (on) => actions.saveOptions({ auto: on }), false, look, state),
                        ],
                    ),
                    ui.box({ w: "full", h: 1, fill: g.dividerSoft }),
                    ui.text("Connection mode", { size: 11, weight: "semibold", tracking: 0.6, color: g.textWeak }),
                    ui.col({ w: "full", gap: 1 }, modes.map(([id, label, help]) => {
                        const active = s && (s.mode || "NONE") === id;
                        return glass.glassSelectRow(
                            ui,
                            `inf-pill-mode-${id}`,
                            label,
                            help,
                            active,
                            () => {
                                if (state.busy && id !== "NONE") return;
                                close();
                                void actions.setMode(id);
                            },
                            look,
                            state,
                        );
                    })),
                ].filter(Boolean);
                return ui.col(
                    { key: "inf-pill-menu-body", w: "full", gap: 10, pad: 10, maxH: 420, minH: 0, shrink: true, scrollY: true },
                    children,
                );
            });
        },
    });

    ctx.AddTitlebarItem({
        id: "infinite-status",
        show: () => {
            const look = env.look;
            const s = state.status;
            const sum = fmt.statusSummary(s, look);
            const todayTokens = fmt.usageTodayTokens(state.usage);
            const todayPart = todayTokens === null ? "" : ` · ${fmt.formatExact(todayTokens)} tokens today`;
            return {
                label: sum.text,
                title: `OpenCode Infinite: ${sum.text}${todayPart}`,
                icon: "globe",
                busy: false,
                pressed: false,
            };
        },
        run: () => actions.openStatus(),
    });

    const openModeMenu = () => {
        void (async () => {
            const look = env.look;
            const picked = await Menu.OpenAsync({
                x: 180,
                y: 90,
                label: "Connection mode",
                items: fmt.MODES.map(([id, label, help]) => ({
                    id,
                    title: label,
                    detail: help,
                })),
            });
            if (picked) await actions.setMode(picked);
        })();
    };

    const commands = [
        {
            id: "status",
            title: "Infinite: status",
            description: "Open the OpenCode Infinite status dialog",
            group: "Infinite",
            slash: { name: "infinite-status" },
            run: () => actions.openStatus(),
        },
        {
            id: "new-ip",
            title: "Infinite: change exit IP now",
            description: "Rotate to a fresh exit IP using the current route",
            group: "Infinite",
            slash: { name: "infinite-new-ip" },
            run: () => actions.newIp(),
        },
        {
            id: "fix",
            title: "Infinite: fix connection",
            description: "Find a working route (auto-connect in Auto, rotate otherwise)",
            group: "Infinite",
            run: () => actions.fixConnection(),
        },
        {
            id: "stop",
            title: "Infinite: stop connection change",
            description: "Cancel the running rotation or switch",
            group: "Infinite",
            run: () => actions.stopRotation(),
        },
        {
            id: "settings",
            title: "Infinite: settings",
            description: "Open the Infinite settings dialog",
            group: "Infinite",
            slash: { name: "infinite-settings" },
            run: () => actions.openSettingsTab(state.settingsTab || "basic"),
        },
        {
            id: "mode",
            title: "Infinite: set connection mode",
            description: "Pick Auto, WARP, Psiphon or None",
            group: "Infinite",
            run: openModeMenu,
        },
        {
            id: "advanced-mode",
            title: "Infinite: toggle extra routes in bottom bar",
            description: "Show or hide WARP and Psiphon beside Auto and None in the bottom bar",
            group: "Infinite",
            run: () => actions.toggleLook({ showAllModes: !env.look.showAllModes }),
        },
        {
            id: "auto-rotate",
            title: "Infinite: toggle auto-rotate on free limit",
            description: "Turn automatic IP rotation on or off",
            group: "Infinite",
            run: () => {
                const autoOn = (state.options || {}).auto !== false;
                return actions.saveOptions({ auto: !autoOn });
            },
        },
        {
            id: "usage",
            title: "Infinite: Usage",
            description: "Open tokens today, all-time spend and usage history",
            group: "Infinite",
            slash: { name: "infinite-usage" },
            run: () => actions.openUsage(),
        },
        {
            id: "providers",
            title: "Infinite: providers",
            description: "Open DeepAI and OmniRoute provider settings",
            group: "Infinite",
            run: () => actions.openSettingsTab("providers"),
        },
        {
            id: "diagnostics",
            title: "Infinite: copy diagnostics",
            description: "Copy mode, options, route list and engine log to the clipboard",
            group: "Infinite",
            run: () => actions.copyDiagnostics(),
        },
        {
            id: "check-ip",
            title: "Infinite: check current exit IP",
            group: "Infinite",
            run: () => actions.checkIp(),
        },
        {
            id: "forget-exits",
            title: "Infinite: forget used exit IPs",
            description: "Allow previously spent exit IPs again",
            group: "Infinite",
            run: () => actions.clearBurned(),
        },
        {
            id: "force-unlock",
            title: "Infinite: force unlock rotation lock",
            description: "Clears a stuck rotation lock so new switches can proceed",
            group: "Infinite",
            run: () => actions.forceUnlock(),
        },
        {
            id: "auto-route",
            title: "Infinite: toggle auto route",
            description: "Switch automatic route failover on or off",
            group: "Infinite",
            run: () => actions.setAutoRoute(!(state.options && state.options.autoRoute)),
        },
        {
            id: "dictate",
            title: "Infinite: voice typing (Win+H)",
            description: "Trigger Windows voice typing",
            group: "Infinite",
            enabled: () => App.Platform === "windows",
            run: () => actions.dictate(),
        },
    ];
    for (const cmd of commands) ctx.AddCommand(cmd);

    // ------------------------------------------------------------ polling

    let polling = false;
    timer = setInterval(() => {
        if (state.disposed || polling) return;
        polling = true;
        void actions
            .load(false)
            .catch(() => {})
            .finally(() => {
                polling = false;
            });
    }, POLL_MS);

    // Hardened build: plugin self-update checks are disabled.

    loadQueue = loadQueue
        .catch(() => null)
        .then(async () => {
            if (state.disposed) return;
            const started = await api.status().catch(() => null);
            if (state.disposed) return;
            if (started && started.ok) {
                pollFailures = 0;
                state.sidecarInstanceId = typeof started.instanceId === "string" ? started.instanceId : "";
                state.sidecarOffline = false;
                state.status = started;
                state.options = started.options || {};
                state.hydrated = true;
                syncEditorsFromState();
                themeInfo();
                await Promise.all([
                    actions.loadTokens(),
                    actions.loadUsage(true),
                    actions.loadHistory(),
                    actions.providersLoad(),
                    actions.loadHostLook(),
                ]);
                if (state.disposed) return;
                syncEditorsFromState();
                syncCustomTheme();
                changed.Fire();
            } else {
                pollFailures += 1;
                changed.Fire();
            }
        });
    void loadQueue.catch(() => {});
});
