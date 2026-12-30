import { describe, expect, test } from "bun:test";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const look = require("../gui/look.js");

describe("wallpaperNeedsLoad", () => {
    test("needs a fetch when nothing is loaded yet", () => {
        expect(look.wallpaperNeedsLoad({ bgPath: "C:\\img\\fondo.jpg", wallOpacity: 40, wallImagePath: "" })).toBe(true);
        expect(look.wallpaperNeedsLoad({ bgPath: "C:\\img\\fondo.jpg", wallOpacity: 40, wallImagePath: null })).toBe(true);
    });

    test("does not refetch when the cached image matches the saved path", () => {
        expect(
            look.wallpaperNeedsLoad({ bgPath: "C:\\img\\fondo.jpg", wallOpacity: 40, wallImagePath: "C:\\img\\fondo.jpg" }),
        ).toBe(false);
    });

    test("refetches when the saved path changed under the cached image", () => {
        expect(
            look.wallpaperNeedsLoad({ bgPath: "C:\\img\\nuevo.jpg", wallOpacity: 40, wallImagePath: "C:\\img\\fondo.jpg" }),
        ).toBe(true);
    });

    test("no fetch when the wallpaper is off or has no path", () => {
        expect(look.wallpaperNeedsLoad({ bgPath: "C:\\img\\fondo.jpg", wallOpacity: 0, wallImagePath: "" })).toBe(false);
        expect(look.wallpaperNeedsLoad({ bgPath: "", wallOpacity: 40, wallImagePath: "" })).toBe(false);
        expect(look.wallpaperNeedsLoad({})).toBe(false);
        expect(look.wallpaperNeedsLoad()).toBe(false);
    });
});

describe("normalizeBgPath (drive-absolute accepted on any OS)", () => {
    test("keeps Windows drive paths and the current wallpaper", () => {
        expect(look.normalizeBgPath("C:\\Users\\Jeko\\Documents\\Personal\\Fondo.jpg")).toBe(
            "C:\\Users\\Jeko\\Documents\\Personal\\Fondo.jpg",
        );
        expect(look.normalizeBgPath("C:/img/fondo.png")).toBe("C:/img/fondo.png");
    });

    test("drops relative or non-image paths instead of failing the whole look", () => {
        expect(look.normalizeBgPath("img/fondo.jpg")).toBe("");
        expect(look.normalizeBgPath("C:\\img\\fondo.txt")).toBe("");
        expect(look.normalizeBgPath("")).toBe("");
    });
});
