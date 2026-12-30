// Opt-in Desktop wallpaper overlay. Registered on the window.overlay slot (pointer-transparent
// layer above window chrome) and painted with ui.image from the sidecar's /look/wallpaper-data.

function wallpaperSlot(ctx, ui, getImage) {
    ctx.AddSlot({
        id: "wallpaper",
        at: "window.overlay",
        render: (view, props) => {
            const image = getImage();
            if (!image) return ui.box({ key: "infinite-wallpaper-empty", w: 0, h: 0 }, []);
            const source = image.handle ? { image: image.handle } : { src: image.src };
            return ui.image({
                key: "infinite-wallpaper",
                ...source,
                w: props.width || "full",
                h: props.height || "full",
                fit: image.fit || "cover",
                opacity: image.opacity,
                preview: false,
            });
        },
    });
}

module.exports = { wallpaperSlot };
