"""Build KaizerCap image assets from the supplied artwork.

Run once from the repo root:

    python tools/make_assets.py

Inputs (the artwork as delivered, in Downloads)
    Gemini_Generated_Image_jg3qt3jg3qt3jg3q.jpg    full lockup: emblem + wordmark
    Gemini_Generated_Image_jg3qt3jg3qt3jg3q1.jpg   emblem only

Outputs (assets/)
    logo.png           emblem, white removed, trimmed, 512px tall
    logo-256.png       emblem at 256px (window icon source)
    logo.ico           multi-size Windows icon 16..256
    wordmark.png       full lockup, white removed (light backgrounds)
    wordmark-dark.png  wordmark recoloured for the dark UI

The white background is removed with a flood fill from the borders rather than
a global threshold: highlights inside the mech and the white counters in the
letters stay opaque, which a naive `white -> alpha` pass would punch out.
"""

from __future__ import annotations

import os
from collections import deque

from PIL import Image

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
ASSETS = os.path.join(ROOT, "assets")
DOWNLOADS = os.path.join(os.path.expanduser("~"), "Downloads")

LOCKUP = os.path.join(DOWNLOADS, "Gemini_Generated_Image_jg3qt3jg3qt3jg3q.jpg")
EMBLEM = os.path.join(DOWNLOADS, "Gemini_Generated_Image_jg3qt3jg3qt3jg3q1.jpg")


def _is_paper(px: tuple[int, int, int, int], near: int = 236, spread: int = 16) -> bool:
    r, g, b, _ = px
    return r >= near and g >= near and b >= near and (max(r, g, b) - min(r, g, b)) <= spread


def key_white(im: Image.Image) -> Image.Image:
    """Flood-fill the connected paper background from every border pixel."""
    im = im.convert("RGBA")
    w, h = im.size
    px = im.load()
    seen = bytearray(w * h)
    q: deque[tuple[int, int]] = deque()

    def push(x: int, y: int) -> None:
        i = y * w + x
        if not seen[i] and _is_paper(px[x, y]):
            seen[i] = 1
            q.append((x, y))

    for x in range(w):
        push(x, 0)
        push(x, h - 1)
    for y in range(h):
        push(0, y)
        push(w - 1, y)

    while q:
        x, y = q.popleft()
        px[x, y] = (255, 255, 255, 0)
        if x:
            push(x - 1, y)
        if x + 1 < w:
            push(x + 1, y)
        if y:
            push(x, y - 1)
        if y + 1 < h:
            push(x, y + 1)

    # soften the rim so the cutout does not show a hard white fringe
    for y in range(h):
        for x in range(w):
            r, g, b, a = px[x, y]
            if a == 0 or not (r > 215 and g > 215 and b > 215):
                continue
            edge = False
            for dx, dy in ((1, 0), (-1, 0), (0, 1), (0, -1)):
                nx, ny = x + dx, y + dy
                if 0 <= nx < w and 0 <= ny < h and px[nx, ny][3] == 0:
                    edge = True
                    break
            if edge:
                px[x, y] = (r, g, b, 160)
    return im


def trim(im: Image.Image, pad: int = 6) -> Image.Image:
    box = im.getbbox()
    if not box:
        return im
    l, t, r, b = box
    l = max(0, l - pad)
    t = max(0, t - pad)
    r = min(im.width, r + pad)
    b = min(im.height, b + pad)
    return im.crop((l, t, r, b))


def fit(im: Image.Image, height: int) -> Image.Image:
    if im.height <= height:
        return im
    width = max(1, round(im.width * height / im.height))
    return im.resize((width, height), Image.LANCZOS)


def dark_variant(im: Image.Image) -> Image.Image:
    """Recolour the lockup for a dark background.

    The supplied wordmark is charcoal with a red outline - unreadable on
    #262d35. Dark strokes become warm off-white, the red outline becomes a
    brighter red, and the green/gunmetal emblem is left untouched.
    """
    out = im.copy()
    px = out.load()
    for y in range(out.height):
        for x in range(out.width):
            r, g, b, a = px[x, y]
            if a == 0:
                continue
            red_ink = r - (g + b) / 2 > 22 and r > 90
            if red_ink:
                px[x, y] = (235, 86, 74, a)
                continue
            lum = 0.299 * r + 0.587 * g + 0.114 * b
            if lum < 120 and (max(r, g, b) - min(r, g, b)) < 40:
                # charcoal stroke -> light stroke, keep a little shading
                v = int(214 + 41 * (lum / 120.0))
                px[x, y] = (v, v + 2, min(255, v + 6), a)
    return out


def main() -> int:
    os.makedirs(ASSETS, exist_ok=True)

    emblem = trim(key_white(Image.open(EMBLEM)))
    lockup = trim(key_white(Image.open(LOCKUP)))

    big = fit(emblem, 512)
    big.save(os.path.join(ASSETS, "logo.png"))
    fit(emblem, 256).save(os.path.join(ASSETS, "logo-256.png"))
    fit(emblem, 64).save(os.path.join(ASSETS, "logo-64.png"))

    # Windows wants a square icon; pad the emblem instead of stretching it.
    square = Image.new("RGBA", (256, 256), (0, 0, 0, 0))
    icon_src = fit(emblem, 256)
    square.paste(icon_src, ((256 - icon_src.width) // 2, (256 - icon_src.height) // 2), icon_src)
    square.save(
        os.path.join(ASSETS, "logo.ico"),
        sizes=[(256, 256), (128, 128), (64, 64), (48, 48), (32, 32), (24, 24), (16, 16)],
    )

    # wordmark: everything right of the emblem in the lockup
    split = int(emblem.width * 1.06) if lockup.width > emblem.width else int(lockup.width * 0.5)
    words = trim(lockup.crop((split, 0, lockup.width, lockup.height)))
    if words.width < 40:  # split guess failed - keep the whole lockup
        words = lockup
    fit(words, 300).save(os.path.join(ASSETS, "wordmark.png"))
    fit(dark_variant(words), 300).save(os.path.join(ASSETS, "wordmark-dark.png"))
    fit(lockup, 420).save(os.path.join(ASSETS, "lockup.png"))

    for name in ("logo.png", "logo-256.png", "logo-64.png", "logo.ico",
                 "wordmark.png", "wordmark-dark.png", "lockup.png"):
        path = os.path.join(ASSETS, name)
        with Image.open(path) as im:
            print(f"{name:20s} {im.size[0]:>4}x{im.size[1]:<4} {os.path.getsize(path):>7} bytes")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
