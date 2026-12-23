"""Generate the Signet logo files in frontend/public/ (run: python3 frontend/scripts/brand/build_svgs.py).

The wordmark and tagline are outlines of Manrope (SIL Open Font License 1.1) in outlines.json,
so no font is loaded at runtime. PNG icons: node frontend/scripts/brand/render-icons.mjs.
"""

import json
import math
from html import escape
from pathlib import Path

HERE = Path(__file__).resolve().parent
PUBLIC = HERE.parent.parent / "public"
OUT = json.loads((HERE / "outlines.json").read_text())

COLORS = {
    "light": {"wax": "#a8231c", "emboss": "#fde3dc", "text": "#1c1215", "muted": "#5c4b4e"},
    "dark": {"wax": "#e0483d", "emboss": "#fff1ed", "text": "#f6ecea", "muted": "#c9b5b1"},
}


def blob(cx=32.0, cy=32.0, r=28.0) -> str:
    pts = []
    n = 72
    for i in range(n):
        t = 2 * math.pi * i / n
        rr = r + 1.6 * math.sin(7 * t + 0.6) + 1.1 * math.sin(11 * t + 2.1) + 0.8 * math.sin(3 * t)
        pts.append(f"{cx + rr * math.cos(t):.2f},{cy + rr * math.sin(t):.2f}")
    return "M" + " L".join(pts) + " Z"


BLOB = blob()
RING = '<circle cx="32" cy="32" r="19.5" fill="none" stroke="{c}" stroke-width="2.6"/>'
S_PATH = "M39.35 22.55 H28.85 a4.73 4.73 0 0 0 0 9.45 h6.3 a4.73 4.73 0 0 1 0 9.45 H24.65"
S = '<path d="' + S_PATH + '" fill="none" stroke="{c}" stroke-width="4.4" stroke-linecap="round" stroke-linejoin="round"/>'


def mark(wax: str, emboss: str) -> str:
    return f'<path d="{BLOB}" fill="{wax}"/>' + RING.format(c=emboss) + S.format(c=emboss)


def svg(view: str, body: str, label: str) -> str:
    label = escape(label, quote=True)
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="{view}" role="img" aria-label="{label}">'
            f"<title>{label}</title>{body}</svg>\n")


def text_group(d: str, bb: dict, x: float, baseline: float, height: float, fill: str) -> tuple[str, float]:
    """Place an outline so that its full height (ascender to descender) is ``height``."""
    s = height / (bb["y2"] - bb["y1"])
    width = (bb["x2"] - bb["x1"]) * s
    tx = x - bb["x1"] * s
    return f'<g transform="translate({tx:.2f} {baseline:.2f}) scale({s:.4f})" fill="{fill}"><path d="{d}"/></g>', width


def write(name: str, content: str) -> None:
    (PUBLIC / name).write_text(content)
    print("wrote", name)


def main() -> None:
    PUBLIC.mkdir(parents=True, exist_ok=True)
    L, D = COLORS["light"], COLORS["dark"]

    write("logo.svg", svg("0 0 64 64", mark(L["wax"], L["emboss"]), "Signet"))
    write("logo-on-dark.svg", svg("0 0 64 64", mark(D["wax"], D["emboss"]), "Signet"))

    # One-colour version: the wax shape in currentColor with ring and S cut out.
    mono = ('<defs><mask id="m"><rect width="64" height="64" fill="#fff"/>' + RING.format(c="#000") + S.format(c="#000")
            + f'</mask></defs><path d="{BLOB}" fill="currentColor" mask="url(#m)"/>')
    write("logo-mono.svg", svg("0 0 64 64", mono, "Signet"))

    # Favicon follows the browser theme.
    fav = (f'<style>.w{{fill:{L["wax"]}}}.e{{stroke:{L["emboss"]}}}'
           f'@media (prefers-color-scheme: dark){{.w{{fill:{D["wax"]}}}.e{{stroke:{D["emboss"]}}}}}</style>'
           f'<path class="w" d="{BLOB}"/>'
           '<circle class="e" cx="32" cy="32" r="19.5" fill="none" stroke-width="2.6"/>'
           f'<path class="e" d="{S_PATH}" fill="none" stroke-width="4.4" stroke-linecap="round" stroke-linejoin="round"/>')
    write("favicon.svg", svg("0 0 64 64", fav, "Signet"))

    # Wordmark (mark + name) and lockup (mark + name + tagline), for light and dark backgrounds.
    for suffix, c in (("", L), ("-on-dark", D)):
        name, w = text_group(OUT["name"]["d"], OUT["name"]["bb"], 78, 41, 44, c["text"])
        write(f"logo-wordmark{suffix}.svg", svg(f"0 0 {78 + w + 2:.0f} 64", mark(c["wax"], c["emboss"]) + name, "Signet"))
        name2, w2 = text_group(OUT["name"]["d"], OUT["name"]["bb"], 78, 34, 38, c["text"])
        tag, w3 = text_group(OUT["tag"]["d"], OUT["tag"]["bb"], 79, 52, 10.5, c["muted"])
        width = 78 + max(w2, w3) + 2
        write(f"logo-lockup{suffix}.svg", svg(f"0 0 {width:.0f} 64", mark(c["wax"], c["emboss"]) + name2 + tag,
                                              "Signet – DMARC monitoring & enforcement"))

    manifest = {
        "name": "Signet – DMARC monitoring & enforcement",
        "short_name": "Signet",
        "start_url": "/",
        "display": "standalone",
        "background_color": "#ffffff",
        "theme_color": L["wax"],
        "icons": [
            {"src": "/favicon.svg", "type": "image/svg+xml", "sizes": "any"},
            {"src": "/icon-192.png", "type": "image/png", "sizes": "192x192"},
            {"src": "/icon-512.png", "type": "image/png", "sizes": "512x512"},
        ],
    }
    write("site.webmanifest", json.dumps(manifest, indent=2, ensure_ascii=False) + "\n")


if __name__ == "__main__":
    main()
