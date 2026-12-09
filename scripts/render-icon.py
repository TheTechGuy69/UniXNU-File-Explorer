#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Author: TheTechGuy69
"""Render the launcher icon (art/icon/*.svg) into fallback mipmap PNGs and a preview sheet.
Needs rsvg-convert. Usage: render-icon.py [--preview OUT.png]"""
import argparse
import re
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ART = ROOT / "art" / "icon"
RES = ROOT / "app" / "app" / "src" / "main" / "res"
DENSITIES = {"mdpi": 48, "hdpi": 72, "xhdpi": 96, "xxhdpi": 144, "xxxhdpi": 192}


def inner(svg_text: str) -> str:
    return re.sub(r"(?s)^.*?<svg[^>]*>|</svg>\s*$", "", svg_text)


FG = inner((ART / "foreground.svg").read_text())
BG = inner((ART / "background.svg").read_text())
PATH_D = re.search(r'\sd="([^"]+)"', FG).group(1)
FG_TRANSFORM = re.search(r'<g transform="([^"]+)"', FG).group(1)


def icon_group(x: float, y: float, size: float, mask: str, themed: bool = False, uid: str = "a") -> str:
    """One icon: the 72x72 visible area of the 108 canvas, masked, placed at (x, y)."""
    s = size / 72.0
    clip = (
        f'<circle cx="54" cy="54" r="{33 if mask == "circle66" else 36}"/>' if mask.startswith("circle")
        else f'<rect x="18" y="18" width="72" height="72" rx="16"/>'
    )
    if themed:
        body = (f'<rect width="108" height="108" fill="#DCE8E6"/>'
                f'<path fill="#0E4D47" fill-rule="evenodd" transform="{FG_TRANSFORM}" d="{PATH_D}"/>')
    else:
        body = (BG + FG).replace('id="g"', f'id="g{uid}"').replace("url(#g)", f"url(#g{uid})") \
                        .replace('id="b"', f'id="b{uid}"').replace("url(#b)", f"url(#b{uid})")
    return (f'<g transform="translate({x},{y}) scale({s}) translate(-18,-18)">'
            f'<clipPath id="c{uid}">{clip}</clipPath><g clip-path="url(#c{uid})">{body}</g></g>')


def render(svg: str, out: Path, w: int, h: int) -> None:
    with tempfile.NamedTemporaryFile("w", suffix=".svg", delete=False) as f:
        f.write(svg)
    out.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(["rsvg-convert", "-w", str(w), "-h", str(h), "-o", str(out), f.name], check=True)
    Path(f.name).unlink()


def svg_doc(w: float, h: float, body: str, bg: str = "") -> str:
    fill = f'<rect width="{w}" height="{h}" fill="{bg}"/>' if bg else ""
    return f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="{w}" height="{h}">{fill}{body}</svg>'


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--preview", type=Path)
    a = ap.parse_args()
    for dens, px in DENSITIES.items():
        render(svg_doc(72, 72, icon_group(0, 0, 72, "square")), RES / f"mipmap-{dens}" / "ic_launcher.png", px, px)
        render(svg_doc(72, 72, icon_group(0, 0, 72, "circle")), RES / f"mipmap-{dens}" / "ic_launcher_round.png", px, px)
    if a.preview:
        groups = (icon_group(24, 24, 200, "circle", uid="p1")
                  + icon_group(248, 24, 200, "square", uid="p2")
                  + icon_group(472, 24, 200, "circle", themed=True, uid="p3")
                  + icon_group(720, 88, 48, "circle", uid="p4")
                  + icon_group(784, 96, 32, "square", uid="p5")
                  + icon_group(720, 160, 48, "circle66", uid="p6"))
        render(svg_doc(840, 248, groups, "#F3F5F8"), a.preview, 1680, 496)


if __name__ == "__main__":
    main()
