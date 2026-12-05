#!/usr/bin/env python3
"""Generate shared Desktop, Windows (.ico), and Android PNG/adaptive icons from ButterBuster's SVG logo.

Uses Pillow with high-ratio supersampling directly from `assets/branding/butterbuster-logo.svg`
so no native Cairo/GTK runtime or bloated pre-rendered bitmap assets are required.
"""

from __future__ import annotations

import argparse
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Iterable

from PIL import Image, ImageDraw

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SVG = REPO_ROOT / "assets" / "branding" / "butterbuster-logo.svg"
DEFAULT_OUT = REPO_ROOT / "assets" / "branding"

DESKTOP_PNG_SIZES = (16, 24, 32, 48, 64, 128, 256, 512)
ICO_SIZES = ((16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (256, 256))

ANDROID_DENSITIES = {
    "mdpi": (48, 108),
    "hdpi": (72, 162),
    "xhdpi": (96, 216),
    "xxhdpi": (144, 324),
    "xxxhdpi": (192, 432),
}

_TOKEN_RE = re.compile(r"[MmLlHhVvCcQqZz]|-?\d+(?:\.\d+)?")
_BG_NAVY = "#0B1220"


def _sample_quad(p0: tuple[float, float], p1: tuple[float, float], p2: tuple[float, float], steps: int = 24) -> list[tuple[float, float]]:
    pts: list[tuple[float, float]] = []
    for i in range(1, steps + 1):
        t = i / steps
        mt = 1.0 - t
        x = mt * mt * p0[0] + 2 * mt * t * p1[0] + t * t * p2[0]
        y = mt * mt * p0[1] + 2 * mt * t * p1[1] + t * t * p2[1]
        pts.append((x, y))
    return pts


def _sample_cubic(
    p0: tuple[float, float],
    p1: tuple[float, float],
    p2: tuple[float, float],
    p3: tuple[float, float],
    steps: int = 32,
) -> list[tuple[float, float]]:
    pts: list[tuple[float, float]] = []
    for i in range(1, steps + 1):
        t = i / steps
        mt = 1.0 - t
        x = (mt**3) * p0[0] + 3 * (mt**2) * t * p1[0] + 3 * mt * (t**2) * p2[0] + (t**3) * p3[0]
        y = (mt**3) * p0[1] + 3 * (mt**2) * t * p1[1] + 3 * mt * (t**2) * p2[1] + (t**3) * p3[1]
        pts.append((x, y))
    return pts


def _parse_svg_path(d: str) -> list[tuple[float, float]]:
    tokens = _TOKEN_RE.findall(d)
    pts: list[tuple[float, float]] = []
    idx = 0
    cmd = ""
    cur = (0.0, 0.0)
    start = (0.0, 0.0)

    def next_float() -> float:
        nonlocal idx
        val = float(tokens[idx])
        idx += 1
        return val

    while idx < len(tokens):
        tok = tokens[idx]
        if tok.isalpha():
            cmd = tok
            idx += 1
            if cmd in ("Z", "z"):
                cur = start
                continue
        if cmd in ("M", "m"):
            x, y = next_float(), next_float()
            cur = (x, y) if cmd == "M" else (cur[0] + x, cur[1] + y)
            start = cur
            pts.append(cur)
            cmd = "L" if cmd == "M" else "l"
        elif cmd in ("L", "l"):
            x, y = next_float(), next_float()
            cur = (x, y) if cmd == "L" else (cur[0] + x, cur[1] + y)
            pts.append(cur)
        elif cmd in ("H", "h"):
            x = next_float()
            cur = (x, cur[1]) if cmd == "H" else (cur[0] + x, cur[1])
            pts.append(cur)
        elif cmd in ("V", "v"):
            y = next_float()
            cur = (cur[0], y) if cmd == "V" else (cur[0], cur[1] + y)
            pts.append(cur)
        elif cmd in ("Q", "q"):
            x1, y1, x2, y2 = next_float(), next_float(), next_float(), next_float()
            p1 = (x1, y1) if cmd == "Q" else (cur[0] + x1, cur[1] + y1)
            p2 = (x2, y2) if cmd == "Q" else (cur[0] + x2, cur[1] + y2)
            pts.extend(_sample_quad(cur, p1, p2))
            cur = p2
        elif cmd in ("C", "c"):
            x1, y1, x2, y2, x3, y3 = (
                next_float(),
                next_float(),
                next_float(),
                next_float(),
                next_float(),
                next_float(),
            )
            p1 = (x1, y1) if cmd == "C" else (cur[0] + x1, cur[1] + y1)
            p2 = (x2, y2) if cmd == "C" else (cur[0] + x2, cur[1] + y2)
            p3 = (x3, y3) if cmd == "C" else (cur[0] + x3, cur[1] + y3)
            pts.extend(_sample_cubic(cur, p1, p2, p3))
            cur = p3
        else:
            raise ValueError(f"Unsupported SVG path command: {cmd!r}")

    return pts


def _parse_polygon_points(raw: str) -> list[tuple[float, float]]:
    nums = [float(v) for v in re.findall(r"-?\d+(?:\.\d+)?", raw)]
    return [(nums[i], nums[i + 1]) for i in range(0, len(nums) - 1, 2)]


def _load_svg_shapes(svg_path: Path) -> tuple[float, float, list[dict]]:
    tree = ET.parse(svg_path)
    root = tree.getroot()
    vb = root.attrib.get("viewBox", "0 0 128 128").split()
    vb_w, vb_h = float(vb[2]), float(vb[3])

    shapes: list[dict] = []
    for elem in root:
        tag = elem.tag.split("}")[-1]
        if tag == "path" and "d" in elem.attrib:
            pts = _parse_svg_path(elem.attrib["d"])
        elif tag == "polygon" and "points" in elem.attrib:
            pts = _parse_polygon_points(elem.attrib["points"])
        else:
            continue

        shapes.append(
            {
                "pts": pts,
                "fill": elem.attrib.get("fill", "none"),
                "stroke": elem.attrib.get("stroke", "none"),
                "stroke_width": float(elem.attrib.get("stroke-width", "0")),
            }
        )
    return vb_w, vb_h, shapes


def _render_shapes(
    vb_w: float,
    vb_h: float,
    shapes: Iterable[dict],
    size: int,
    safe_scale: float = 1.0,
    bg_color: str | None = None,
) -> Image.Image:
    ss = 8 if size <= 64 else 4
    hi = size * ss
    scale = (hi / max(vb_w, vb_h)) * safe_scale
    offset_x = (hi - vb_w * scale) / 2.0
    offset_y = (hi - vb_h * scale) / 2.0

    canvas_bg = bg_color if bg_color is not None else (0, 0, 0, 0)
    img = Image.new("RGBA", (hi, hi), canvas_bg)
    draw = ImageDraw.Draw(img)

    for shape in shapes:
        mapped = [(x * scale + offset_x, y * scale + offset_y) for x, y in shape["pts"]]
        if len(mapped) < 3:
            continue
        if shape["fill"] and shape["fill"] != "none":
            draw.polygon(mapped, fill=shape["fill"])
        if shape["stroke"] and shape["stroke"] != "none" and shape["stroke_width"] > 0:
            stroke_px = max(1, round(shape["stroke_width"] * scale))
            draw.line(mapped + [mapped[0]], fill=shape["stroke"], width=stroke_px, joint="curve")
            # Close the seam at the starting vertex cleanly without a notch
            r = stroke_px / 2.0
            sx, sy = mapped[0]
            draw.ellipse((sx - r, sy - r, sx + r, sy + r), fill=shape["stroke"])

    return img.resize((size, size), Image.Resampling.LANCZOS)


def _save_png(img: Image.Image, dest: Path) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    # Strip auxiliary metadata and apply lossless zlib optimization
    clean = Image.new("RGBA", img.size)
    clean.paste(img)
    clean.save(dest, format="PNG", optimize=True, compress_level=9)


def export_all(svg_path: Path, out_dir: Path) -> list[Path]:
    if not svg_path.exists():
        raise FileNotFoundError(f"SVG source not found: {svg_path}")

    svg_bytes = svg_path.stat().st_size
    if svg_bytes >= 5120:
        raise ValueError(f"SVG exceeds 5 KB budget: {svg_bytes} bytes")

    vb_w, vb_h, shapes = _load_svg_shapes(svg_path)
    generated: list[Path] = []

    # 1. Desktop / shared square PNGs
    png_dir = out_dir / "png"
    for size in DESKTOP_PNG_SIZES:
        dest = png_dir / f"butterbuster-{size}.png"
        _save_png(_render_shapes(vb_w, vb_h, shapes, size), dest)
        generated.append(dest)

    # 2. Stripped multi-resolution Windows ICO (256px stored as PNG, smaller sizes as compact DIB)
    ico_path = out_dir / "butterbuster.ico"
    ico_frames = [_render_shapes(vb_w, vb_h, shapes, w) for (w, _) in ICO_SIZES]
    ico_frames[-1].save(
        ico_path,
        format="ICO",
        sizes=list(ICO_SIZES),
        append_images=ico_frames[:-1],
    )
    generated.append(ico_path)

    # 3. Android legacy & adaptive icon layers
    android_dir = out_dir / "android"
    for density, (legacy_px, adaptive_px) in ANDROID_DENSITIES.items():
        bucket = android_dir / f"mipmap-{density}"

        legacy_dest = bucket / "ic_launcher.png"
        _save_png(_render_shapes(vb_w, vb_h, shapes, legacy_px), legacy_dest)
        generated.append(legacy_dest)

        # Adaptive foreground uses ~66% safe-zone scaling on a transparent 108dp canvas
        fg_dest = bucket / "ic_launcher_foreground.png"
        _save_png(_render_shapes(vb_w, vb_h, shapes, adaptive_px, safe_scale=0.66), fg_dest)
        generated.append(fg_dest)

        # Adaptive background is solid Deep Navy (#0B1220) matching DESIGN_TOKENS.md
        bg_dest = bucket / "ic_launcher_background.png"
        _save_png(Image.new("RGBA", (adaptive_px, adaptive_px), _BG_NAVY), bg_dest)
        generated.append(bg_dest)

    return generated


def main() -> int:
    parser = argparse.ArgumentParser(description="Export ButterBuster shared icons from SVG.")
    parser.add_argument("--svg", type=Path, default=DEFAULT_SVG, help="Source SVG path")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT, help="Output branding directory")
    args = parser.parse_args()

    files = export_all(args.svg.resolve(), args.out.resolve())
    total_bytes = sum(p.stat().st_size for p in files)
    print(f"Source SVG: {args.svg} ({args.svg.stat().st_size} bytes)")
    print(f"Generated {len(files)} assets (total {total_bytes:,} bytes):")
    for p in files:
        print(f"  - {p.relative_to(REPO_ROOT)} ({p.stat().st_size:,} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
