"""Contrast check for the design tokens (WCAG 2.x), both themes, and a scan for stray colour values.

    python frontend/tools/check_contrast.py

Reads frontend/css/tokens.css (no other input), prints a table of every text/background pair the screens use, and exits 1 if
any text pair is below 4.5:1 or any UI pair (icons, control borders, focus ring, progress) is below 3:1. Then it searches the
CSS, JS and HTML files for colour literals outside tokens.css and fails if it finds one.
Reference frontend from Team 2 for Team 3.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

FRONT = Path(__file__).resolve().parents[1]
TOKENS = FRONT / "css" / "tokens.css"


def parse_blocks(css: str) -> dict[str, dict[str, str]]:
    css = re.sub(r"/\*.*?\*/", "", css, flags=re.S)  # the commented-out alternative palette is not active
    out: dict[str, dict[str, str]] = {}
    for selector, body in re.findall(r"([^{}]+)\{([^{}]*)\}", css):
        name = "dark" if "dark" in selector else "light"
        out.setdefault(name, {}).update({k: v.strip() for k, v in re.findall(r"--([\w-]+)\s*:\s*([^;]+);", body)})
    return out


def rgba(value: str) -> tuple[float, float, float, float]:
    value = value.strip()
    if value.startswith("#"):
        h = value[1:]
        return (int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16), 1.0)
    m = re.match(r"rgba?\(([^)]*)\)", value)
    if not m:
        raise ValueError(f"not a colour: {value}")
    p = [x.strip() for x in m.group(1).split(",")]
    return (float(p[0]), float(p[1]), float(p[2]), float(p[3]) if len(p) > 3 else 1.0)


def over(fg: str, bg: tuple[float, float, float]) -> tuple[float, float, float]:
    r, g, b, a = rgba(fg)
    return (r * a + bg[0] * (1 - a), g * a + bg[1] * (1 - a), b * a + bg[2] * (1 - a))


def lum(c: tuple[float, float, float]) -> float:
    def f(v: float) -> float:
        v /= 255
        return v / 12.92 if v <= 0.03928 else ((v + 0.055) / 1.055) ** 2.4

    return 0.2126 * f(c[0]) + 0.7152 * f(c[1]) + 0.0722 * f(c[2])


def ratio(a: tuple[float, float, float], b: tuple[float, float, float]) -> float:
    la, lb = lum(a), lum(b)
    hi, lo = max(la, lb), min(la, lb)
    return (hi + 0.05) / (lo + 0.05)


def pairs(t: dict[str, str]) -> list[tuple[str, str, str, float]]:
    """(foreground token, background label, kind, minimum). Backgrounds are resolved below."""
    rows: list[tuple[str, str, str, float]] = []
    for fg in ("text", "text-2", "text-3"):
        for bg in ("page", "surface", "sidebar", "raised", "hover", "accent-tint"):
            if fg == "text-3" and bg == "accent-tint":
                continue  # a selected row shows its small text in text-2 (components.css), so this pair is not used
            rows.append((fg, bg, "text", 4.5))
    for bg in ("page", "surface", "raised", "accent-tint"):
        rows.append(("accent", bg, "text", 4.5))
    rows += [("on-accent", "accent", "text", 4.5), ("on-accent", "accent-hover", "text", 4.5)]
    for fg in ("risk-high", "risk-medium-text", "risk-low-text", "danger-text"):
        for bg in ("page", "surface", "raised"):
            rows.append((fg, bg, "text", 4.5))
    rows += [("danger-text", "danger-tint", "text", 4.5), ("notice-text", "notice-bg", "text", 4.5), ("notice-icon", "notice-bg", "ui", 3.0)]
    for fg in ("risk-medium-dot", "risk-low-dot", "risk-high", "accent", "danger", "text-3"):
        rows.append((fg, "surface", "ui", 3.0))
    rows += [("input-border", "input-bg", "ui", 3.0), ("focus", "surface", "ui", 3.0), ("focus", "page", "ui", 3.0),
             ("progress-approved", "progress-open", "ui", 3.0), ("progress-rejected", "progress-open", "ui", 3.0), ("accent", "accent-tint", "ui", 3.0)]
    return rows


def resolve(t: dict[str, str], name: str, base: tuple[float, float, float]) -> tuple[float, float, float]:
    return over(t[name], base)


def run_contrast() -> int:
    themes = parse_blocks(TOKENS.read_text(encoding="utf-8"))
    light = {**themes["light"]}
    dark = {**themes["light"], **themes["dark"]}
    failures = 0
    for label, t in (("LIGHT  (Ledger Paper)", light), ("DARK   (Ledger Ink)", dark)):
        print(f"\n{label}\n{'foreground':<20}{'background':<14}{'kind':<6}{'ratio':>7}  min   result")
        base = resolve(t, "page", (255, 255, 255))
        for fg, bgname, kind, minimum in pairs(t):
            surface = resolve(t, "surface", base)
            bg = resolve(t, bgname, surface if bgname in ("accent-tint", "danger-tint") else base)
            if bgname == "notice-bg":
                bg = resolve(t, bgname, base)
            fgc = over(t[fg], bg)
            r = ratio(fgc, bg)
            ok = r >= minimum
            failures += 0 if ok else 1
            print(f"{fg:<20}{bgname:<14}{kind:<6}{r:>7.2f}  {minimum:<4}  {'ok' if ok else 'FAIL'}")
    print(f"\ncontrast failures: {failures}")
    return failures


COLOUR = re.compile(r"#[0-9a-fA-F]{3,8}\b|\brgba?\(|\bhsla?\(")


def run_literals() -> int:
    found = 0
    skip_dirs = {"assets", "design", "tools", "tests", "__pycache__"}
    for path in sorted(FRONT.rglob("*")):
        if path.suffix not in {".css", ".js", ".html"} or path == TOKENS or set(path.relative_to(FRONT).parts[:-1]) & skip_dirs:
            continue
        text = re.sub(r"/\*.*?\*/", "", path.read_text(encoding="utf-8"), flags=re.S)
        for n, line in enumerate(text.splitlines(), 1):
            if COLOUR.search(line):
                found += 1
                print(f"colour literal outside tokens.css: {path.relative_to(FRONT)}:{n}: {line.strip()[:100]}")
    print(f"colour literals outside tokens.css: {found}")
    return found


if __name__ == "__main__":
    bad = run_contrast() + run_literals()
    sys.exit(1 if bad else 0)
