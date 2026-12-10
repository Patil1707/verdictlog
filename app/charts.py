"""Server-rendered SVG: equity curve and badge. No JavaScript needed."""
from __future__ import annotations

from html import escape


def equity_svg(points: list[tuple], width: int = 680, height: int = 220) -> str:
    """points: [(datetime, equity, benchmark_price|None), ...] starting at creation."""
    if len(points) < 2:
        return ""
    t0 = points[0][0]
    xs = [(p[0] - t0).total_seconds() for p in points]
    span = max(xs[-1], 1.0)
    eq0 = points[0][1]
    eq = [p[1] / eq0 - 1 for p in points]
    b0 = next((p[2] for p in points if p[2]), None)
    bench = [(p[2] / b0 - 1) if (b0 and p[2]) else None for p in points]

    values = eq + [b for b in bench if b is not None] + [0.0]
    lo, hi = min(values), max(values)
    if hi - lo < 0.01:
        hi, lo = hi + 0.005, lo - 0.005
    pad_l, pad_r, pad_t, pad_b = 56, 16, 16, 28

    def X(x):
        return pad_l + x / span * (width - pad_l - pad_r)

    def Y(v):
        return pad_t + (hi - v) / (hi - lo) * (height - pad_t - pad_b)

    def path(series):
        pts = [(X(x), Y(v)) for x, v in zip(xs, series) if v is not None]
        return " ".join(f"{'M' if i == 0 else 'L'}{x:.1f},{y:.1f}" for i, (x, y) in enumerate(pts))

    lines = [
        f'<svg viewBox="0 0 {width} {height}" role="img" aria-label="Net return versus benchmark" class="chart">',
        f'<line x1="{pad_l}" x2="{width - pad_r}" y1="{Y(0):.1f}" y2="{Y(0):.1f}" class="zero"/>',
        f'<text x="{pad_l - 8}" y="{Y(hi) + 4:.1f}" text-anchor="end" class="tick">{hi:+.1%}</text>',
        f'<text x="{pad_l - 8}" y="{Y(lo) + 4:.1f}" text-anchor="end" class="tick">{lo:+.1%}</text>',
        f'<text x="{pad_l - 8}" y="{Y(0) + 4:.1f}" text-anchor="end" class="tick">0%</text>',
        f'<text x="{pad_l}" y="{height - 8}" class="tick">{points[0][0]:%b %d}</text>',
        f'<text x="{width - pad_r}" y="{height - 8}" text-anchor="end" class="tick">{points[-1][0]:%b %d}</text>',
    ]
    if any(b is not None for b in bench):
        lines.append(f'<path d="{path(bench)}" class="bench"/>')
    lines.append(f'<path d="{path(eq)}" class="equity"/>')
    lines.append("</svg>")
    return "".join(lines)


def badge_svg(label: str, message: str, color: str) -> str:
    label, message = escape(label), escape(message)
    lw = int(len(label) * 6.6 + 14)
    mw = int(len(message) * 6.6 + 14)
    w = lw + mw
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="20" role="img" '
        f'aria-label="{label}: {message}">'
        f'<rect width="{lw}" height="20" rx="3" fill="#2b2f36"/>'
        f'<rect x="{lw}" width="{mw}" height="20" rx="3" fill="{color}"/>'
        f'<rect x="{lw}" width="4" height="20" fill="{color}"/>'
        f'<g fill="#fff" font-family="Verdana,DejaVu Sans,sans-serif" font-size="11">'
        f'<text x="{lw / 2}" y="14" text-anchor="middle">{label}</text>'
        f'<text x="{lw + mw / 2}" y="14" text-anchor="middle">{message}</text></g></svg>'
    )
