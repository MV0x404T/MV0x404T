"""Reusable high-craft neon canvas drawing primitives for CryptoTool Suite."""

import math
import tkinter as tk
from typing import Dict, List, Optional, Tuple

from gui.animator import quad_bezier
from gui.themes import ThemePalette, blend_hex


def rounded_rect_points(x1: float, y1: float, x2: float, y2: float, r: float = 10.0) -> List[float]:
    r = min(r, abs(x2 - x1) / 2.0, abs(y2 - y1) / 2.0)
    return [
        x1 + r, y1,
        x2 - r, y1,
        x2, y1,
        x2, y1 + r,
        x2, y2 - r,
        x2, y2,
        x2 - r, y2,
        x1 + r, y2,
        x1, y2,
        x1, y2 - r,
        x1, y1 + r,
        x1, y1,
    ]


def draw_rounded_card(
    canvas: tk.Canvas,
    x1: float,
    y1: float,
    x2: float,
    y2: float,
    fill: str,
    outline: str,
    radius: float = 12.0,
    width: float = 1.5,
    glow_color: Optional[str] = None,
) -> int:
    """Draw a rounded card with optional outer neon glow halo."""
    if glow_color:
        canvas.create_polygon(
            rounded_rect_points(x1 - 2, y1 - 2, x2 + 2, y2 + 2, radius + 2),
            smooth=True,
            fill="",
            outline=blend_hex(fill, glow_color, 0.35),
            width=3,
        )
    return canvas.create_polygon(
        rounded_rect_points(x1, y1, x2, y2, radius),
        smooth=True,
        fill=fill,
        outline=outline,
        width=width,
    )


def draw_pill_badge(
    canvas: tk.Canvas,
    cx: float,
    cy: float,
    text: str,
    bg: str,
    fg: str,
    outline: str,
    pad_x: float = 10,
    height: float = 22,
    font: Tuple[str, int, str] = ("Segoe UI", 8, "bold"),
) -> None:
    est_w = max(56, len(text) * 6.4 + pad_x * 2)
    x1, y1 = cx - est_w / 2, cy - height / 2
    x2, y2 = cx + est_w / 2, cy + height / 2
    draw_rounded_card(canvas, x1, y1, x2, y2, fill=bg, outline=outline, radius=height / 2, width=1.2)
    canvas.create_text(cx, cy, text=text, fill=fg, font=font)


def draw_glow_bezier(
    canvas: tk.Canvas,
    p0: Tuple[float, float],
    p1: Tuple[float, float],
    p2: Tuple[float, float],
    color: str,
    bg_color: str,
    pulse_phase: float = 0.0,
    width: float = 2.0,
    arrow_end: bool = True,
    with_pulse: bool = True,
    motion_blur: bool = True,
    steps: int = 24,
) -> None:
    """Draw a smooth quadratic Bezier curve with neon outer glow and traveling light pulse."""
    pts: List[float] = []
    for i in range(steps + 1):
        t = i / steps
        x, y = quad_bezier(p0, p1, p2, t)
        pts.extend([x, y])

    # Soft outer glow
    canvas.create_line(
        *pts,
        fill=blend_hex(bg_color, color, 0.30),
        width=width + 4.5,
        capstyle=tk.ROUND,
        smooth=True,
    )
    # Main luminous path
    canvas.create_line(
        *pts,
        fill=color,
        width=width,
        capstyle=tk.ROUND,
        arrow=tk.LAST if arrow_end else tk.NONE,
        arrowshape=(9, 11, 4),
        smooth=True,
    )

    if with_pulse:
        t_head = pulse_phase % 1.0
        if motion_blur:
            for k, alpha in ((0.06, 0.25), (0.03, 0.55)):
                tp = (t_head - k) % 1.0
                tx, ty = quad_bezier(p0, p1, p2, tp)
                r = 3.2
                canvas.create_oval(
                    tx - r, ty - r, tx + r, ty + r,
                    fill=blend_hex(bg_color, color, alpha),
                    outline="",
                )
        hx, hy = quad_bezier(p0, p1, p2, t_head)
        canvas.create_oval(
            hx - 5.5, hy - 5.5, hx + 5.5, hy + 5.5,
            fill=blend_hex(color, "#FFFFFF", 0.35),
            outline="",
        )
        canvas.create_oval(
            hx - 3.0, hy - 3.0, hx + 3.0, hy + 3.0,
            fill="#FFFFFF",
            outline="",
        )


def draw_bit_cell(
    canvas: tk.Canvas,
    cx: float,
    cy: float,
    w: float,
    h: float,
    value: str,
    theme: ThemePalette,
    accent: Optional[str] = None,
    highlighted: bool = False,
    dimmed: bool = False,
    sub_label: Optional[str] = None,
    cell_id: Optional[str] = None,
    hit_boxes: Optional[Dict[str, Tuple[float, float, float, float]]] = None,
) -> None:
    """Draw a glowing rounded bit/value cell with cursor proximity glow and hover pop."""
    hovered_id = getattr(canvas, "hovered_id", None)
    pinned_id = getattr(canvas, "pinned_id", None)
    active_ids = getattr(canvas, "active_origin_ids", set())
    mouse_pos = getattr(canvas, "mouse_pos", None)
    pulse = getattr(canvas, "pulse_phase", 0.0)

    is_hovered = cell_id is not None and cell_id in (hovered_id, pinned_id)
    is_origin = cell_id is not None and cell_id in active_ids

    # Proximity glow from cursor spotlight
    prox = 0.0
    if mouse_pos is not None:
        dist = math.hypot(cx - mouse_pos[0], cy - mouse_pos[1])
        if dist < 95.0:
            prox = (1.0 - dist / 95.0) ** 2

    pop = 3.5 if is_hovered else (2.0 if is_origin else prox * 1.8)
    dw = w + pop
    dh = h + pop
    x1, y1 = cx - dw / 2, cy - dh / 2
    x2, y2 = cx + dw / 2, cy + dh / 2
    col = accent or (theme.accent_purple if str(value) == "1" else theme.accent_cyan)

    if is_hovered or is_origin:
        col = theme.accent_amber if is_hovered else theme.accent_emerald

    if dimmed and not is_hovered:
        fill = theme.bg_card_alt
        outline = blend_hex(theme.border, theme.accent_cyan, prox * 0.45)
        fg = theme.text_muted
    elif highlighted or is_hovered or is_origin:
        fill = blend_hex(theme.bg_card, col, 0.40 if is_hovered else 0.34)
        outline = theme.hi_outline if is_hovered else col
        fg = theme.hi_fg
    else:
        fill = blend_hex(theme.bg_card, col, 0.14 + prox * 0.22)
        outline = blend_hex(col, theme.hi_outline, prox * 0.45)
        fg = theme.text_primary

    if highlighted or is_hovered or is_origin:
        halo_pad = 2.5 + (1.5 * math.sin(pulse * 6.0) if is_hovered else 0.0)
        canvas.create_polygon(
            rounded_rect_points(x1 - halo_pad, y1 - halo_pad, x2 + halo_pad, y2 + halo_pad, 6),
            smooth=True,
            fill="",
            outline=col,
            width=2.4 if is_hovered else 2.0,
        )

    canvas.create_polygon(
        rounded_rect_points(x1, y1, x2, y2, 5),
        smooth=True,
        fill=fill,
        outline=outline,
        width=1.8 if (highlighted or is_hovered) else 1.2,
    )
    font_sz = (10 if is_hovered else 9) if w >= 22 else (9 if is_hovered else 8)
    canvas.create_text(cx, cy, text=str(value), fill=fg, font=("Consolas", font_sz, "bold"))

    if sub_label:
        canvas.create_text(
            cx, y2 + 8, text=sub_label, fill=theme.text_muted, font=("Consolas", 7)
        )

    if cell_id is not None and hit_boxes is not None:
        hit_boxes[cell_id] = (cx - w / 2, cy - h / 2, cx + w / 2, cy + h / 2)


def draw_live_badge(
    canvas: tk.Canvas, x: float, y: float, text: str, theme: ThemePalette, pulse_phase: float
) -> None:
    """Draw the glowing 'LIVE ANIMATION RUNNING' pill from the UI design."""
    blink = 0.55 + 0.45 * math.sin(pulse_phase * 5.0)
    dot_col = blend_hex(theme.bg_card, theme.accent_emerald, blink)
    w = len(text) * 6.2 + 28
    draw_rounded_card(
        canvas, x, y, x + w, y + 20,
        fill=blend_hex(theme.bg_card, theme.accent_emerald, 0.12),
        outline=blend_hex(theme.border, theme.accent_emerald, 0.55),
        radius=10,
        width=1.0,
    )
    canvas.create_oval(x + 8, y + 7, x + 14, y + 13, fill=dot_col, outline="")
    canvas.create_text(
        x + 20, y + 10, anchor="w", text=text,
        fill=theme.accent_emerald, font=("Segoe UI", 7, "bold"),
    )
