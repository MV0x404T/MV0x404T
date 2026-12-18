"""Interactive Animated Canvas Visualizer for DES, SHA-1, RSA, RC4, and ChaCha20."""

import math
import random
import tkinter as tk
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from algorithms import AlgorithmStep, bits_to_hex
from gui.animator import ease_in_out_sine, ease_out_cubic, quad_bezier
from gui.canvas_primitives import (
    draw_bit_cell,
    draw_glow_bezier,
    draw_live_badge,
    draw_pill_badge,
    draw_rounded_card,
)
from gui.themes import ThemePalette, blend_hex
from gui.visualizer_stream_asym import (
    render_chacha20_step,
    render_rc4_step,
    render_rsa_step,
)


class CryptoVisualizerCanvas(tk.Canvas):
    """High-DPI neon interactive canvas with hover provenance and 60fps animation."""

    def __init__(self, master: tk.Misc, theme: ThemePalette, **kwargs) -> None:
        super().__init__(master, highlightthickness=0, bd=0, bg=theme.bg_root, **kwargs)
        self.theme: ThemePalette = theme
        self.current_step: Optional[AlgorithmStep] = None
        self.substep_index: int = 0
        self.step_progress: float = 1.0
        self.pulse_phase: float = 0.0
        self.motion_blur: bool = True

        self.hit_boxes: Dict[str, Tuple[float, float, float, float]] = {}
        self.hovered_id: Optional[str] = None
        self.pinned_id: Optional[str] = None
        self.active_origin_ids: Set[str] = set()
        self.mouse_pos: Optional[Tuple[float, float]] = None
        self.selected_sbox: Optional[int] = None  # None = auto/default, 0..7 = pinned S1..S8
        self.on_click_sound: Optional[Callable[[], None]] = None

        self.ripple_radius: float = 0.0
        self.ripple_active: bool = False
        self.ripple_color: str = theme.accent_cyan
        self.ripple_origin: Tuple[float, float] = (0.0, 0.0)

        self.click_effects: List[Dict[str, Any]] = []
        self.scanline_wipe: Optional[float] = None

        self.bind("<Motion>", self._on_mouse_move)
        self.bind("<Leave>", self._on_mouse_leave)
        self.bind("<Button-1>", self._on_mouse_click)
        self.bind("<Configure>", lambda _e: self.redraw())

    def set_theme(self, theme: ThemePalette, with_ripple: bool = False) -> None:
        self.theme = theme
        self.configure(bg=theme.bg_root)
        if with_ripple:
            self.ripple_active = True
            self.ripple_radius = 10.0
            self.ripple_color = theme.accent_cyan
            self.ripple_origin = (max(100.0, self.winfo_width() * 0.72), 24.0)
        self.redraw()

    def set_step(self, step: Optional[AlgorithmStep], substep: int = 0) -> None:
        self.current_step = step
        self.substep_index = substep
        self.hovered_id = None
        self.pinned_id = None
        self.active_origin_ids = set()
        self.redraw()

    def set_substep(self, substep: int) -> None:
        self.substep_index = substep
        self.redraw()

    def set_selected_sbox(self, sbox_idx: Optional[int]) -> None:
        self.selected_sbox = sbox_idx
        self.redraw()

    def trigger_alg_switch_wipe(self) -> None:
        """Play a cyber scanline laser wipe across the canvas when switching algorithms."""
        self.scanline_wipe = 0.0
        self.pinned_id = None
        self.hovered_id = None
        self.redraw()

    def update_animation(self, progress: float, pulse: float, motion_blur: bool) -> None:
        self.step_progress = progress
        self.pulse_phase = pulse
        self.motion_blur = motion_blur
        if self.ripple_active:
            self.ripple_radius += 42.0
            if self.ripple_radius > max(self.winfo_width(), self.winfo_height()) * 1.45:
                self.ripple_active = False
        if self.scanline_wipe is not None:
            self.scanline_wipe += 0.07
            if self.scanline_wipe >= 1.0:
                self.scanline_wipe = None
        if self.click_effects:
            alive: List[Dict[str, Any]] = []
            for fx in self.click_effects:
                fx["t"] += 0.08
                if fx["t"] < 1.0:
                    alive.append(fx)
            self.click_effects = alive
        self.redraw()

    def _on_mouse_move(self, event: tk.Event) -> None:
        self.mouse_pos = (float(event.x), float(event.y))
        found: Optional[str] = None
        for cid, (x1, y1, x2, y2) in reversed(list(self.hit_boxes.items())):
            if x1 <= event.x <= x2 and y1 <= event.y <= y2:
                found = cid
                break
        if found != self.hovered_id:
            self.hovered_id = found
            self._sync_active_origins()
            self.redraw()

    def _on_mouse_leave(self, _event: tk.Event) -> None:
        self.mouse_pos = None
        if self.hovered_id is not None:
            self.hovered_id = None
        self._sync_active_origins()
        self.redraw()

    def _on_mouse_click(self, event: tk.Event) -> None:
        # Spawn neon shockwave + 8 radiating spark particles at click position
        sparks = []
        for k in range(8):
            ang = (2 * math.pi * k) / 8.0 + random.uniform(-0.2, 0.2)
            sparks.append((math.cos(ang), math.sin(ang), random.uniform(22.0, 44.0)))
        self.click_effects.append({
            "x": float(event.x),
            "y": float(event.y),
            "t": 0.0,
            "color": self.theme.accent_cyan if self.hovered_id is None else self.theme.accent_amber,
            "sparks": sparks,
        })
        if self.hovered_id is not None:
            self.pinned_id = None if self.pinned_id == self.hovered_id else self.hovered_id
        else:
            self.pinned_id = None
        self._sync_active_origins()
        if self.on_click_sound:
            self.on_click_sound()
        self.redraw()

    def _sync_active_origins(self) -> None:
        target = self.hovered_id or self.pinned_id
        if target and self.current_step:
            self.active_origin_ids = set(self.current_step.bit_origins.get(target, []))
        else:
            self.active_origin_ids = set()

    def redraw(self) -> None:
        self.delete("all")
        self.hit_boxes.clear()
        w = max(480, self.winfo_width())
        h = max(360, self.winfo_height())
        if self.current_step is None:
            self._draw_empty_state(w, h)
            return

        self._sync_active_origins()
        vt = self.current_step.visual_type
        if vt.startswith("des_"):
            self._render_des(w, h, self.current_step)
        elif vt.startswith("sha1_"):
            self._render_sha1(w, h, self.current_step)
        elif vt.startswith("rsa_"):
            render_rsa_step(
                self, w, h, self.current_step, self.substep_index,
                self.step_progress, self.pulse_phase, self.theme, self.motion_blur, self.hit_boxes,
            )
        elif vt.startswith("rc4_"):
            render_rc4_step(
                self, w, h, self.current_step, self.substep_index,
                self.step_progress, self.pulse_phase, self.theme, self.motion_blur, self.hit_boxes,
            )
        elif vt.startswith("cc20_"):
            render_chacha20_step(
                self, w, h, self.current_step, self.substep_index,
                self.step_progress, self.pulse_phase, self.theme, self.motion_blur, self.hit_boxes,
            )

        # Smooth slide-in transition for step content across all 5 algorithms
        if self.step_progress < 1.0:
            slide_dx = (1.0 - ease_out_cubic(self.step_progress)) * 24.0
            if slide_dx > 0.4:
                self.move("all", slide_dx, 0)
                for k_id, (bx1, by1, bx2, by2) in self.hit_boxes.items():
                    self.hit_boxes[k_id] = (bx1 + slide_dx, by1, bx2 + slide_dx, by2)

        self._draw_cursor_spotlight()
        self._draw_hover_provenance(w, h)
        self._draw_click_effects()
        self._draw_scanline_wipe(w, h)
        if self.ripple_active:
            self.create_oval(
                self.ripple_origin[0] - self.ripple_radius,
                self.ripple_origin[1] - self.ripple_radius,
                self.ripple_origin[0] + self.ripple_radius,
                self.ripple_origin[1] + self.ripple_radius,
                outline=self.ripple_color,
                width=4,
            )

    def _draw_cursor_spotlight(self) -> None:
        if self.mouse_pos is None:
            return
        mx, my = self.mouse_pos
        for r, alpha in ((58, 0.10), (32, 0.18)):
            col = blend_hex(self.theme.bg_panel, self.theme.accent_cyan, alpha)
            self.create_oval(mx - r, my - r, mx + r, my + r, outline=col, width=1.2)

    def _draw_click_effects(self) -> None:
        for fx in self.click_effects:
            t = fx["t"]
            col = blend_hex(fx["color"], self.theme.bg_panel, t)
            r = 8.0 + t * 52.0
            self.create_oval(
                fx["x"] - r, fx["y"] - r, fx["x"] + r, fx["y"] + r,
                outline=col, width=max(1.0, 3.0 * (1.0 - t)),
            )
            for dx, dy, dist in fx["sparks"]:
                px = fx["x"] + dx * dist * t
                py = fx["y"] + dy * dist * t
                sr = max(1.0, 3.0 * (1.0 - t))
                self.create_oval(px - sr, py - sr, px + sr, py + sr, fill=col, outline="")

    def _draw_scanline_wipe(self, w: float, h: float) -> None:
        if self.scanline_wipe is None:
            return
        y = self.scanline_wipe * h
        glow = blend_hex(self.theme.bg_panel, self.theme.accent_cyan, 0.40)
        self.create_line(14, y - 6, w - 14, y - 6, fill=glow, width=6)
        self.create_line(14, y, w - 14, y, fill=self.theme.accent_cyan, width=2.4)
        self.create_line(14, y + 3, w - 14, y + 3, fill="#FFFFFF", width=1.0)

    def _draw_empty_state(self, w: float, h: float) -> None:
        draw_rounded_card(self, 20, 20, w - 20, h - 20, self.theme.bg_panel, self.theme.border, 14)
        self.create_text(
            w / 2, h / 2, text="Select an algorithm and click Start (Step-by-Step)",
            fill=self.theme.text_secondary, font=("Segoe UI", 12, "bold"),
        )

    def _draw_hover_provenance(self, w: float, h: float) -> None:
        target_id = self.hovered_id or self.pinned_id
        if not target_id or not self.current_step:
            return
        origins = self.current_step.bit_origins.get(target_id, [])
        dst_box = self.hit_boxes.get(target_id)
        if not dst_box:
            return
        dx = (dst_box[0] + dst_box[2]) / 2
        dy = (dst_box[1] + dst_box[3]) / 2
        for idx, src_id in enumerate(origins):
            src_box = self.hit_boxes.get(src_id)
            if src_box:
                sx = (src_box[0] + src_box[2]) / 2
                sy = (src_box[1] + src_box[3]) / 2
                mid = ((sx + dx) / 2, min(sy, dy) - 36)
                draw_glow_bezier(
                    self, (sx, sy), mid, (dx, dy),
                    self.theme.accent_amber, self.theme.bg_panel,
                    self.pulse_phase * 1.4 + idx * 0.12, width=2.5, motion_blur=self.motion_blur,
                )
        pin_tag = " [PINNED]" if target_id == self.pinned_id and self.hovered_id != target_id else ""
        src_desc = ", ".join(origins[:3]) + ("..." if len(origins) > 3 else "") if origins else "Active Cell"
        label = f"{target_id.upper()} ← {src_desc}{pin_tag}"
        draw_pill_badge(
            self, min(w - 125, max(125, dx)), max(26, dy - 26),
            label, self.theme.bg_card_alt, self.theme.accent_amber, self.theme.accent_amber,
        )

    # ------------------------------------------------------------------
    # DES VISUALIZERS
    # ------------------------------------------------------------------
    def _render_des(self, w: float, h: float, step: AlgorithmStep) -> None:
        vt = step.visual_type
        vd = step.visual_data
        t_ease = ease_out_cubic(self.step_progress)
        th = self.theme

        if vt == "des_overview":
            draw_rounded_card(self, 16, 12, w - 16, h - 14, th.bg_panel, th.border, 14, glow_color=th.accent_cyan)
            draw_live_badge(self, 32, 26, "DES 64-BIT BLOCK CIPHER PIPELINE", th, self.pulse_phase)
            blocks = [
                ("Plaintext", f"{vd['plaintext_hex']}", th.accent_cyan),
                ("IP Table", "64-bit Permute", th.accent_blue),
                ("16 Feistel", "E • XOR • S-Box • P", th.accent_purple),
                ("Swap + IP⁻¹", "R₁₆ || L₁₆", th.accent_amber),
                ("Ciphertext", "64-bit Output", th.accent_emerald),
            ]
            bw = min(145, (w - 130) / 5)
            gap = (w - 72 - bw * 5) / 4
            ym = h * 0.44
            for i, (title, sub, col) in enumerate(blocks):
                x1 = 36 + i * (bw + gap)
                draw_rounded_card(self, x1, ym - 46, x1 + bw, ym + 46, th.bg_card, col, 12, 1.6, glow_color=col)
                self.create_text(x1 + bw / 2, ym - 14, text=title, fill=col, font=("Segoe UI", 10, "bold"))
                self.create_text(x1 + bw / 2, ym + 14, text=sub, fill=th.text_primary, font=("Consolas", 8))
                if i < 4:
                    draw_glow_bezier(self, (x1 + bw + 2, ym), (x1 + bw + gap / 2, ym - 18), (x1 + bw + gap - 2, ym), col, th.bg_panel, self.pulse_phase + i * 0.2, motion_blur=self.motion_blur)

            # Bottom key schedule card
            draw_rounded_card(self, 36, h * 0.67, w - 36, h - 32, th.bg_card, th.border_glow, 12)
            self.create_text(w / 2, h * 0.74, text=f"Key Schedule: 64-bit Key ({vd['key_hex']}) → PC-1 (56-bit) → Left Shifts → PC-2 (K₁..K₁₆ 48-bit)", fill=th.accent_purple, font=("Segoe UI", 10, "bold"))
            self.create_text(w / 2, h * 0.84, text=f"Processing {vd['total_blocks']} 64-bit block(s)  |  Hover bits in upcoming steps to trace bit provenance", fill=th.text_secondary, font=("Segoe UI", 9))

        elif vt in ("des_pc1", "des_ip", "des_ip_inv"):
            self._render_des_permutation(w, h, step)

        elif vt == "des_shifts":
            # Matches the uploaded screenshot structure with 3 glowing cards!
            self._render_des_shifts_and_preview(w, h, step)

        elif vt == "des_pc2":
            self._render_des_pc2(w, h, step)

        elif vt == "des_feistel":
            self._render_des_feistel(w, h, step)

        elif vt == "des_swap":
            draw_rounded_card(self, 16, 12, w - 16, h - 14, th.bg_panel, th.border, 14, glow_color=th.accent_purple)
            draw_live_badge(self, 32, 26, "FINAL 32-BIT SWAP (CROSSING ARCS)", th, self.pulse_phase)
            l16_hex = bits_to_hex(vd["l16"])
            r16_hex = bits_to_hex(vd["r16"])
            cw = min(220, w * 0.30)
            lx_start, rx_start = w * 0.28 - cw / 2, w * 0.72 - cw / 2
            y_top, y_bot = h * 0.24, h * 0.68

            draw_rounded_card(self, lx_start, y_top, lx_start + cw, y_top + 68, th.bg_card, th.accent_cyan, 12, 1.8, glow_color=th.accent_cyan)
            self.create_text(lx_start + cw / 2, y_top + 22, text="L₁₆ (32-bit)", fill=th.accent_cyan, font=("Segoe UI", 10, "bold"))
            self.create_text(lx_start + cw / 2, y_top + 46, text=l16_hex, fill=th.text_primary, font=("Consolas", 13, "bold"))

            draw_rounded_card(self, rx_start, y_top, rx_start + cw, y_top + 68, th.bg_card, th.accent_purple, 12, 1.8, glow_color=th.accent_purple)
            self.create_text(rx_start + cw / 2, y_top + 22, text="R₁₆ (32-bit)", fill=th.accent_purple, font=("Segoe UI", 10, "bold"))
            self.create_text(rx_start + cw / 2, y_top + 46, text=r16_hex, fill=th.text_primary, font=("Consolas", 13, "bold"))

            # Crossing Bezier arcs
            draw_glow_bezier(self, (lx_start + cw / 2, y_top + 70), (w * 0.42, (y_top + y_bot) / 2), (rx_start + cw / 2, y_bot - 4), th.accent_cyan, th.bg_panel, self.pulse_phase, width=2.6, motion_blur=self.motion_blur)
            draw_glow_bezier(self, (rx_start + cw / 2, y_top + 70), (w * 0.58, (y_top + y_bot) / 2), (lx_start + cw / 2, y_bot - 4), th.accent_purple, th.bg_panel, self.pulse_phase + 0.4, width=2.6, motion_blur=self.motion_blur)

            # Moving ghost cards during swap transition
            if self.step_progress < 1.0:
                px_l, py_l = quad_bezier((lx_start + cw / 2, y_top + 34), (w * 0.42, (y_top + y_bot) / 2), (rx_start + cw / 2, y_bot + 34), t_ease)
                px_r, py_r = quad_bezier((rx_start + cw / 2, y_top + 34), (w * 0.58, (y_top + y_bot) / 2), (lx_start + cw / 2, y_bot + 34), t_ease)
                draw_pill_badge(self, px_l, py_l, f"L₁₆: {l16_hex}", th.bg_card, th.accent_cyan, th.accent_cyan)
                draw_pill_badge(self, px_r, py_r, f"R₁₆: {r16_hex}", th.bg_card, th.accent_purple, th.accent_purple)

            draw_rounded_card(self, lx_start, y_bot, lx_start + cw, y_bot + 68, th.bg_card, th.accent_purple, 12, 1.8, glow_color=th.accent_purple)
            self.create_text(lx_start + cw / 2, y_bot + 22, text="R₁₆ (Moved Left)", fill=th.accent_purple, font=("Segoe UI", 10, "bold"))
            self.create_text(lx_start + cw / 2, y_bot + 46, text=r16_hex, fill=th.text_primary, font=("Consolas", 13, "bold"))

            draw_rounded_card(self, rx_start, y_bot, rx_start + cw, y_bot + 68, th.bg_card, th.accent_cyan, 12, 1.8, glow_color=th.accent_cyan)
            self.create_text(rx_start + cw / 2, y_bot + 22, text="L₁₆ (Moved Right)", fill=th.accent_cyan, font=("Segoe UI", 10, "bold"))
            self.create_text(rx_start + cw / 2, y_bot + 46, text=l16_hex, fill=th.text_primary, font=("Consolas", 13, "bold"))

        elif vt == "des_final":
            draw_rounded_card(self, 16, 12, w - 16, h - 14, th.bg_panel, th.border, 14, glow_color=th.accent_emerald)
            draw_live_badge(self, 32, 26, "DES ENCRYPTION COMPLETE", th, self.pulse_phase)
            diff_bits = sum(1 for a, b in zip(vd["pt_bits"], vd["cipher_bits"]) if a != b)
            draw_rounded_card(self, 32, 60, w - 32, 152, th.bg_card, th.accent_emerald, 12, 1.8, glow_color=th.accent_emerald)
            self.create_text(w / 2, 82, text="FINAL CIPHERTEXT (HEX)", fill=th.accent_emerald, font=("Segoe UI", 9, "bold"))
            self.create_text(w / 2, 114, text=vd["cipher_hex"], fill=th.text_primary, font=("Consolas", 20, "bold"))
            self.create_text(w / 2, 138, text=f"Plaintext: {vd['plaintext_hex']}   |   Key: {vd['key_hex']}   |   Avalanche Bit Flip: {diff_bits}/64 ({diff_bits/64*100:.1f}%)", fill=th.text_secondary, font=("Segoe UI", 8))

            # Round table preview (Rounds 1..16 in two columns)
            ry1 = 166
            draw_rounded_card(self, 32, ry1, w - 32, h - 26, th.bg_card_alt, th.border, 12)
            self.create_text(w / 2, ry1 + 16, text="16-Round Feistel Execution Trace (Lᵢ, Rᵢ, Subkey Kᵢ)", fill=th.accent_cyan, font=("Segoe UI", 9, "bold"))
            col_w = (w - 96) / 2
            row_h = max(16, (h - 26 - ry1 - 34) / 8)
            for idx, r_sum in enumerate(vd["rounds_summary"]):
                c_idx = idx // 8
                r_idx = idx % 8
                rx = 48 + c_idx * (col_w + 16)
                ry = ry1 + 30 + r_idx * row_h
                txt = f"R{r_sum['round']:02d}: L={r_sum['l']}  R={r_sum['r']}  K={r_sum['k']}"
                self.create_text(rx, ry + row_h / 2, anchor="w", text=txt, fill=th.text_primary if idx == 15 else th.text_secondary, font=("Consolas", 8))

    def _render_des_permutation(self, w: float, h: float, step: AlgorithmStep) -> None:
        th = self.theme
        vd = step.visual_data
        vt = step.visual_type
        t_ease = ease_out_cubic(self.step_progress)

        if vt == "des_pc1":
            title_badge = "PC-1 CURVED BIT PERMUTATION (64 → 56 BITS)"
            src_bits, dst_bits, table = vd["key_bits"], vd["pc1_bits"], vd["pc1_table"]
            src_prefix, dst_prefix = "key", "pc1"
            src_label, dst_label = "64-bit Master Key (Every 8th parity bit dimmed)", "56-bit PC-1 Output (C₀ 28-bit | D₀ 28-bit)"
            n_dst = 56
        elif vt == "des_ip":
            title_badge = "INITIAL PERMUTATION (IP: 64 → L₀ || R₀)"
            src_bits, dst_bits, table = vd["pt_bits"], vd["ip_bits"], vd["ip_table"]
            src_prefix, dst_prefix = "pt", "ip"
            src_label, dst_label = "64-bit Plaintext Block", "Permuted Block (L₀ 32-bit | R₀ 32-bit)"
            n_dst = 64
        else:
            title_badge = "INVERSE INITIAL PERMUTATION (IP⁻¹: R₁₆L₁₆ → CIPHERTEXT)"
            src_bits, dst_bits, table = vd["swapped"], vd["cipher_bits"], vd["ip_inv_table"]
            src_prefix, dst_prefix = "swap", "ipinv"
            src_label, dst_label = "Swapped Pre-Output (R₁₆ || L₁₆)", "Final 64-bit Ciphertext Block"
            n_dst = 64

        draw_rounded_card(self, 16, 12, w - 16, h - 14, th.bg_panel, th.border, 14, glow_color=th.accent_cyan)
        draw_live_badge(self, 32, 24, title_badge, th, self.pulse_phase)

        # Active animated bit index (driven by substep_index or step_progress)
        active_bit = min(n_dst - 1, int(t_ease * (n_dst - 1))) if self.step_progress < 1.0 else (self.substep_index % n_dst)
        src_pos_active = table[active_bit] - 1

        # Top grid: 64 source bits (4 rows of 16)
        self.create_text(w / 2, 54, text=src_label, fill=th.accent_cyan, font=("Segoe UI", 9, "bold"))
        cw = min(32, (w - 110) / 16 - 4)
        ch = 21
        sx_src = (w - (16 * cw + 15 * 4)) / 2
        sy_src = 76
        src_centers: List[Tuple[float, float]] = []
        for i in range(64):
            r, c = divmod(i, 16)
            cx = sx_src + c * (cw + 4) + cw / 2
            cy = sy_src + r * (ch + 4) + ch / 2
            src_centers.append((cx, cy))
            is_parity = (vt == "des_pc1") and ((i + 1) % 8 == 0)
            hi = i == src_pos_active
            draw_bit_cell(
                self, cx, cy, cw, ch, str(src_bits[i]), th,
                accent=th.accent_amber if hi else th.accent_cyan,
                highlighted=hi, dimmed=is_parity,
                cell_id=f"{src_prefix}_{i}", hit_boxes=self.hit_boxes,
            )

        # Bottom grid: 56 or 64 destination bits (4 rows of 14 or 16)
        cols_dst = 14 if n_dst == 56 else 16
        sx_dst = (w - (cols_dst * cw + (cols_dst - 1) * 4)) / 2
        sy_dst = h * 0.62
        self.create_text(w / 2, sy_dst - 20, text=dst_label, fill=th.accent_purple, font=("Segoe UI", 9, "bold"))
        dst_centers: List[Tuple[float, float]] = []
        for i in range(n_dst):
            r, c = divmod(i, cols_dst)
            cx = sx_dst + c * (cw + 4) + cw / 2
            cy = sy_dst + r * (ch + 4) + ch / 2
            dst_centers.append((cx, cy))
            half_col = th.accent_cyan if i < n_dst // 2 else th.accent_purple
            hi = i == active_bit
            draw_bit_cell(
                self, cx, cy, cw, ch, str(dst_bits[i]), th,
                accent=th.accent_amber if hi else half_col,
                highlighted=hi,
                cell_id=f"{dst_prefix}_{i}", hit_boxes=self.hit_boxes,
            )

        # Curved flight path from source bit to destination bit
        p0 = src_centers[src_pos_active]
        p2 = dst_centers[active_bit]
        p1 = ((p0[0] + p2[0]) / 2 + 45, (p0[1] + p2[1]) / 2)
        draw_glow_bezier(self, p0, p1, p2, th.accent_amber, th.bg_panel, self.pulse_phase, width=2.4, motion_blur=self.motion_blur)
        draw_pill_badge(
            self, w / 2, (sy_src + 4 * (ch + 4) + sy_dst - 20) / 2,
            f"Bit {table[active_bit]} → Output Position {active_bit + 1} (Value: {dst_bits[active_bit]})",
            th.bg_card, th.accent_amber, th.accent_amber,
        )

    def _render_des_shifts_and_preview(self, w: float, h: float, step: AlgorithmStep) -> None:
        """Closely mirrors the reference UI screenshot for DES Step 3."""
        th = self.theme
        vd = step.visual_data
        rounds = vd["rounds"]
        r_idx = min(15, max(0, self.substep_index % 16))
        cur_r = rounds[r_idx]
        c_bits = cur_r["c_prev"]
        d_bits = cur_r["d_prev"]
        shift_amt = cur_r["shift"]

        # Outer main container
        pad = 14
        card1_y1, card1_y2 = 12, h * 0.27
        card2_y1, card2_y2 = card1_y2 + 10, h * 0.58
        card3_y1, card3_y2 = card2_y2 + 10, h - 12

        # 1) Top Card: PC-1 Output (56-bit Key)
        draw_rounded_card(self, pad, card1_y1, w - pad, card1_y2, th.bg_panel, th.border_glow, 12, glow_color=th.accent_cyan)
        draw_live_badge(self, pad + 14, card1_y1 + 10, "LIVE ANIMATION RUNNING", th, self.pulse_phase)
        self.create_text(w / 2, card1_y1 + 20, text="PC-1 Output (56-bit Key)", fill=th.text_primary, font=("Segoe UI", 11, "bold"))

        half_w = (w - 90) / 2
        self.create_text(pad + 22 + half_w / 2, card1_y1 + 42, text=f"C{r_idx} (28 bits)", fill=th.accent_cyan, font=("Segoe UI", 9, "bold"))
        self.create_text(w - pad - 22 - half_w / 2, card1_y1 + 42, text=f"D{r_idx} (28 bits)", fill=th.accent_purple, font=("Segoe UI", 9, "bold"))

        # Show representative bit boxes with live left-slide & upper wrap-around flight arc
        box_y = card1_y1 + 72
        bw = min(24, (half_w - 40) / 11)
        t_shift = ease_in_out_sine(self.step_progress) if self.step_progress < 1.0 else 1.0
        slide_px = t_shift * (bw + 4) * shift_amt * 0.45 if self.step_progress < 1.0 else 0.0
        c_left_pos: List[Tuple[float, float]] = []
        c_right_pos: List[Tuple[float, float]] = []
        d_left_pos: List[Tuple[float, float]] = []
        d_right_pos: List[Tuple[float, float]] = []

        c_indices = [0, 1, 2, 3, 4, 5, 6, 7, -1, 26, 27]
        c_start_x = pad + 26
        for k, bit_i in enumerate(c_indices):
            cx = c_start_x + k * (bw + 4) + bw / 2
            if bit_i == -1:
                self.create_text(cx, box_y, text="...", fill=th.text_secondary, font=("Consolas", 11, "bold"))
            else:
                draw_x = cx - (slide_px if bit_i >= shift_amt else 0.0)
                draw_bit_cell(self, draw_x, box_y, bw, 24, str(c_bits[bit_i]), th, accent=th.accent_cyan, highlighted=(bit_i < shift_amt))
                if bit_i < 2:
                    c_left_pos.append((cx, box_y + 12))
                if bit_i >= 26:
                    c_right_pos.append((cx, box_y + 12))

        d_start_x = w / 2 + 16
        for k, bit_i in enumerate(c_indices):
            cx = d_start_x + k * (bw + 4) + bw / 2
            if bit_i == -1:
                self.create_text(cx, box_y, text="...", fill=th.text_secondary, font=("Consolas", 11, "bold"))
            else:
                draw_x = cx - (slide_px if bit_i >= shift_amt else 0.0)
                draw_bit_cell(self, draw_x, box_y, bw, 24, str(d_bits[bit_i]), th, accent=th.accent_purple, highlighted=(bit_i < shift_amt))
                if bit_i < 2:
                    d_left_pos.append((cx, box_y + 12))
                if bit_i >= 26:
                    d_right_pos.append((cx, box_y + 12))

        # Upper wrap-around flying bits during step transition
        if self.step_progress < 1.0 and c_left_pos and c_right_pos and d_left_pos and d_right_pos:
            for s_k in range(min(shift_amt, len(c_left_pos))):
                fx_c, fy_c = quad_bezier(
                    (c_left_pos[s_k][0], box_y),
                    ((c_left_pos[s_k][0] + c_right_pos[-1][0]) / 2, card1_y1 + 22),
                    (c_right_pos[-1][0], box_y),
                    t_shift,
                )
                draw_bit_cell(self, fx_c, fy_c, bw, 22, str(c_bits[s_k]), th, accent=th.accent_amber, highlighted=True)

                fx_d, fy_d = quad_bezier(
                    (d_left_pos[s_k][0], box_y),
                    ((d_left_pos[s_k][0] + d_right_pos[-1][0]) / 2, card1_y1 + 22),
                    (d_right_pos[-1][0], box_y),
                    t_shift,
                )
                draw_bit_cell(self, fx_d, fy_d, bw, 22, str(d_bits[s_k]), th, accent=th.accent_amber, highlighted=True)

        # 2) Middle Card: Circular Left Shift Animation
        draw_rounded_card(self, pad, card2_y1, w - pad, card2_y2, th.bg_panel, th.accent_cyan, 12, 1.5, glow_color=th.accent_cyan)
        self.create_text(w / 2, card2_y1 + 20, text="Circular Left Shift Animation", fill=th.text_primary, font=("Segoe UI", 11, "bold"))
        self.create_text(w / 2, card2_y1 + 42, text="<< 1 bit (Rounds 1, 2, 9, 16)", fill=th.text_secondary if shift_amt == 2 else th.accent_cyan, font=("Segoe UI", 9, "bold"))
        self.create_text(w / 2, card2_y1 + 78, text="<< 2 bits (other rounds)", fill=th.accent_purple if shift_amt == 2 else th.text_muted, font=("Segoe UI", 9, "bold"))

        # Glowing wrap-around arcs from C0 left -> D0 right & within C/D
        mid_y = (card2_y1 + card2_y2) / 2 + 10
        if c_left_pos and d_right_pos:
            draw_glow_bezier(self, c_left_pos[0], (w * 0.25, card2_y2 + 16), d_right_pos[-1], th.accent_cyan, th.bg_panel, self.pulse_phase, width=2.4, motion_blur=self.motion_blur)
        if len(c_left_pos) > 1 and c_right_pos:
            draw_glow_bezier(self, c_left_pos[1], (w * 0.28, mid_y + 22), c_right_pos[-1], th.accent_cyan, th.bg_panel, self.pulse_phase + 0.35, width=1.8, motion_blur=self.motion_blur)
        if d_left_pos and d_right_pos:
            draw_glow_bezier(self, d_left_pos[0], (w * 0.72, mid_y + 22), d_right_pos[-1], th.accent_purple, th.bg_panel, self.pulse_phase + 0.55, width=2.2, motion_blur=self.motion_blur)

        self.create_text(w / 2, card2_y2 - 16, text=f"Round {cur_r['round']}: Shift Left {shift_amt} bit{'s' if shift_amt > 1 else ''} (<< {shift_amt})", fill=th.text_primary, font=("Segoe UI", 9, "bold"))
        self.create_text(w - pad - 24, card2_y2 - 16, anchor="e", text=f"Rotating Bit 1 → Position 28  |  K{cur_r['round']}={cur_r['subkey_hex']}", fill=th.text_secondary, font=("Consolas", 8))

        # 3) Bottom Card: Feistel Round 1 (F-Function) & S-Box Preview
        draw_rounded_card(self, pad, card3_y1, w - pad, card3_y2, th.bg_panel, th.border_glow, 12)
        self.create_text(w / 2, card3_y1 + 18, text="Feistel Round 1 (F-Function) & S-Box Preview", fill=th.text_primary, font=("Segoe UI", 10, "bold"))

        fp = vd["feistel_preview"]
        cy3 = (card3_y1 + card3_y2) / 2 + 6
        # Left mini blocks: L0, R0, Expansion E
        bx1 = pad + 26
        draw_rounded_card(self, bx1, card3_y1 + 36, bx1 + 78, card3_y1 + 74, th.bg_card, th.accent_cyan, 8)
        self.create_text(bx1 + 39, card3_y1 + 49, text="L₀", fill=th.accent_cyan, font=("Segoe UI", 9, "bold"))
        self.create_text(bx1 + 39, card3_y1 + 64, text="32-bit", fill=th.text_secondary, font=("Consolas", 8))

        draw_rounded_card(self, bx1 + 88, card3_y1 + 36, bx1 + 166, card3_y1 + 74, th.bg_card, th.accent_purple, 8)
        self.create_text(bx1 + 127, card3_y1 + 49, text="R₀", fill=th.accent_purple, font=("Segoe UI", 9, "bold"))
        self.create_text(bx1 + 127, card3_y1 + 64, text="32-bit", fill=th.text_secondary, font=("Consolas", 8))

        draw_rounded_card(self, bx1 + 26, card3_y1 + 92, bx1 + 148, card3_y1 + 132, th.bg_card, th.accent_blue, 8, glow_color=th.accent_blue)
        self.create_text(bx1 + 87, card3_y1 + 105, text="Expansion E", fill=th.text_primary, font=("Segoe UI", 9, "bold"))
        self.create_text(bx1 + 87, card3_y1 + 121, text="32 → 48 bits", fill=th.accent_cyan, font=("Consolas", 8))

        # XOR Circle
        xor_x, xor_y = bx1 + 210, card3_y1 + 112
        self.create_oval(xor_x - 16, xor_y - 16, xor_x + 16, xor_y + 16, fill=th.bg_card, outline=th.accent_amber, width=2)
        self.create_text(xor_x, xor_y, text="⊕", fill=th.accent_amber, font=("Consolas", 14, "bold"))
        self.create_text(xor_x, xor_y + 26, text="E(Rᵢ₋₁) ⊕ Kᵢ", fill=th.text_secondary, font=("Consolas", 7))
        draw_glow_bezier(self, (bx1 + 148, xor_y), (bx1 + 172, xor_y), (xor_x - 18, xor_y), th.accent_purple, th.bg_panel, self.pulse_phase, width=1.8, motion_blur=self.motion_blur)

        # S-Box preview table
        sb_x1 = xor_x + 48
        sb_w = min(195, w * 0.25)
        draw_rounded_card(self, sb_x1, card3_y1 + 34, sb_x1 + sb_w, card3_y2 - 14, th.bg_card, th.accent_purple, 10, glow_color=th.accent_purple)
        self.create_text(sb_x1 + sb_w / 2, card3_y1 + 48, text="S-Box", fill=th.text_primary, font=("Segoe UI", 9, "bold"))
        self.create_text(sb_x1 + sb_w * 0.38, card3_y1 + 63, text="Inputs", fill=th.text_secondary, font=("Segoe UI", 7))
        self.create_text(sb_x1 + sb_w * 0.76, card3_y1 + 63, text="Outputs", fill=th.text_secondary, font=("Segoe UI", 7))
        row_step = max(13, (card3_y2 - card3_y1 - 86) / 8)
        for s_i, sd in enumerate(fp["sbox_details"]):
            ry = card3_y1 + 76 + s_i * row_step
            in_s = "".join(str(b) for b in sd["in_bits"][:4])
            out_s = "".join(str(b) for b in sd["out_bits"])
            self.create_text(sb_x1 + 16, ry, text=f"S{s_i + 1}", fill=th.accent_cyan, font=("Consolas", 7, "bold"))
            self.create_text(sb_x1 + sb_w * 0.38, ry, text=in_s, fill=th.text_primary, font=("Consolas", 7))
            self.create_text(sb_x1 + sb_w * 0.76, ry, text=out_s, fill=th.accent_emerald, font=("Consolas", 7, "bold"))

        draw_glow_bezier(self, (xor_x + 18, xor_y), (xor_x + 34, xor_y), (sb_x1 - 2, xor_y), th.accent_amber, th.bg_panel, self.pulse_phase + 0.25, width=1.8, motion_blur=self.motion_blur)

        # Permutation P criss-cross card
        p_x1 = sb_x1 + sb_w + 18
        p_w = min(105, max(76, w * 0.12))
        if p_x1 + p_w + 120 < w:
            draw_rounded_card(self, p_x1, card3_y1 + 38, p_x1 + p_w, card3_y2 - 18, th.bg_card, th.accent_cyan, 10)
            self.create_text(p_x1 + p_w / 2, card3_y1 + 54, text="Permutation\nP", fill=th.text_primary, font=("Segoe UI", 8, "bold"), justify="center")
            for k in range(6):
                y_l = card3_y1 + 78 + k * 12
                y_r = card3_y1 + 78 + ((k * 3 + 2) % 6) * 12
                col = th.accent_cyan if k % 2 == 0 else th.accent_purple
                draw_glow_bezier(self, (p_x1 + 12, y_l), (p_x1 + p_w / 2, (y_l + y_r) / 2), (p_x1 + p_w - 12, y_r), col, th.bg_card, self.pulse_phase + k * 0.15, width=1.3, arrow_end=False, with_pulse=False)

            # Mini PC-1 Heatmap Matrix on right
            m_x1 = p_x1 + p_w + 18
            draw_rounded_card(self, m_x1, card3_y1 + 38, w - pad - 14, card3_y2 - 18, th.bg_card_alt, th.border, 10)
            self.create_text((m_x1 + w - pad - 14) / 2, card3_y1 + 50, text="PC-1 Matrix", fill=th.accent_cyan, font=("Segoe UI", 8, "bold"))
            cell = min(15, (w - pad - 24 - m_x1) / 8)
            mx_start = m_x1 + 10
            my_start = card3_y1 + 66
            for r in range(6):
                for c in range(7):
                    idx = r * 7 + c
                    cx = mx_start + c * (cell + 2) + cell / 2
                    cy = my_start + r * (cell + 2) + cell / 2
                    active_cell = (idx + r_idx) % 7 == 0
                    col = th.accent_purple if active_cell else (th.accent_cyan if idx % 5 == 0 else th.cell_bg)
                    self.create_rectangle(cx - cell / 2, cy - cell / 2, cx + cell / 2, cy + cell / 2, fill=col, outline=th.border)

    def _render_des_pc2(self, w: float, h: float, step: AlgorithmStep) -> None:
        th = self.theme
        vd = step.visual_data
        r_idx = min(15, max(0, self.substep_index % 16))
        cur = vd["rounds"][r_idx]
        cd = cur["cd_combined"]
        ki = cur["subkey"]
        pc2 = vd["pc2_table"]

        draw_rounded_card(self, 16, 12, w - 16, h - 14, th.bg_panel, th.border, 14, glow_color=th.accent_purple)
        draw_live_badge(self, 32, 24, f"PC-2 COMPRESSION (ROUND {cur['round']}: 56 → 48 BITS)", th, self.pulse_phase)

        t_ease = ease_out_cubic(self.step_progress)
        active_out = min(47, int(t_ease * 47)) if self.step_progress < 1.0 else (self.substep_index % 48)
        src_idx = pc2[active_out] - 1

        # Top 56-bit CD register (4 rows of 14)
        cw = min(34, (w - 110) / 14 - 4)
        ch = 22
        sx = (w - (14 * cw + 13 * 4)) / 2
        self.create_text(w / 2, 56, text=f"Shifted Registers C{cur['round']} || D{cur['round']} (56 bits)", fill=th.accent_cyan, font=("Segoe UI", 9, "bold"))
        src_pos = (w / 2, 120)
        for i in range(56):
            r, c = divmod(i, 14)
            cx = sx + c * (cw + 4) + cw / 2
            cy = 78 + r * (ch + 4) + ch / 2
            hi = i == src_idx
            if hi:
                src_pos = (cx, cy)
            draw_bit_cell(
                self, cx, cy, cw, ch, str(cd[i]), th,
                accent=th.accent_amber if hi else (th.accent_cyan if i < 28 else th.accent_purple),
                highlighted=hi, cell_id=f"cd_{i}", hit_boxes=self.hit_boxes,
            )

        # Bottom 48-bit Subkey Ki (4 rows of 12)
        sx2 = (w - (12 * cw + 11 * 4)) / 2
        sy2 = h * 0.60
        self.create_text(w / 2, sy2 - 20, text=f"Subkey K{cur['round']} (48 bits) = 0x{cur['subkey_hex']} (Hover/Click any bit to trace)", fill=th.accent_emerald, font=("Segoe UI", 10, "bold"))
        dst_pos = (w / 2, sy2 + 20)
        for i in range(48):
            r, c = divmod(i, 12)
            cx = sx2 + c * (cw + 4) + cw / 2
            cy = sy2 + r * (ch + 4) + ch / 2
            hi = i == active_out
            if hi:
                dst_pos = (cx, cy)
            draw_bit_cell(
                self, cx, cy, cw, ch, str(ki[i]), th,
                accent=th.accent_amber if hi else th.accent_emerald,
                highlighted=hi, cell_id=f"pc2_{i}", hit_boxes=self.hit_boxes,
            )

        draw_glow_bezier(self, src_pos, ((src_pos[0] + dst_pos[0]) / 2 + 40, (src_pos[1] + dst_pos[1]) / 2), dst_pos, th.accent_amber, th.bg_panel, self.pulse_phase, width=2.3, motion_blur=self.motion_blur)

    def _render_des_feistel(self, w: float, h: float, step: AlgorithmStep) -> None:
        th = self.theme
        vd = step.visual_data
        r_idx = min(15, max(0, self.substep_index % 16))
        fr = vd["rounds"][r_idx]
        s_idx = self.selected_sbox if self.selected_sbox is not None else (int(self.pulse_phase * 0.85) % 8)
        sd = fr["sbox_details"][s_idx]

        draw_rounded_card(self, 16, 12, w - 16, h - 14, th.bg_panel, th.border, 14, glow_color=th.accent_purple)
        draw_live_badge(self, 32, 24, f"FEISTEL ROUND {fr['round']}/16 ({fr.get('subkey_label', 'K')}) — S-BOX S{sd['box']}", th, self.pulse_phase)

        # Row 1: R_{i-1} slice -> Expansion E & XOR (with bit_origins hitboxes!)
        y1 = 56
        draw_rounded_card(self, 30, y1, w - 30, y1 + 124, th.bg_card, th.border_glow, 12)
        self.create_text(w * 0.27, y1 + 16, text=f"Expansion E(R{fr['round']-1}) Slice {sd['box']} (Hover/Click bits)", fill=th.accent_cyan, font=("Segoe UI", 9, "bold"))
        self.create_text(w * 0.74, y1 + 16, text=f"Key Mixing: E(R) ⊕ {fr.get('subkey_label', 'K')} (bits {s_idx*6+1}..{s_idx*6+6})", fill=th.accent_purple, font=("Segoe UI", 9, "bold"))

        e_table = vd["e_table"]
        e_slice = fr["expanded"][s_idx * 6 : (s_idx + 1) * 6]
        k_slice = fr["subkey"][s_idx * 6 : (s_idx + 1) * 6]
        x_slice = sd["in_bits"]

        # Draw unique R_{i-1} source bits on the left for Expansion E hover provenance
        r_slice_bits = e_table[s_idx * 6 : (s_idx + 1) * 6]
        r_src_indices = sorted(set(r_slice_bits))
        r_pos_map: Dict[int, Tuple[float, float]] = {}
        for k_r, r_bit_num in enumerate(r_src_indices[:6]):
            rx = 74 + k_r * 32
            r_idx_0 = r_bit_num - 1
            is_edge = (r_bit_num == r_slice_bits[0]) or (r_bit_num == r_slice_bits[-1])
            draw_bit_cell(
                self, rx, y1 + 66, 26, 22, str(fr["r_prev"][r_idx_0]), th,
                accent=th.accent_amber if is_edge else th.accent_cyan,
                highlighted=is_edge, sub_label=f"R{r_bit_num}",
                cell_id=f"rprev_{r_idx_0}", hit_boxes=self.hit_boxes,
            )
            r_pos_map[r_bit_num] = (rx + 14, y1 + 66)

        # Sequential XOR column highlight pulse (columns 0..5)
        xor_active_col = int(self.pulse_phase * 3.5) % 6
        for i in range(6):
            cx = w * 0.56 - 95 + i * 38
            bit_global = s_idx * 6 + i
            r_src = r_slice_bits[i]
            if r_src in r_pos_map and (i in (0, 5)):
                sx_r, sy_r = r_pos_map[r_src]
                draw_glow_bezier(
                    self, (sx_r, sy_r), ((sx_r + cx) / 2, y1 + 26), (cx - 14, y1 + 42),
                    th.accent_amber, th.bg_card, self.pulse_phase + i * 0.25, width=1.4, arrow_end=True, motion_blur=False,
                )
            col_pulse = i == xor_active_col
            draw_bit_cell(self, cx, y1 + 42, 28, 21, str(e_slice[i]), th, accent=th.accent_amber if col_pulse else th.accent_cyan, highlighted=col_pulse, cell_id=f"exp_{bit_global}", hit_boxes=self.hit_boxes)
            draw_bit_cell(self, cx, y1 + 68, 28, 21, str(k_slice[i]), th, accent=th.accent_amber if col_pulse else th.accent_purple, highlighted=col_pulse)
            res_col = th.accent_emerald if x_slice[i] == 1 else th.accent_blue
            draw_bit_cell(self, cx, y1 + 96, 28, 21, str(x_slice[i]), th, accent=res_col, highlighted=True, cell_id=f"xor_{bit_global}", hit_boxes=self.hit_boxes)
        self.create_text(w * 0.56 - 130, y1 + 42, text="E:", fill=th.accent_cyan, font=("Consolas", 9, "bold"))
        self.create_text(w * 0.56 - 130, y1 + 68, text="⊕ K:", fill=th.accent_purple, font=("Consolas", 9, "bold"))
        self.create_text(w * 0.56 - 130, y1 + 96, text="=", fill=th.accent_emerald, font=("Consolas", 10, "bold"))

        # Row 2: Active S-Box 4x16 grid with row/col laser beam intersection + S-Box output & P-Box preview!
        y2 = 188
        draw_rounded_card(self, 30, y2, w - 30, h - 20, th.bg_card_alt, th.accent_purple, 12, glow_color=th.accent_purple)
        row_bits = f"{x_slice[0]}{x_slice[5]}"
        col_bits = "".join(str(b) for b in x_slice[1:5])
        self.create_text(
            w / 2, y2 + 18,
            text=f"S-Box S{sd['box']} Lookup: Outer [{row_bits}] = Row {sd['row']}  |  Inner [{col_bits}] = Col {sd['col']}  →  {sd['val']} ({''.join(str(b) for b in sd['out_bits'])})",
            fill=th.accent_amber, font=("Consolas", 9, "bold"),
        )

        # Draw 4x16 S-Box grid
        cw = min(36, (w - 130) / 16 - 4)
        ch = min(28, (h - 20 - y2 - 86) / 4 - 4)
        sx = (w - (16 * cw + 15 * 4)) / 2
        sy = y2 + 40
        target_cx = target_cy = 0.0
        for r in range(4):
            for c in range(16):
                cx = sx + c * (cw + 4) + cw / 2
                cy = sy + r * (ch + 4) + ch / 2
                in_row = r == sd["row"]
                in_col = c == sd["col"]
                is_hit = in_row and in_col
                if is_hit:
                    target_cx, target_cy = cx, cy
                acc = th.accent_amber if is_hit else (th.accent_cyan if in_row else (th.accent_purple if in_col else th.border))
                draw_bit_cell(self, cx, cy, cw, ch, str(sd["table"][r][c]), th, accent=acc, highlighted=is_hit, dimmed=not (in_row or in_col))

        # Horizontal & vertical laser beams shooting to collide at (target_cx, target_cy)
        if target_cx > 0:
            laser_t = ease_out_cubic(min(1.0, self.step_progress * 1.4)) if self.step_progress < 1.0 else 1.0
            end_x = (sx - 12) + ((sx + 16 * (cw + 4)) - (sx - 12)) * laser_t
            end_y = (sy - 10) + ((sy + 4 * (ch + 4)) - (sy - 10)) * laser_t
            self.create_line(sx - 12, target_cy, end_x, target_cy, fill=th.accent_cyan, width=2.2, dash=(4, 3))
            self.create_line(target_cx, sy - 10, target_cx, end_y, fill=th.accent_purple, width=2.2, dash=(4, 3))
            if laser_t > 0.75:
                flash_r = 14.0 + 4.0 * math.sin(self.pulse_phase * 7.0)
                self.create_oval(target_cx - flash_r, target_cy - flash_r, target_cx + flash_r, target_cy + flash_r, outline=th.accent_amber, width=1.8)

        # S-Box 4-bit output -> Permutation P bit provenance strip at bottom of card
        s_out_y = h - 54
        for b_i in range(4):
            g_out = s_idx * 4 + b_i
            bx = w * 0.25 + b_i * 34
            draw_bit_cell(self, bx, s_out_y, 26, 20, str(sd["out_bits"][b_i]), th, accent=th.accent_emerald, highlighted=True, cell_id=f"sboxout_{g_out}", hit_boxes=self.hit_boxes)
        self.create_text(w * 0.25 - 65, s_out_y, text=f"S{sd['box']} Out:", fill=th.accent_emerald, font=("Consolas", 8, "bold"))

        p_table = vd["p_table"]
        for p_i in range(4):
            p_pos = s_idx * 4 + p_i
            px = w * 0.65 + p_i * 34
            draw_bit_cell(self, px, s_out_y, 26, 20, str(fr["p_out"][p_pos]), th, accent=th.accent_cyan, sub_label=f"P{p_table[p_pos]}", cell_id=f"pout_{p_pos}", hit_boxes=self.hit_boxes)
        self.create_text(w * 0.65 - 55, s_out_y, text="P-Out:", fill=th.accent_cyan, font=("Consolas", 8, "bold"))

        self.create_text(
            w / 2, h - 28,
            text=f"L{fr['round']} = {fr['l_next_hex']}   |   R{fr['round']} = {fr['r_next_hex']}",
            fill=th.accent_emerald, font=("Consolas", 9, "bold"),
        )

    # ------------------------------------------------------------------
    # SHA-1 VISUALIZERS
    # ------------------------------------------------------------------
    def _render_sha1(self, w: float, h: float, step: AlgorithmStep) -> None:
        th = self.theme
        vd = step.visual_data
        vt = step.visual_type
        t_ease = ease_out_cubic(self.step_progress)

        draw_rounded_card(self, 16, 12, w - 16, h - 14, th.bg_panel, th.border, 14, glow_color=th.accent_cyan)

        if vt == "sha1_overview":
            draw_live_badge(self, 32, 24, "SHA-1 160-BIT HASH PIPELINE", th, self.pulse_phase)
            stages = [
                ("1. Pad Message", f"{vd['msg_len_bits']} bits → 512n", th.accent_cyan),
                ("2. Expand W[0..79]", "XOR + ROTL¹", th.accent_purple),
                ("3. 80 Rounds", "A, B, C, D, E", th.accent_amber),
                ("4. 160-bit Digest", "H₀..H₄ mod 2³²", th.accent_emerald),
            ]
            bw = min(175, (w - 130) / 4)
            gap = (w - 72 - bw * 4) / 3
            ym = h * 0.48
            for i, (t, s, col) in enumerate(stages):
                x1 = 36 + i * (bw + gap)
                draw_rounded_card(self, x1, ym - 48, x1 + bw, ym + 48, th.bg_card, col, 12, 1.6, glow_color=col)
                self.create_text(x1 + bw / 2, ym - 14, text=t, fill=col, font=("Segoe UI", 10, "bold"))
                self.create_text(x1 + bw / 2, ym + 14, text=s, fill=th.text_primary, font=("Consolas", 9))
                if i < 3:
                    draw_glow_bezier(self, (x1 + bw + 2, ym), (x1 + bw + gap / 2, ym - 18), (x1 + bw + gap - 2, ym), col, th.bg_panel, self.pulse_phase + i * 0.25, motion_blur=self.motion_blur)

        elif vt == "sha1_padding":
            draw_live_badge(self, 32, 24, "SHA-1 MESSAGE PADDING (512-BIT BLOCK)", th, self.pulse_phase)
            blk = vd["padded_block0"]
            visible = max(1, int(t_ease * 64))
            self.create_text(w / 2, 58, text=f"Original ({vd['original_len']}B) + 0x80 (1-bit) + {vd['zero_pad_bytes']}×0x00 + 64-bit Length ({vd['bit_len']} bits)", fill=th.accent_cyan, font=("Consolas", 9, "bold"))
            cw = min(40, (w - 100) / 16 - 4)
            ch = min(38, (h - 150) / 4 - 8)
            sx = (w - (16 * cw + 15 * 4)) / 2
            sy = 92
            for i in range(64):
                r, c = divmod(i, 16)
                cx = sx + c * (cw + 4) + cw / 2
                cy = sy + r * (ch + 8) + ch / 2
                if i < vd["original_len"]:
                    col = th.accent_cyan
                elif i == vd["original_len"]:
                    col = th.accent_amber
                elif i < 56:
                    col = th.accent_purple
                else:
                    col = th.accent_emerald
                draw_bit_cell(self, cx, cy, cw, ch, f"{blk[i]:02X}" if i < visible else "..", th, accent=col, dimmed=(i >= visible), highlighted=(i == visible - 1 and self.step_progress < 1.0))

        elif vt in ("sha1_init", "sha1_add", "sha1_final"):
            draw_live_badge(self, 32, 24, "SHA-1 32-BIT STATE BUFFERS (H₀..H₄)", th, self.pulse_phase)
            vals = vd.get("h_init") or vd.get("h_next") or vd.get("h_final")
            labels = ["H₀", "H₁", "H₂", "H₃", "H₄"]
            cols = [th.accent_cyan, th.accent_purple, th.accent_blue, th.accent_amber, th.accent_emerald]
            cw = min(140, (w - 110) / 5 - 10)
            sx = (w - (5 * cw + 4 * 10)) / 2
            ym = h * 0.44
            for i in range(5):
                x1 = sx + i * (cw + 10)
                draw_rounded_card(self, x1, ym - 54, x1 + cw, ym + 54, th.bg_card, cols[i], 12, 1.7, glow_color=cols[i])
                self.create_text(x1 + cw / 2, ym - 24, text=labels[i], fill=cols[i], font=("Segoe UI", 12, "bold"))
                self.create_text(x1 + cw / 2, ym + 10, text=f"{vals[i]:08X}", fill=th.text_primary, font=("Consolas", 12, "bold"))
            if vt == "sha1_final":
                self.create_text(w / 2, h * 0.78, text=f"160-bit Digest: {vd['digest_hex']}", fill=th.accent_emerald, font=("Consolas", 13, "bold"))

        elif vt == "sha1_schedule":
            draw_live_badge(self, 32, 24, "MESSAGE SCHEDULE W[t] = ROTL¹(W[t-3] ⊕ W[t-8] ⊕ W[t-14] ⊕ W[t-16])", th, self.pulse_phase)
            w_arr = vd["w"]
            t_idx = 16 + (self.substep_index % 64)
            sources = [t_idx - 16, t_idx - 14, t_idx - 8, t_idx - 3]
            ym = h * 0.34
            cw = min(145, (w - 110) / 4 - 10)
            sx = (w - (4 * cw + 3 * 12)) / 2
            dst_pt = (w / 2, h * 0.70)
            for k, s_i in enumerate(sources):
                x1 = sx + k * (cw + 12)
                draw_rounded_card(self, x1, ym - 36, x1 + cw, ym + 36, th.bg_card, th.accent_cyan, 10, 1.5)
                self.create_text(x1 + cw / 2, ym - 12, text=f"W[{s_i}]", fill=th.accent_cyan, font=("Segoe UI", 9, "bold"))
                self.create_text(x1 + cw / 2, ym + 12, text=f"{w_arr[s_i]:08X}", fill=th.text_primary, font=("Consolas", 10, "bold"))
                draw_glow_bezier(self, (x1 + cw / 2, ym + 38), (w / 2, (ym + dst_pt[1]) / 2), (dst_pt[0], dst_pt[1] - 42), th.accent_purple, th.bg_panel, self.pulse_phase + k * 0.2, motion_blur=self.motion_blur)

            draw_rounded_card(self, w / 2 - 120, dst_pt[1] - 40, w / 2 + 120, dst_pt[1] + 44, th.bg_card, th.accent_emerald, 12, 1.8, glow_color=th.accent_emerald)
            self.create_text(w / 2, dst_pt[1] - 14, text=f"W[{t_idx}] (After ROTL¹ ↺)", fill=th.accent_emerald, font=("Segoe UI", 10, "bold"))
            self.create_text(w / 2, dst_pt[1] + 16, text=f"{w_arr[t_idx]:08X}", fill=th.text_primary, font=("Consolas", 14, "bold"))

        elif vt == "sha1_compress":
            rounds = vd["rounds"]
            t_idx = min(79, max(0, self.substep_index % 80))
            if self.step_progress < 1.0:
                t_idx = min(79, int(t_ease * 79))
            cur = rounds[t_idx]
            draw_live_badge(self, 32, 24, f"COMPRESSION ROUND t={cur['t']}/79 — {cur['stage']}", th, self.pulse_phase)

            names = ["A", "B", "C", "D", "E"]
            cols = [th.accent_emerald, th.accent_cyan, th.accent_purple, th.accent_blue, th.accent_amber]
            cw = min(140, (w - 110) / 5 - 10)
            sx = (w - (5 * cw + 4 * 10)) / 2
            y_prev, y_next = h * 0.28, h * 0.70

            for i in range(5):
                x1 = sx + i * (cw + 10)
                draw_rounded_card(self, x1, y_prev - 34, x1 + cw, y_prev + 34, th.bg_card, cols[i], 10, 1.4)
                self.create_text(x1 + cw / 2, y_prev - 12, text=f"{names[i]} (in)", fill=cols[i], font=("Segoe UI", 8, "bold"))
                self.create_text(x1 + cw / 2, y_prev + 12, text=f"{cur['prev'][i]:08X}", fill=th.text_primary, font=("Consolas", 10, "bold"))

                draw_rounded_card(self, x1, y_next - 34, x1 + cw, y_next + 34, th.bg_card, cols[i], 10, 1.8, glow_color=cols[i])
                self.create_text(x1 + cw / 2, y_next - 12, text=f"{names[i]} (out)", fill=cols[i], font=("Segoe UI", 8, "bold"))
                self.create_text(x1 + cw / 2, y_next + 12, text=f"{cur['next'][i]:08X}", fill=th.text_primary, font=("Consolas", 10, "bold"))

                # Cascade shift arrows: A->B, B->C (ROTL30), C->D, D->E
                if i < 4:
                    p0 = (x1 + cw / 2, y_prev + 36)
                    p2 = (x1 + cw + 10 + cw / 2, y_next - 36)
                    draw_glow_bezier(self, p0, ((p0[0] + p2[0]) / 2, (p0[1] + p2[1]) / 2), p2, cols[i], th.bg_panel, self.pulse_phase + i * 0.15, width=1.6, motion_blur=self.motion_blur)

            draw_pill_badge(
                self, w / 2, (y_prev + y_next) / 2,
                f"K={cur['k']:08X}  |  W[{cur['t']}]={cur['wt']:08X}  |  ROTL⁵(A)={cur['rot_a5']:08X}  |  B<<<30",
                th.bg_card_alt, th.accent_amber, th.accent_amber,
            )
