"""Interactive visualizers for RSA, RC4, and ChaCha20 steps."""

import math
import tkinter as tk
from typing import Any, Dict, List, Tuple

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


def render_rsa_step(
    canvas: tk.Canvas,
    w: float,
    h: float,
    step: AlgorithmStep,
    substep: int,
    progress: float,
    pulse: float,
    theme: ThemePalette,
    motion_blur: bool,
    hit_boxes: Dict[str, Tuple[float, float, float, float]],
) -> None:
    vd = step.visual_data
    vt = step.visual_type
    t_ease = ease_out_cubic(progress)

    if vt == "rsa_overview":
        draw_rounded_card(canvas, 18, 16, w - 18, h - 18, theme.bg_panel, theme.border, 14, glow_color=theme.accent_cyan)
        draw_live_badge(canvas, 34, 30, "ASYMMETRIC KEY FLOW", theme, pulse)
        nodes = [
            ("Primes p, q", f"p={vd['p']}, q={vd['q']}", theme.accent_cyan),
            ("Key Pair", f"n={vd['n']}, e={vd['e']}", theme.accent_purple),
            ("Mod Exp", "C = Mᵉ mod n", theme.accent_amber),
            ("Ciphertext", f"Plain: {vd['pt_hex'][:12]}", theme.accent_emerald),
        ]
        bw = min(175, (w - 130) / 4)
        gap = (w - 80 - bw * 4) / 3
        y_mid = h * 0.48
        for idx, (title, sub, col) in enumerate(nodes):
            x1 = 40 + idx * (bw + gap)
            draw_rounded_card(canvas, x1, y_mid - 52, x1 + bw, y_mid + 52, theme.bg_card, col, 12, 1.6, glow_color=col)
            canvas.create_text(x1 + bw / 2, y_mid - 16, text=title, fill=col, font=("Segoe UI", 11, "bold"))
            canvas.create_text(x1 + bw / 2, y_mid + 14, text=sub, fill=theme.text_primary, font=("Consolas", 9))
            if idx < 3:
                nx = x1 + bw + gap
                draw_glow_bezier(canvas, (x1 + bw + 2, y_mid), ((x1 + bw + nx) / 2, y_mid - 20), (nx - 2, y_mid), col, theme.bg_panel, pulse + idx * 0.25, motion_blur=motion_blur)

    elif vt == "rsa_primes":
        draw_rounded_card(canvas, 18, 16, w - 18, h - 18, theme.bg_panel, theme.border, 14, glow_color=theme.accent_purple)
        draw_live_badge(canvas, 34, 30, "PRIME MULTIPLICATION ACTIVE", theme, pulse)
        # Cards p and q slide/merge visually toward n and phi(n)
        cx = w / 2
        offset = (1.0 - t_ease) * 40
        p_x1, p_y1 = cx - 260 - offset, h * 0.22
        q_x1, q_y1 = cx + 80 + offset, h * 0.22
        draw_rounded_card(canvas, p_x1, p_y1, p_x1 + 180, p_y1 + 88, theme.bg_card, theme.accent_cyan, 12, 1.8, glow_color=theme.accent_cyan)
        canvas.create_text(p_x1 + 90, p_y1 + 26, text="Prime p", fill=theme.accent_cyan, font=("Segoe UI", 10, "bold"))
        canvas.create_text(p_x1 + 90, p_y1 + 58, text=str(vd["p"]), fill=theme.text_primary, font=("Consolas", 18, "bold"))

        draw_rounded_card(canvas, q_x1, q_y1, q_x1 + 180, q_y1 + 88, theme.bg_card, theme.accent_purple, 12, 1.8, glow_color=theme.accent_purple)
        canvas.create_text(q_x1 + 90, q_y1 + 26, text="Prime q", fill=theme.accent_purple, font=("Segoe UI", 10, "bold"))
        canvas.create_text(q_x1 + 90, q_y1 + 58, text=str(vd["q"]), fill=theme.text_primary, font=("Consolas", 18, "bold"))

        draw_pill_badge(canvas, cx, p_y1 + 44, "×", theme.bg_card_alt, theme.accent_amber, theme.accent_amber, pad_x=14, height=30, font=("Consolas", 14, "bold"))

        # Target cards n and phi(n)
        ny = h * 0.56
        draw_glow_bezier(canvas, (p_x1 + 90, p_y1 + 90), (cx - 110, ny - 40), (cx - 140, ny), theme.accent_cyan, theme.bg_panel, pulse, motion_blur=motion_blur)
        draw_glow_bezier(canvas, (q_x1 + 90, q_y1 + 90), (cx + 110, ny - 40), (cx + 140, ny), theme.accent_purple, theme.bg_panel, pulse + 0.3, motion_blur=motion_blur)

        draw_rounded_card(canvas, cx - 270, ny, cx - 20, ny + 110, theme.bg_card, theme.accent_emerald, 12, 1.8, glow_color=theme.accent_emerald)
        canvas.create_text(cx - 145, ny + 26, text="Modulus n = p × q", fill=theme.accent_emerald, font=("Segoe UI", 10, "bold"))
        canvas.create_text(cx - 145, ny + 68, text=str(vd["n"]), fill=theme.text_primary, font=("Consolas", 20, "bold"))

        draw_rounded_card(canvas, cx + 20, ny, cx + 270, ny + 110, theme.bg_card, theme.accent_amber, 12, 1.8, glow_color=theme.accent_amber)
        canvas.create_text(cx + 145, ny + 26, text="Totient φ(n) = (p−1)(q−1)", fill=theme.accent_amber, font=("Segoe UI", 10, "bold"))
        canvas.create_text(cx + 145, ny + 68, text=str(vd["phi"]), fill=theme.text_primary, font=("Consolas", 20, "bold"))

    elif vt in ("rsa_keys", "rsa_encode", "rsa_verify", "rsa_final"):
        draw_rounded_card(canvas, 18, 16, w - 18, h - 18, theme.bg_panel, theme.border, 14, glow_color=theme.accent_cyan)
        draw_live_badge(canvas, 34, 30, f"RSA {vt.replace('rsa_', '').upper()}", theme, pulse)
        cx = w / 2
        if vt == "rsa_keys":
            cards = [
                ("Public Exponent e", str(vd["e"]), f"gcd(e, {vd['phi']}) = 1", theme.accent_cyan),
                ("Private Inverse d", str(vd["d"]), f"(e × d) mod φ(n) = 1", theme.accent_purple),
                ("Public Key (e, n)", f"({vd['e']}, {vd['n']})", "Shared openly for encryption", theme.accent_emerald),
                ("Private Key (d, n)", f"({vd['d']}, {vd['n']})", "Kept secret for decryption", theme.accent_pink),
            ]
        elif vt == "rsa_encode":
            blocks_str = ", ".join(str(b) for b in vd["msg_blocks"][:8])
            cards = [
                ("Raw Bytes (Hex)", vd["pt_bytes"].hex().upper()[:24], f"Length: {len(vd['pt_bytes'])} bytes", theme.accent_cyan),
                ("Encoding Mode", vd["mode"], f"Constraint: 0 ≤ M < {vd['n']}", theme.accent_purple),
                ("Integer Blocks M", blocks_str, f"Primary M₀ = {vd['msg_blocks'][0]}", theme.accent_emerald),
            ]
        elif vt == "rsa_verify":
            cards = [
                ("Cipher Block C₀", str(vd["c0"]), f"C₀^d mod {vd['n']}", theme.accent_purple),
                ("Recovered M'₀", str(vd["recovered"]), f"Matches original M₀ = {vd['m0']}", theme.accent_emerald),
            ]
        else:
            cards = [
                ("Key Pair", f"Pub=({vd['e']},{vd['n']})  Priv=({vd['d']},{vd['n']})", f"p={vd['p']}, q={vd['q']}", theme.accent_cyan),
                ("Cipher Blocks", ", ".join(str(c) for c in vd["cipher_blocks"][:6]), f"Total Blocks: {len(vd['cipher_blocks'])}", theme.accent_purple),
                ("Final Ciphertext Hex", vd["cipher_hex"][:32], "RSA Encryption Verified", theme.accent_emerald),
            ]
        cw = min(290, (w - 90) / max(1, len(cards)) - 12)
        total_w = len(cards) * cw + (len(cards) - 1) * 18
        sx = cx - total_w / 2
        for i, (t, main_v, sub, col) in enumerate(cards):
            x1 = sx + i * (cw + 18)
            y1, y2 = h * 0.28, h * 0.72
            draw_rounded_card(canvas, x1, y1, x1 + cw, y2, theme.bg_card, col, 12, 1.7, glow_color=col)
            canvas.create_text(x1 + cw / 2, y1 + 32, text=t, fill=col, font=("Segoe UI", 10, "bold"))
            canvas.create_text(x1 + cw / 2, (y1 + y2) / 2, text=main_v, fill=theme.text_primary, font=("Consolas", 13, "bold"), width=cw - 20)
            canvas.create_text(x1 + cw / 2, y2 - 28, text=sub, fill=theme.text_secondary, font=("Segoe UI", 8), width=cw - 20)

    elif vt == "rsa_modexp":
        # Modulo Ring + Square-and-Multiply trace
        draw_rounded_card(canvas, 18, 16, w - 18, h - 18, theme.bg_panel, theme.border, 14, glow_color=theme.accent_amber)
        draw_live_badge(canvas, 34, 30, "MODULAR EXPONENTIATION RING", theme, pulse)
        trace: List[Dict[str, Any]] = vd["trace"]
        n_mod = vd["n"]
        active_idx = min(len(trace) - 1, max(0, substep % max(1, len(trace))))
        if progress < 1.0:
            active_idx = min(len(trace) - 1, int(progress * len(trace)))
        cur = trace[active_idx]

        # Left: Modulo Ring (0 .. n-1)
        rcx, rcy = w * 0.27, h * 0.54
        rad = min(w * 0.16, h * 0.28, 128)
        canvas.create_oval(rcx - rad, rcy - rad, rcx + rad, rcy + rad, outline=theme.border_glow, width=6)
        canvas.create_oval(rcx - rad, rcy - rad, rcx + rad, rcy + rad, outline=theme.accent_cyan, width=2)

        # Orbiting indicator stopping at cur['after'] / n_mod
        target_angle = -math.pi / 2 + 2 * math.pi * (cur["after"] / max(1, n_mod))
        spin_angle = target_angle - (1.0 - t_ease) * 2.5
        ix = rcx + rad * math.cos(spin_angle)
        iy = rcy + rad * math.sin(spin_angle)
        canvas.create_line(rcx, rcy, ix, iy, fill=theme.accent_amber, width=2.5)
        canvas.create_oval(ix - 8, iy - 8, ix + 8, iy + 8, fill=theme.accent_amber, outline="#FFFFFF", width=2)

        canvas.create_text(rcx, rcy - 18, text=f"mod {n_mod}", fill=theme.text_secondary, font=("Consolas", 10, "bold"))
        canvas.create_text(rcx, rcy + 8, text=str(cur["after"]), fill=theme.accent_emerald, font=("Consolas", 18, "bold"))
        canvas.create_text(rcx, rcy + 32, text=f"Step {cur['step']}/{len(trace)}", fill=theme.text_muted, font=("Segoe UI", 8))

        # Right: Square & Multiply binary steps list
        lx1, ly1, lx2, ly2 = w * 0.50, 58, w - 34, h - 34
        draw_rounded_card(canvas, lx1, ly1, lx2, ly2, theme.bg_card, theme.border_glow, 12)
        canvas.create_text(
            (lx1 + lx2) / 2, ly1 + 22,
            text=f"C = {vd['m']}^{vd['e']} mod {n_mod}  (e = {bin(vd['e'])[2:]})",
            fill=theme.accent_cyan, font=("Consolas", 10, "bold"),
        )
        max_rows = min(len(trace), 10)
        start_r = max(0, active_idx - max_rows + 1)
        row_h = min(32, (ly2 - ly1 - 56) / max(1, max_rows))
        for row_i, item in enumerate(trace[start_r : start_r + max_rows]):
            ry = ly1 + 44 + row_i * row_h
            is_cur = (start_r + row_i) == active_idx
            bg = blend_hex(theme.bg_card, theme.accent_purple, 0.28) if is_cur else theme.bg_card_alt
            out_c = theme.accent_cyan if is_cur else theme.border
            draw_rounded_card(canvas, lx1 + 12, ry, lx2 - 12, ry + row_h - 4, bg, out_c, 7, 1.4 if is_cur else 0.8)
            txt = f"Bit {item['step']} [{item['bit']}]: {item['before']}² → {item['after']}"
            canvas.create_text(lx1 + 22, ry + (row_h - 4) / 2, anchor="w", text=txt, fill=theme.text_primary if is_cur else theme.text_secondary, font=("Consolas", 9, "bold" if is_cur else "normal"))


def render_rc4_step(
    canvas: tk.Canvas,
    w: float,
    h: float,
    step: AlgorithmStep,
    substep: int,
    progress: float,
    pulse: float,
    theme: ThemePalette,
    motion_blur: bool,
    hit_boxes: Dict[str, Tuple[float, float, float, float]],
) -> None:
    vd = step.visual_data
    vt = step.visual_type
    t_ease = ease_in_out_sine(progress)

    draw_rounded_card(canvas, 18, 16, w - 18, h - 18, theme.bg_panel, theme.border, 14, glow_color=theme.accent_cyan)

    if vt == "rc4_overview":
        draw_live_badge(canvas, 34, 30, "RC4 STREAM PIPELINE", theme, pulse)
        stages = [
            ("1. Identity S[0..255]", f"Key: {vd['key_hex'][:12]}", theme.accent_cyan),
            ("2. KSA Scrambling", "256 Swaps (i, j)", theme.accent_purple),
            ("3. PRGA Keystream", f"{vd['pt_len']} Key Bytes", theme.accent_amber),
            ("4. Stream XOR", "Cₙ = Pₙ ⊕ Kₙ", theme.accent_emerald),
        ]
        bw = min(175, (w - 130) / 4)
        gap = (w - 80 - bw * 4) / 3
        ym = h * 0.5
        for i, (t, s, col) in enumerate(stages):
            x1 = 40 + i * (bw + gap)
            draw_rounded_card(canvas, x1, ym - 50, x1 + bw, ym + 50, theme.bg_card, col, 12, 1.6, glow_color=col)
            canvas.create_text(x1 + bw / 2, ym - 14, text=t, fill=col, font=("Segoe UI", 10, "bold"))
            canvas.create_text(x1 + bw / 2, ym + 16, text=s, fill=theme.text_primary, font=("Consolas", 9))
            if i < 3:
                draw_glow_bezier(canvas, (x1 + bw + 2, ym), (x1 + bw + gap / 2, ym - 18), (x1 + bw + gap - 2, ym), col, theme.bg_panel, pulse + i * 0.2, motion_blur=motion_blur)

    elif vt in ("rc4_init", "rc4_ksa"):
        is_ksa = vt == "rc4_ksa"
        draw_live_badge(canvas, 34, 30, "KSA SWAP ANIMATION (S[i] ↔ S[j])" if is_ksa else "STATE ARRAY S[0..255]", theme, pulse)
        if is_ksa:
            swaps = vd["swaps"]
            idx = min(len(swaps) - 1, max(0, substep % len(swaps)))
            cur = swaps[idx]
            arr = cur["s_snapshot"]
            pi, pj = cur["i"] % 32, cur["j"] % 32
            info_txt = f"KSA Iteration i={cur['i']}, j={cur['j']} | Key Byte=0x{cur['key_byte']:02X} | Swap S[{cur['i']}]={cur['val_i']:02X} ↔ S[{cur['j']}]={cur['val_j']:02X}"
        else:
            arr = vd["s_init"][:32]
            pi, pj = -1, -1
            info_txt = "Showing first 32 cells S[0..31] of 256-byte Identity Permutation (00..FF)"

        canvas.create_text(w / 2, 72, text=info_txt, fill=theme.accent_cyan, font=("Consolas", 10, "bold"))

        # 4 rows x 8 cols of S-array cells
        cols, rows = 8, 4
        cw = min(68, (w - 110) / cols - 8)
        ch = min(46, (h - 190) / rows - 10)
        sx = (w - (cols * cw + (cols - 1) * 8)) / 2
        sy = 105
        pos_i = pos_j = None
        for idx_c in range(32):
            r, c = divmod(idx_c, cols)
            cx = sx + c * (cw + 8) + cw / 2
            cy = sy + r * (ch + 12) + ch / 2
            col = theme.accent_cyan if idx_c == pi else (theme.accent_purple if idx_c == pj else theme.border_glow)
            hi = idx_c in (pi, pj)
            draw_bit_cell(canvas, cx, cy, cw, ch, f"{arr[idx_c]:02X}", theme, accent=col, highlighted=hi, sub_label=f"S[{idx_c}]", cell_id=f"rc4_s_{idx_c}", hit_boxes=hit_boxes)
            if idx_c == pi:
                pos_i = (cx, cy)
            if idx_c == pj:
                pos_j = (cx, cy)

        if is_ksa and pos_i and pos_j and pos_i != pos_j:
            mid = ((pos_i[0] + pos_j[0]) / 2, min(pos_i[1], pos_j[1]) - 46)
            draw_glow_bezier(canvas, pos_i, mid, pos_j, theme.accent_amber, theme.bg_panel, t_ease if progress < 1 else pulse, width=2.4, motion_blur=motion_blur)
            draw_pill_badge(canvas, pos_i[0], pos_i[1] - ch / 2 - 12, "i", theme.accent_cyan, "#090E1A", theme.accent_cyan, pad_x=6, height=16)
            draw_pill_badge(canvas, pos_j[0], pos_j[1] - ch / 2 - 12, "j", theme.accent_purple, "#FFFFFF", theme.accent_purple, pad_x=6, height=16)

    elif vt in ("rc4_prga", "rc4_xor", "rc4_final"):
        draw_live_badge(canvas, 34, 30, "PRGA KEYSTREAM & STREAM XOR", theme, pulse)
        steps_list = vd["prga_steps"]
        show_n = min(10, len(steps_list))
        active_k = min(show_n - 1, max(0, substep % max(1, show_n)))
        cw = min(74, (w - 100) / max(1, show_n) - 8)
        sx = (w - (show_n * cw + (show_n - 1) * 8)) / 2

        y_p, y_k, y_c = h * 0.28, h * 0.50, h * 0.74
        canvas.create_text(w / 2, y_p - 32, text="Plaintext Bytes (Pₙ)", fill=theme.accent_cyan, font=("Segoe UI", 9, "bold"))
        canvas.create_text(w / 2, y_k - 32, text="Keystream Bytes Kₙ = S[(S[i]+S[j]) mod 256]", fill=theme.accent_purple, font=("Segoe UI", 9, "bold"))
        canvas.create_text(w / 2, y_c - 32, text="Ciphertext Bytes (Cₙ = Pₙ ⊕ Kₙ)", fill=theme.accent_emerald, font=("Segoe UI", 9, "bold"))

        for idx in range(show_n):
            st = steps_list[idx]
            cx = sx + idx * (cw + 8) + cw / 2
            hi = idx == active_k
            draw_bit_cell(canvas, cx, y_p, cw, 34, f"{st['p_byte']:02X}", theme, accent=theme.accent_cyan, highlighted=hi)
            draw_bit_cell(canvas, cx, y_k, cw, 34, f"{st['k_byte']:02X}", theme, accent=theme.accent_purple, highlighted=hi)
            draw_bit_cell(canvas, cx, y_c, cw, 34, f"{st['c_byte']:02X}", theme, accent=theme.accent_emerald, highlighted=hi)
            canvas.create_text(cx, (y_p + y_k) / 2, text="⊕", fill=theme.accent_amber if hi else theme.text_muted, font=("Consolas", 12, "bold"))
            if hi:
                draw_glow_bezier(canvas, (cx, y_k + 18), (cx + 14, (y_k + y_c) / 2), (cx, y_c - 18), theme.accent_emerald, theme.bg_panel, pulse, motion_blur=motion_blur)


def render_chacha20_step(
    canvas: tk.Canvas,
    w: float,
    h: float,
    step: AlgorithmStep,
    substep: int,
    progress: float,
    pulse: float,
    theme: ThemePalette,
    motion_blur: bool,
    hit_boxes: Dict[str, Tuple[float, float, float, float]],
) -> None:
    vd = step.visual_data
    vt = step.visual_type

    draw_rounded_card(canvas, 18, 16, w - 18, h - 18, theme.bg_panel, theme.border, 14, glow_color=theme.accent_cyan)

    if vt == "cc20_overview":
        draw_live_badge(canvas, 34, 30, "CHACHA20 ARX PIPELINE", theme, pulse)
        cards = [
            ("4×4 Matrix", "16 × 32-bit Words", theme.accent_cyan),
            ("Column QR", "4 Columns ARX", theme.accent_purple),
            ("Diagonal QR", "4 Diagonals ARX", theme.accent_amber),
            ("Add + XOR", "State₀ + State₂₀", theme.accent_emerald),
        ]
        bw = min(175, (w - 130) / 4)
        gap = (w - 80 - bw * 4) / 3
        ym = h * 0.5
        for i, (t, s, col) in enumerate(cards):
            x1 = 40 + i * (bw + gap)
            draw_rounded_card(canvas, x1, ym - 50, x1 + bw, ym + 50, theme.bg_card, col, 12, 1.6, glow_color=col)
            canvas.create_text(x1 + bw / 2, ym - 14, text=t, fill=col, font=("Segoe UI", 10, "bold"))
            canvas.create_text(x1 + bw / 2, ym + 14, text=s, fill=theme.text_primary, font=("Consolas", 9))
            if i < 3:
                draw_glow_bezier(canvas, (x1 + bw + 2, ym), (x1 + bw + gap / 2, ym - 18), (x1 + bw + gap - 2, ym), col, theme.bg_panel, pulse + i * 0.2, motion_blur=motion_blur)
        return

    # Determine 4x4 state matrix & highlighted cells
    active_cells: Tuple[int, ...] = ()
    subtitle = ""
    if vt == "cc20_matrix":
        state = vd["state"]
        subtitle = "Initial 4×4 State: Row 0 = Constants | Rows 1–2 = 256-bit Key | Row 3 = Counter & Nonce"
    elif vt in ("cc20_col_qr", "cc20_diag_qr"):
        qrs = vd["column_qrs"] if vt == "cc20_col_qr" else vd["diagonal_qrs"]
        qr_idx = min(len(qrs) - 1, max(0, substep % len(qrs)))
        qr = qrs[qr_idx]
        active_cells = qr["indices"]
        arx_idx = min(3, int(progress * 4)) if progress < 1.0 else 3
        state = qr["arx_ops"][arx_idx]["state"]
        subtitle = f"{qr['label']}  |  ARX Op: {qr['arx_ops'][arx_idx]['op']}"
    elif vt == "cc20_rounds":
        drs = vd["double_rounds"]
        dr_idx = min(len(drs) - 1, max(0, substep % len(drs)))
        state = drs[dr_idx]["after_diags"]
        active_cells = (0, 5, 10, 15)
        subtitle = f"Double Round {drs[dr_idx]['double_round']}/10 (Rounds {drs[dr_idx]['odd_round']} & {drs[dr_idx]['even_round']})"
    elif vt == "cc20_add":
        state = vd["added_state"]
        subtitle = "Feed-Forward Addition: Final Working State ⊞ Initial State (mod 2³²)"
    else:
        state = vd["added_state"]
        subtitle = f"Final Ciphertext (Hex): {vd['cipher_hex'][:36]}"

    draw_live_badge(canvas, 34, 30, "4×4 CHACHA20 STATE MATRIX (ARX)", theme, pulse)
    canvas.create_text(w / 2, 70, text=subtitle, fill=theme.accent_cyan, font=("Consolas", 10, "bold"))

    # Draw 4x4 grid centered
    cw = min(132, (w - 140) / 4 - 12)
    ch = min(64, (h - 175) / 4 - 12)
    sx = (w - (4 * cw + 3 * 12)) / 2
    sy = 96
    role_colors = [theme.accent_cyan] * 4 + [theme.accent_purple] * 8 + [theme.accent_amber] + [theme.accent_emerald] * 3
    role_labels = ["CONST"] * 4 + [f"KEY[{i}]" for i in range(8)] + ["CTR"] + [f"NONCE[{i}]" for i in range(3)]

    centers: List[Tuple[float, float]] = []
    for idx in range(16):
        r, c = divmod(idx, 4)
        cx = sx + c * (cw + 12) + cw / 2
        cy = sy + r * (ch + 12) + ch / 2
        centers.append((cx, cy))
        is_act = idx in active_cells
        col = theme.accent_amber if is_act else role_colors[idx]
        draw_rounded_card(
            canvas, cx - cw / 2, cy - ch / 2, cx + cw / 2, cy + ch / 2,
            fill=blend_hex(theme.bg_card, col, 0.28 if is_act else 0.12),
            outline=theme.hi_outline if is_act else col,
            radius=10,
            width=2.0 if is_act else 1.2,
            glow_color=col if is_act else None,
        )
        canvas.create_text(cx, cy - 12, text=f"[{idx}] {role_labels[idx]}", fill=col, font=("Segoe UI", 7, "bold"))
        canvas.create_text(cx, cy + 8, text=f"{state[idx]:08X}", fill=theme.text_primary, font=("Consolas", 11, "bold"))
        hit_boxes[f"cc20_{idx}"] = (cx - cw / 2, cy - ch / 2, cx + cw / 2, cy + ch / 2)

    if len(active_cells) == 4:
        for k in range(3):
            p_from = centers[active_cells[k]]
            p_to = centers[active_cells[k + 1]]
            mid = ((p_from[0] + p_to[0]) / 2 + 18, (p_from[1] + p_to[1]) / 2)
            draw_glow_bezier(canvas, p_from, mid, p_to, theme.accent_amber, theme.bg_panel, pulse + k * 0.2, width=1.8, motion_blur=motion_blur)
