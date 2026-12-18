"""Utility modals (Key Generator, Benchmarks, Settings) for CryptoTool Suite."""

import os
import random
import time
import tkinter as tk
from typing import Callable, Dict, List, Tuple

from algorithms.chacha20 import run_chacha20
from algorithms.des import run_des
from algorithms.rc4 import run_rc4
from algorithms.rsa import run_rsa
from algorithms.sha1 import run_sha1
from gui.themes import ThemePalette


def _style_modal(win: tk.Toplevel, title: str, theme: ThemePalette, size: str) -> None:
    win.title(title)
    win.geometry(size)
    win.configure(bg=theme.bg_root)
    win.resizable(False, False)


def open_key_generator(
    parent: tk.Misc,
    theme: ThemePalette,
    current_alg: str,
    on_apply_key: Callable[[str, bool], None],
) -> None:
    """Open interactive Key & Prime Generator modal."""
    win = tk.Toplevel(parent)
    _style_modal(win, "CryptoTool Suite • Key Generator", theme, "480x360")
    win.transient(parent)
    win.grab_set()

    card = tk.Frame(win, bg=theme.bg_panel, highlightbackground=theme.border_glow, highlightthickness=1)
    card.pack(fill="both", expand=True, padx=16, pady=16)

    tk.Label(
        card, text="Cryptographic Key & Parameter Generator",
        bg=theme.bg_panel, fg=theme.accent_cyan, font=("Segoe UI", 12, "bold"),
    ).pack(anchor="w", padx=16, pady=(14, 4))

    tk.Label(
        card, text=f"Target Algorithm: {current_alg}",
        bg=theme.bg_panel, fg=theme.text_secondary, font=("Segoe UI", 9),
    ).pack(anchor="w", padx=16, pady=(0, 12))

    mode_var = tk.StringVar(value="DES 64-bit Key (Hex)")
    if current_alg == "ChaCha20":
        mode_var.set("ChaCha20 256-bit Key (Hex)")
    elif current_alg == "RSA":
        mode_var.set("RSA Primes (p, q, e)")
    elif current_alg == "RC4":
        mode_var.set("RC4 128-bit Key (Hex)")

    options = [
        "DES 64-bit Key (Hex)",
        "RC4 128-bit Key (Hex)",
        "ChaCha20 256-bit Key (Hex)",
        "RSA Primes (p, q, e)",
    ]
    opt_menu = tk.OptionMenu(card, mode_var, *options)
    opt_menu.configure(
        bg=theme.bg_card, fg=theme.text_primary, activebackground=theme.accent_purple,
        highlightthickness=1, highlightbackground=theme.border, font=("Segoe UI", 9),
    )
    opt_menu.pack(fill="x", padx=16, pady=(0, 12))

    out_var = tk.StringVar()
    out_entry = tk.Entry(
        card, textvariable=out_var, bg=theme.bg_input, fg=theme.accent_emerald,
        insertbackground=theme.accent_cyan, font=("Consolas", 11, "bold"),
        relief="flat", highlightbackground=theme.border_glow, highlightthickness=1,
    )
    out_entry.pack(fill="x", padx=16, pady=6, ipady=8)

    info_var = tk.StringVar(value="Click Generate to create cryptographically random material.")
    tk.Label(
        card, textvariable=info_var, bg=theme.bg_panel, fg=theme.text_muted,
        font=("Segoe UI", 8), wraplength=420, justify="left",
    ).pack(anchor="w", padx=16, pady=(4, 14))

    def generate() -> None:
        m = mode_var.get()
        if m.startswith("DES"):
            raw = bytearray(os.urandom(8))
            # Set odd parity per byte for authentic DES key
            for i in range(8):
                b = raw[i] & 0xFE
                if bin(b).count("1") % 2 == 0:
                    b |= 1
                raw[i] = b
            out_var.set(bytes(raw).hex().upper())
            info_var.set("Generated 64-bit DES key with odd parity bits (56 effective bits).")
        elif m.startswith("RC4"):
            out_var.set(os.urandom(16).hex().upper())
            info_var.set("Generated 128-bit (16-byte) random RC4 key.")
        elif m.startswith("ChaCha20"):
            out_var.set(os.urandom(32).hex().upper())
            info_var.set("Generated 256-bit (32-byte) RFC 8439 ChaCha20 key.")
        else:
            primes = [53, 59, 61, 67, 71, 73, 79, 83, 89, 97, 101, 103, 107, 109, 113, 127, 131, 137, 139, 149]
            p, q = random.sample(primes, 2)
            out_var.set(f"{p},{q},17")
            info_var.set(f"Generated educational RSA prime pair p={p}, q={q}, n={p*q}, e=17.")

    generate()

    btn_row = tk.Frame(card, bg=theme.bg_panel)
    btn_row.pack(fill="x", padx=16, pady=(10, 12))

    tk.Button(
        btn_row, text="🎲 Generate New", command=generate,
        bg=theme.btn_next, fg="#FFFFFF", relief="flat", font=("Segoe UI", 9, "bold"), padx=14, pady=7,
    ).pack(side="left")

    def apply_and_close() -> None:
        val = out_var.get().strip()
        if val:
            on_apply_key(val, True)
        win.destroy()

    tk.Button(
        btn_row, text="✓ Apply to Key Field", command=apply_and_close,
        bg=theme.btn_start, fg="#FFFFFF", relief="flat", font=("Segoe UI", 9, "bold"), padx=14, pady=7,
    ).pack(side="right")


def open_benchmarks(parent: tk.Misc, theme: ThemePalette) -> None:
    """Run live timing benchmarks across all 5 algorithms and render a neon bar chart."""
    win = tk.Toplevel(parent)
    _style_modal(win, "CryptoTool Suite • Live Algorithm Benchmarks", theme, "560x420")
    win.transient(parent)
    win.grab_set()

    card = tk.Frame(win, bg=theme.bg_panel, highlightbackground=theme.border_glow, highlightthickness=1)
    card.pack(fill="both", expand=True, padx=16, pady=16)

    tk.Label(
        card, text="Algorithm Execution & Trace Generation Benchmark (25 Iterations)",
        bg=theme.bg_panel, fg=theme.accent_cyan, font=("Segoe UI", 11, "bold"),
    ).pack(anchor="w", padx=16, pady=(12, 8))

    canvas = tk.Canvas(card, bg=theme.bg_card_alt, highlightthickness=1, highlightbackground=theme.border, height=260)
    canvas.pack(fill="both", expand=True, padx=16, pady=8)

    status_var = tk.StringVar(value="Running benchmark...")
    tk.Label(card, textvariable=status_var, bg=theme.bg_panel, fg=theme.text_secondary, font=("Segoe UI", 9)).pack(anchor="w", padx=16, pady=(4, 10))

    def run_bench() -> None:
        iters = 25
        specs: List[Tuple[str, str, Callable[[], object]]] = [
            ("DES", theme.accent_cyan, lambda: run_des("0123456789ABCDEF", "133457799BBCDFF1", True)),
            ("SHA-1", theme.accent_purple, lambda: run_sha1("616263", "", True)),
            ("RSA", theme.accent_amber, lambda: run_rsa("4849", "61,53,17", True)),
            ("RC4", theme.accent_emerald, lambda: run_rc4("506C61696E74657874", "4B6579", True)),
            ("ChaCha20", theme.accent_pink, lambda: run_chacha20("4C6164696573", "000102030405060708090A0B0C0D0E0F" * 2, True)),
        ]
        results: List[Tuple[str, float, str]] = []
        for name, col, fn in specs:
            t0 = time.perf_counter()
            for _ in range(iters):
                fn()
            avg_ms = ((time.perf_counter() - t0) * 1000.0) / iters
            results.append((name, avg_ms, col))

        canvas.delete("all")
        cw = 490
        max_ms = max(r[1] for r in results) or 1.0
        for i, (name, ms, col) in enumerate(results):
            y = 26 + i * 48
            canvas.create_text(16, y + 12, anchor="w", text=name, fill=theme.text_primary, font=("Segoe UI", 10, "bold"))
            bar_max_w = cw - 190
            bw = max(12, (ms / max_ms) * bar_max_w)
            canvas.create_rectangle(105, y + 2, 105 + bw, y + 22, fill=col, outline="")
            canvas.create_text(115 + bw, y + 12, anchor="w", text=f"{ms:.2f} ms/run", fill=col, font=("Consolas", 9, "bold"))

        fastest = min(results, key=lambda x: x[1])
        status_var.set(f"Complete • Fastest trace engine: {fastest[0]} ({fastest[1]:.2f} ms avg)")

    win.after(80, run_bench)


def open_settings(
    parent: tk.Misc,
    theme: ThemePalette,
    settings_state: Dict[str, object],
    on_apply: Callable[[Dict[str, object]], None],
) -> None:
    """Open Settings dialog for input mode, sound, motion blur, and speed."""
    win = tk.Toplevel(parent)
    _style_modal(win, "CryptoTool Suite • Settings", theme, "430x320")
    win.transient(parent)
    win.grab_set()

    card = tk.Frame(win, bg=theme.bg_panel, highlightbackground=theme.border_glow, highlightthickness=1)
    card.pack(fill="both", expand=True, padx=16, pady=16)

    tk.Label(card, text="Workbench Preferences", bg=theme.bg_panel, fg=theme.accent_cyan, font=("Segoe UI", 12, "bold")).pack(anchor="w", padx=16, pady=(14, 10))

    hex_var = tk.BooleanVar(value=bool(settings_state.get("is_hex", True)))
    blur_var = tk.BooleanVar(value=bool(settings_state.get("motion_blur", True)))
    mute_var = tk.BooleanVar(value=bool(settings_state.get("muted", False)))

    for text, var in (
        ("Parse Plaintext & Key inputs as Hexadecimal (uncheck for UTF-8 Text)", hex_var),
        ("Enable Motion Blur & Glow Trails on Canvas Animations", blur_var),
        ("Mute UI Sound Effects", mute_var),
    ):
        tk.Checkbutton(
            card, text=text, variable=var, bg=theme.bg_panel, fg=theme.text_primary,
            selectcolor=theme.bg_input, activebackground=theme.bg_panel,
            activeforeground=theme.accent_cyan, font=("Segoe UI", 9), wraplength=360, justify="left",
        ).pack(anchor="w", padx=16, pady=6)

    def save_and_close() -> None:
        on_apply({"is_hex": hex_var.get(), "motion_blur": blur_var.get(), "muted": mute_var.get()})
        win.destroy()

    tk.Button(
        card, text="Save Preferences", command=save_and_close,
        bg=theme.btn_start, fg="#FFFFFF", relief="flat", font=("Segoe UI", 9, "bold"), padx=16, pady=8,
    ).pack(side="bottom", anchor="e", padx=16, pady=14)
