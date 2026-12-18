"""Main Tkinter application window for CryptoTool Suite."""

import random
import tkinter as tk
from typing import Callable, Dict, List, Optional, Tuple

from algorithms import AlgorithmResult, AlgorithmStep, bytes_to_bin, is_valid_hex, parse_input_to_bytes
from algorithms.chacha20 import DEFAULT_KEY_HEX as CC20_KEY, DEFAULT_PLAINTEXT_HEX as CC20_PT, run_chacha20
from algorithms.des import DEFAULT_KEY_HEX as DES_KEY, DEFAULT_PLAINTEXT_HEX as DES_PT, run_des
from algorithms.rc4 import DEFAULT_KEY_HEX as RC4_KEY, DEFAULT_PLAINTEXT_HEX as RC4_PT, run_rc4
from algorithms.rsa import DEFAULT_KEY_HEX as RSA_KEY, DEFAULT_PLAINTEXT_HEX as RSA_PT, run_rsa
from algorithms.sha1 import DEFAULT_KEY_HEX as SHA1_KEY, DEFAULT_PLAINTEXT_HEX as SHA1_PT, run_sha1
from gui.animator import AnimationEngine
from gui.sound import SoundEngine
from gui.themes import THEMES, ThemePalette, blend_hex
from gui.translations import UI_LABELS_AR, get_step_theory
from gui.utilities import open_benchmarks, open_key_generator, open_settings
from gui.visualizer import CryptoVisualizerCanvas


ALG_SPECS: List[Dict[str, object]] = [
    {
        "id": "DES",
        "subtitle": "Block Cipher",
        "runner": run_des,
        "default_pt": DES_PT,
        "default_key": DES_KEY,
    },
    {
        "id": "SHA-1",
        "subtitle": "Hash Function",
        "runner": run_sha1,
        "default_pt": SHA1_PT,
        "default_key": SHA1_KEY,
    },
    {
        "id": "RSA",
        "subtitle": "Asymmetric Cipher",
        "runner": run_rsa,
        "default_pt": RSA_PT,
        "default_key": RSA_KEY,
    },
    {
        "id": "RC4",
        "subtitle": "Stream Cipher",
        "runner": run_rc4,
        "default_pt": RC4_PT,
        "default_key": RC4_KEY,
    },
    {
        "id": "ChaCha20",
        "subtitle": "Stream Cipher",
        "runner": run_chacha20,
        "default_pt": CC20_PT[:32],
        "default_key": CC20_KEY,
    },
]

ALG_MAP: Dict[str, Dict[str, object]] = {spec["id"]: spec for spec in ALG_SPECS}  # type: ignore[misc]


class CryptoToolSuiteApp:
    """Main controller & neon workbench GUI for CryptoTool Suite."""

    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title("CryptoTool Suite v1.5.2 • Cryptographic Visualizer & Workbench")
        self.root.geometry("1380x840")
        self.root.minsize(1160, 720)

        self.theme_idx: int = 0
        self.theme: ThemePalette = THEMES[0]
        self.sound = SoundEngine()
        self.animator = AnimationEngine(self.root)

        self.current_alg: str = "DES"
        self.mode: str = "encrypt"
        self.lang: str = "en"
        self.pt_is_hex: bool = True
        self.key_is_hex: bool = True
        self.instant_mode: bool = False
        self.auto_play: bool = False
        self.motion_blur: bool = True
        self.muted: bool = False

        self.result: Optional[AlgorithmResult] = None
        self.current_step_idx: int = 0
        self.current_substep: int = 0
        self.selected_sbox: Optional[int] = None
        self.scramble_ticks: int = 0
        self.title_decode_ticks: int = 0
        self.title_target_text: str = ""

        self.pt_var = tk.StringVar(value=DES_PT)
        self.key_var = tk.StringVar(value=DES_KEY)
        self.pt_bin_var = tk.StringVar()
        self.key_bin_var = tk.StringVar()
        self.speed_var = tk.DoubleVar(value=1.5)
        self.speed_label_var = tk.StringVar(value="Speed: 1.5x (Smooth Flow)")
        self.instant_var = tk.BooleanVar(value=False)

        self.step_title_var = tk.StringVar(value="")
        self.breadcrumb_var = tk.StringVar(value="")
        self.output_title_var = tk.StringVar(value="Ciphertext (Hex):")
        self.output_hex_var = tk.StringVar(value="-- PENDING --")
        self.output_bin_var = tk.StringVar(value="...")

        self._build_layout()
        self._bind_events()
        self.canvas.on_click_sound = self.sound.play_step
        self._select_algorithm("DES", initial_step=0, with_wipe=False)
        self.animator.start_loop(self._on_animation_tick)

    # ------------------------------------------------------------------
    # LAYOUT CONSTRUCTION
    # ------------------------------------------------------------------
    def _build_layout(self) -> None:
        self.root.configure(bg=self.theme.bg_root)

        # Outer 2-column split: Sidebar (left) | Main Area (right)
        self.sidebar = tk.Frame(self.root, width=236, bg=self.theme.bg_sidebar, highlightbackground=self.theme.border, highlightthickness=1)
        self.sidebar.pack(side="left", fill="y")
        self.sidebar.pack_propagate(False)

        self.main_area = tk.Frame(self.root, bg=self.theme.bg_root)
        self.main_area.pack(side="right", fill="both", expand=True)

        self._build_sidebar()
        self._build_topbar()
        self._build_workspace()

    def _build_sidebar(self) -> None:
        th = self.theme
        # Brand header
        self.brand_frame = tk.Frame(self.sidebar, bg=th.bg_sidebar)
        self.brand_frame.pack(fill="x", padx=14, pady=(14, 10))
        self.logo_canvas = tk.Canvas(self.brand_frame, width=42, height=42, bg=th.bg_sidebar, highlightthickness=0)
        self.logo_canvas.pack(side="left")
        self._draw_logo()

        self.title_box = tk.Frame(self.brand_frame, bg=th.bg_sidebar)
        self.title_box.pack(side="left", padx=10)
        self.brand_lbl1 = tk.Label(self.title_box, text="CryptoTool", bg=th.bg_sidebar, fg=th.text_primary, font=("Segoe UI", 13, "bold"))
        self.brand_lbl1.pack(anchor="w")
        self.brand_lbl2 = tk.Label(self.title_box, text="Suite", bg=th.bg_sidebar, fg=th.accent_cyan, font=("Segoe UI", 12, "bold"))
        self.brand_lbl2.pack(anchor="w")

        # ALGORITHMS section
        self.alg_header = tk.Label(self.sidebar, text="ALGORITHMS", bg=th.bg_sidebar, fg=th.text_muted, font=("Segoe UI", 8, "bold"))
        self.alg_header.pack(anchor="w", padx=16, pady=(6, 6))

        self.alg_buttons_frame = tk.Frame(self.sidebar, bg=th.bg_sidebar)
        self.alg_buttons_frame.pack(fill="x", padx=10)
        self.sidebar_alg_items: Dict[str, Tuple[tk.Frame, tk.Label, tk.Label, tk.Label]] = {}
        for spec in ALG_SPECS:
            aid = str(spec["id"])
            sub = str(spec["subtitle"])
            card = tk.Frame(self.alg_buttons_frame, bg=th.bg_sidebar, highlightbackground=th.bg_sidebar, highlightthickness=1, cursor="hand2")
            card.pack(fill="x", pady=2)
            inner = tk.Frame(card, bg=th.bg_sidebar)
            inner.pack(fill="x", padx=8, pady=5)
            lbl_name = tk.Label(inner, text=aid, bg=th.bg_sidebar, fg=th.text_primary, font=("Segoe UI", 9, "bold"))
            lbl_name.pack(anchor="w")
            lbl_sub = tk.Label(inner, text=sub, bg=th.bg_sidebar, fg=th.text_muted, font=("Segoe UI", 7))
            lbl_sub.pack(anchor="w")
            dot = tk.Label(card, text="●", bg=th.bg_sidebar, fg=th.bg_sidebar, font=("Segoe UI", 9))
            dot.place(relx=0.90, rely=0.5, anchor="center")

            for w in (card, inner, lbl_name, lbl_sub, dot):
                w.bind("<Button-1>", lambda _e, a=aid: self._select_algorithm(a))
                w.bind("<Enter>", lambda _e, c=card, a=aid: self._on_alg_hover(c, a, True))
                w.bind("<Leave>", lambda _e, c=card, a=aid: self._on_alg_hover(c, a, False))
            self.sidebar_alg_items[aid] = (card, lbl_name, lbl_sub, dot)

        # GUIDED WORKFLOW STEPS section
        self.steps_header = tk.Label(self.sidebar, text="GUIDED WORKFLOW STEPS", bg=th.bg_sidebar, fg=th.text_muted, font=("Segoe UI", 8, "bold"))
        self.steps_header.pack(anchor="w", padx=16, pady=(14, 6))

        self.steps_container = tk.Frame(self.sidebar, bg=th.bg_sidebar)
        self.steps_container.pack(fill="both", expand=True, padx=10)

        # UTILITIES section at bottom
        self.util_frame = tk.Frame(self.sidebar, bg=th.bg_sidebar)
        self.util_frame.pack(side="bottom", fill="x", padx=10, pady=12)
        self.util_header = tk.Label(self.util_frame, text="UTILITIES", bg=th.bg_sidebar, fg=th.text_muted, font=("Segoe UI", 8, "bold"))
        self.util_header.pack(anchor="w", padx=6, pady=(0, 4))

        self.util_btns: List[tk.Button] = []
        for label, cmd in (
            ("🔑  Key Generator", self._open_keygen),
            ("📈  Benchmarks", self._open_bench),
            ("⚙   Settings", self._open_settings),
        ):
            btn = tk.Button(
                self.util_frame, text=label, command=cmd, anchor="w",
                bg=th.bg_sidebar, fg=th.text_secondary, activebackground=th.bg_card,
                activeforeground=th.accent_cyan, relief="flat", bd=0,
                font=("Segoe UI", 9), padx=10, pady=5, cursor="hand2",
            )
            btn.pack(fill="x", pady=1)
            self.util_btns.append(btn)

    def _draw_logo(self) -> None:
        th = self.theme
        self.logo_canvas.delete("all")
        self.logo_canvas.configure(bg=th.bg_sidebar)
        self.logo_canvas.create_polygon(21, 3, 37, 10, 35, 27, 21, 39, 7, 27, 5, 10, smooth=True, fill=th.bg_card, outline=th.accent_cyan, width=2)
        self.logo_canvas.create_oval(15, 13, 27, 25, outline=th.accent_purple, width=2)
        self.logo_canvas.create_line(21, 25, 21, 32, fill=th.accent_cyan, width=2)

    def _build_topbar(self) -> None:
        th = self.theme
        self.topbar = tk.Frame(self.main_area, bg=th.bg_topbar, highlightbackground=th.border, highlightthickness=1)
        self.topbar.pack(fill="x", padx=10, pady=(10, 6))

        # Row 1: Algorithm Tabs + Theme Switcher + Instant Mode + Mute
        self.row1 = tk.Frame(self.topbar, bg=th.bg_topbar)
        self.row1.pack(fill="x", padx=12, pady=(8, 6))

        self.tabs_frame = tk.Frame(self.row1, bg=th.bg_topbar)
        self.tabs_frame.pack(side="left")
        self.top_tab_btns: Dict[str, tk.Button] = {}
        for spec in ALG_SPECS:
            aid = str(spec["id"])
            btn = tk.Button(
                self.tabs_frame, text=aid, command=lambda a=aid: self._select_algorithm(a),
                bg=th.bg_card, fg=th.text_secondary, relief="flat", bd=0,
                font=("Segoe UI", 9, "bold"), padx=12, pady=5, cursor="hand2",
            )
            btn.pack(side="left", padx=3)
            self.top_tab_btns[aid] = btn

        # Right side of Row 1: Sound Mute, Instant Mode, Encrypt/Decrypt Toggle, Theme Switcher
        self.mute_btn = tk.Button(
            self.row1, text="🔊 Sound", command=self._toggle_mute,
            bg=th.bg_card, fg=th.text_secondary, relief="flat",
            font=("Segoe UI", 8, "bold"), padx=10, pady=5, cursor="hand2",
        )
        self.mute_btn.pack(side="right", padx=(6, 0))

        self.instant_chip = tk.Checkbutton(
            self.row1, text="⚡ Instant Mode", variable=self.instant_var,
            command=self._on_instant_toggle,
            bg=th.bg_card, fg=th.accent_amber, selectcolor=th.bg_input,
            activebackground=th.bg_card, activeforeground=th.accent_amber,
            font=("Segoe UI", 8, "bold"), padx=10, pady=4, relief="flat", indicatoron=False, cursor="hand2",
        )
        self.instant_chip.pack(side="right", padx=6)

        self.mode_btn = tk.Button(
            self.row1, text="🔒 Mode: Encrypt", command=self._toggle_mode,
            bg=blend_hex(th.bg_card, th.accent_emerald, 0.22), fg=th.accent_emerald,
            relief="flat", highlightbackground=th.accent_emerald, highlightthickness=1,
            font=("Segoe UI", 8, "bold"), padx=10, pady=4, cursor="hand2",
        )
        self.mode_btn.pack(side="right", padx=6)

        self.theme_btn_frame = tk.Frame(self.row1, bg=th.bg_card, highlightbackground=th.border_glow, highlightthickness=1, cursor="hand2")
        self.theme_btn_frame.pack(side="right", padx=6)
        self.theme_lbl = tk.Label(
            self.theme_btn_frame, text=f"🎨 Theme: {th.name} (Click)",
            bg=th.bg_card, fg=th.text_primary, font=("Segoe UI", 8, "bold"), padx=8, pady=5, cursor="hand2",
        )
        self.theme_lbl.pack(side="left")
        self.swatch_labels: List[tk.Label] = []
        for sw in th.swatches:
            sl = tk.Label(self.theme_btn_frame, text="  ", bg=sw, font=("Segoe UI", 7), cursor="hand2")
            sl.pack(side="left", padx=1, pady=4)
            sl.bind("<Button-1>", lambda _e: self._cycle_theme())
            self.swatch_labels.append(sl)
        self.theme_btn_frame.bind("<Button-1>", lambda _e: self._cycle_theme())
        self.theme_lbl.bind("<Button-1>", lambda _e: self._cycle_theme())

        # Row 2: Plaintext, Key/Seed, Execution Buttons, Speed Slider + Motion Blur
        self.row2 = tk.Frame(self.topbar, bg=th.bg_topbar)
        self.row2.pack(fill="x", padx=12, pady=(2, 10))

        # Plaintext / Input block
        self.pt_box = tk.Frame(self.row2, bg=th.bg_topbar)
        self.pt_box.pack(side="left", padx=(0, 8))
        self.pt_head = tk.Frame(self.pt_box, bg=th.bg_topbar)
        self.pt_head.pack(fill="x")
        self.pt_title_lbl = tk.Label(self.pt_head, text="Plaintext", bg=th.bg_topbar, fg=th.text_secondary, font=("Segoe UI", 8, "bold"))
        self.pt_title_lbl.pack(side="left")
        self.pt_fmt_btn = tk.Button(self.pt_head, text="Hex", command=self._toggle_pt_format, bg=th.bg_card, fg=th.accent_cyan, relief="flat", font=("Segoe UI", 7, "bold"), padx=6, pady=0, cursor="hand2")
        self.pt_fmt_btn.pack(side="right")
        self.pt_entry = tk.Entry(self.pt_box, textvariable=self.pt_var, width=20, bg=th.bg_input, fg=th.text_primary, insertbackground=th.accent_cyan, font=("Consolas", 10, "bold"), relief="flat", highlightbackground=th.border_glow, highlightthickness=1)
        self.pt_entry.pack(ipady=5, pady=2)
        self.pt_bin_lbl = tk.Label(self.pt_box, textvariable=self.pt_bin_var, bg=th.bg_topbar, fg=th.text_muted, font=("Consolas", 7), anchor="w", width=26)
        self.pt_bin_lbl.pack(anchor="w")

        # Key block
        self.key_box = tk.Frame(self.row2, bg=th.bg_topbar)
        self.key_box.pack(side="left", padx=(0, 10))
        self.key_head = tk.Frame(self.key_box, bg=th.bg_topbar)
        self.key_head.pack(fill="x")
        self.key_title_lbl = tk.Label(self.key_head, text="Key / Seed", bg=th.bg_topbar, fg=th.text_secondary, font=("Segoe UI", 8, "bold"))
        self.key_title_lbl.pack(side="left")
        self.key_fmt_btn = tk.Button(self.key_head, text="Hex", command=self._toggle_key_format, bg=th.bg_card, fg=th.accent_purple, relief="flat", font=("Segoe UI", 7, "bold"), padx=6, pady=0, cursor="hand2")
        self.key_fmt_btn.pack(side="right")
        self.key_entry = tk.Entry(self.key_box, textvariable=self.key_var, width=20, bg=th.bg_input, fg=th.text_primary, insertbackground=th.accent_purple, font=("Consolas", 10, "bold"), relief="flat", highlightbackground=th.border_glow, highlightthickness=1)
        self.key_entry.pack(ipady=5, pady=2)
        self.key_bin_lbl = tk.Label(self.key_box, textvariable=self.key_bin_var, bg=th.bg_topbar, fg=th.text_muted, font=("Consolas", 7), anchor="w", width=26)
        self.key_bin_lbl.pack(anchor="w")

        # Control Buttons
        self.btns_frame = tk.Frame(self.row2, bg=th.bg_topbar)
        self.btns_frame.pack(side="left", padx=2)
        self.btn_start = tk.Button(self.btns_frame, text="▶ Start\n(Step 1)", command=self._on_start, bg=th.btn_start, fg="#FFFFFF", relief="flat", font=("Segoe UI", 8, "bold"), padx=9, pady=5, cursor="hand2")
        self.btn_start.pack(side="left", padx=2)
        self.btn_prev = tk.Button(self.btns_frame, text="⏮ Prev", command=self._on_prev_step, bg=th.bg_card, fg=th.text_primary, relief="flat", font=("Segoe UI", 8, "bold"), padx=9, pady=10, cursor="hand2")
        self.btn_prev.pack(side="left", padx=2)
        self.btn_next = tk.Button(self.btns_frame, text="⏭ Next", command=self._on_next_step, bg=th.btn_next, fg="#FFFFFF", relief="flat", font=("Segoe UI", 8, "bold"), padx=9, pady=10, cursor="hand2")
        self.btn_next.pack(side="left", padx=2)
        self.btn_auto = tk.Button(self.btns_frame, text="▶ Auto\nPlay", command=self._on_auto_toggle, bg=th.bg_card, fg=th.accent_cyan, relief="flat", font=("Segoe UI", 8, "bold"), padx=9, pady=5, cursor="hand2")
        self.btn_auto.pack(side="left", padx=2)
        self.btn_instant = tk.Button(self.btns_frame, text="⚡ Instant\nEncrypt", command=self._on_instant_encrypt, bg=th.btn_instant, fg="#FFFFFF", relief="flat", font=("Segoe UI", 8, "bold"), padx=9, pady=5, cursor="hand2")
        self.btn_instant.pack(side="left", padx=2)
        self.btn_pause = tk.Button(self.btns_frame, text="⏸ Pause", command=self._on_pause_toggle, bg=th.bg_card, fg=th.text_primary, relief="flat", font=("Segoe UI", 8, "bold"), padx=8, pady=10, cursor="hand2")
        self.btn_pause.pack(side="left", padx=2)
        self.btn_reset = tk.Button(self.btns_frame, text="↺ Reset", command=self._on_reset, bg=th.bg_card, fg=th.text_primary, relief="flat", font=("Segoe UI", 8, "bold"), padx=8, pady=10, cursor="hand2")
        self.btn_reset.pack(side="left", padx=2)

        for b in (self.btn_start, self.btn_prev, self.btn_next, self.btn_auto, self.btn_instant, self.btn_pause, self.btn_reset, self.mode_btn, self.mute_btn):
            self._bind_button_hover(b)

        # Animation Speed Slider + Motion Blur toggle
        self.spd_box = tk.Frame(self.row2, bg=th.bg_topbar)
        self.spd_box.pack(side="right", padx=(8, 0))
        self.spd_title_lbl = tk.Label(self.spd_box, text="Animation Speed", bg=th.bg_topbar, fg=th.text_primary, font=("Segoe UI", 8, "bold"))
        self.spd_title_lbl.pack(anchor="center")
        self.speed_scale = tk.Scale(
            self.spd_box, from_=0.5, to=4.0, resolution=0.1, orient="horizontal",
            variable=self.speed_var, command=self._on_speed_change, showvalue=False,
            bg=th.bg_topbar, fg=th.accent_cyan, troughcolor=th.bg_input,
            highlightthickness=0, sliderlength=14, length=125,
        )
        self.speed_scale.pack()
        self.spd_val_lbl = tk.Label(self.spd_box, textvariable=self.speed_label_var, bg=th.bg_topbar, fg=th.text_secondary, font=("Segoe UI", 7))
        self.spd_val_lbl.pack()
        self.blur_btn = tk.Button(
            self.spd_box, text="✨ Motion Blur: ON", command=self._toggle_motion_blur,
            bg=th.bg_card, fg=th.accent_cyan, relief="flat", font=("Segoe UI", 7, "bold"), padx=8, pady=2, cursor="hand2",
        )
        self.blur_btn.pack(pady=(2, 0))

    def _build_workspace(self) -> None:
        th = self.theme
        # Step Header Row
        self.header_strip = tk.Frame(self.main_area, bg=th.bg_root)
        self.header_strip.pack(fill="x", padx=12, pady=(2, 4))
        self.step_title_lbl = tk.Label(self.header_strip, textvariable=self.step_title_var, bg=th.bg_root, fg=th.text_primary, font=("Segoe UI", 12, "bold"))
        self.step_title_lbl.pack(side="left")
        self.breadcrumb_lbl = tk.Label(self.header_strip, textvariable=self.breadcrumb_var, bg=th.bg_card, fg=th.text_secondary, font=("Segoe UI", 8), padx=10, pady=4)
        self.breadcrumb_lbl.pack(side="right")

        # Body Split: Center Canvas | Right Info Panel
        self.body_frame = tk.Frame(self.main_area, bg=th.bg_root)
        self.body_frame.pack(fill="both", expand=True, padx=10, pady=(0, 10))

        self.canvas = CryptoVisualizerCanvas(self.body_frame, th)
        self.canvas.pack(side="left", fill="both", expand=True, padx=(0, 8))

        self.right_panel = tk.Frame(self.body_frame, width=305, bg=th.bg_root)
        self.right_panel.pack(side="right", fill="y")
        self.right_panel.pack_propagate(False)

        # Card 1: THEORY EXPLANATION
        self.theory_card = tk.Frame(self.right_panel, bg=th.bg_panel, highlightbackground=th.border, highlightthickness=1)
        self.theory_card.pack(fill="both", expand=True, pady=(0, 8))
        self.theory_hdr_row = tk.Frame(self.theory_card, bg=th.bg_panel)
        self.theory_hdr_row.pack(fill="x", padx=12, pady=(10, 4))
        self.theory_hdr_lbl = tk.Label(self.theory_hdr_row, text="THEORY EXPLANATION", bg=th.bg_panel, fg=th.text_muted, font=("Segoe UI", 8, "bold"))
        self.theory_hdr_lbl.pack(side="left")
        self.lang_btn = tk.Button(
            self.theory_hdr_row, text="🌐 العربية", command=self._toggle_language,
            bg=th.bg_card, fg=th.accent_cyan, relief="flat", highlightbackground=th.border_glow, highlightthickness=1,
            font=("Segoe UI", 7, "bold"), padx=8, pady=2, cursor="hand2",
        )
        self.lang_btn.pack(side="right")
        self._bind_button_hover(self.lang_btn)
        self.theory_title_lbl = tk.Label(self.theory_card, text="", bg=th.bg_panel, fg=th.accent_cyan, font=("Segoe UI", 10, "bold"), wraplength=275, justify="left")
        self.theory_title_lbl.pack(anchor="w", padx=12, pady=(0, 6))
        self.theory_body_lbl = tk.Label(self.theory_card, text="", bg=th.bg_panel, fg=th.text_primary, font=("Segoe UI", 8), wraplength=275, justify="left")
        self.theory_body_lbl.pack(anchor="w", padx=12)

        self.substep_label = tk.Label(self.theory_card, text="Rounds / Sub-steps:", bg=th.bg_panel, fg=th.text_secondary, font=("Segoe UI", 8, "bold"))
        self.substep_label.pack(anchor="w", padx=12, pady=(10, 4))
        self.substep_grid = tk.Frame(self.theory_card, bg=th.bg_panel)
        self.substep_grid.pack(fill="x", padx=12, pady=(0, 8))

        # Card 2: EXECUTION CONTROLS
        self.exec_card = tk.Frame(self.right_panel, bg=th.bg_panel, highlightbackground=th.border, highlightthickness=1)
        self.exec_card.pack(fill="x", pady=(0, 8))
        self.exec_hdr_lbl = tk.Label(self.exec_card, text="EXECUTION CONTROLS", bg=th.bg_panel, fg=th.text_muted, font=("Segoe UI", 8, "bold"))
        self.exec_hdr_lbl.pack(anchor="w", padx=12, pady=(8, 4))
        self.exec_chk = tk.Checkbutton(
            self.exec_card, text="Skip step-by-step animation (Instant Encrypt)",
            variable=self.instant_var, command=self._on_instant_toggle,
            bg=th.bg_panel, fg=th.text_primary, selectcolor=th.bg_input,
            activebackground=th.bg_panel, font=("Segoe UI", 8), wraplength=260, justify="left",
        )
        self.exec_chk.pack(anchor="w", padx=10, pady=(0, 6))
        self.exec_full_btn = tk.Button(
            self.exec_card, text="⚡ Execute Entire Algorithm", command=self._on_instant_encrypt,
            bg=th.bg_card, fg=th.accent_amber, relief="flat", highlightbackground=th.border_glow, highlightthickness=1,
            font=("Segoe UI", 8, "bold"), pady=6, cursor="hand2",
        )
        self.exec_full_btn.pack(fill="x", padx=12, pady=(0, 10))

        # Card 3: LIVE OUTPUT
        self.output_card = tk.Frame(self.right_panel, bg=th.bg_panel, highlightbackground=th.border, highlightthickness=1)
        self.output_card.pack(fill="x")
        self.output_hdr_lbl = tk.Label(self.output_card, text="LIVE OUTPUT", bg=th.bg_panel, fg=th.text_muted, font=("Segoe UI", 8, "bold"))
        self.output_hdr_lbl.pack(anchor="w", padx=12, pady=(8, 4))
        self.output_sub_lbl = tk.Label(self.output_card, textvariable=self.output_title_var, bg=th.bg_panel, fg=th.text_secondary, font=("Segoe UI", 8, "bold"))
        self.output_sub_lbl.pack(anchor="w", padx=12)
        self.output_hex_lbl = tk.Label(self.output_card, textvariable=self.output_hex_var, bg=th.bg_panel, fg=th.accent_emerald, font=("Consolas", 9, "bold"), wraplength=275, justify="left")
        self.output_hex_lbl.pack(anchor="w", padx=12, pady=(2, 6))

        self.bin_box = tk.Frame(self.output_card, bg=th.bg_input, highlightbackground=th.border, highlightthickness=1)
        self.bin_box.pack(fill="x", padx=12, pady=(0, 8))
        self.output_bin_lbl = tk.Label(self.bin_box, textvariable=self.output_bin_var, bg=th.bg_input, fg=th.accent_cyan, font=("Consolas", 8), wraplength=260, justify="left", padx=8, pady=6)
        self.output_bin_lbl.pack(anchor="w")

        self.out_actions = tk.Frame(self.output_card, bg=th.bg_panel)
        self.out_actions.pack(fill="x", padx=12, pady=(0, 10))
        self.copy_out_btn = tk.Button(
            self.out_actions, text="📋 Copy Hex", command=self._copy_final_output,
            bg=th.bg_card, fg=th.accent_cyan, relief="flat", font=("Segoe UI", 8, "bold"), padx=10, pady=4, cursor="hand2",
        )
        self.copy_out_btn.pack(side="left", fill="x", expand=True, padx=(0, 4))
        self.send_dec_btn = tk.Button(
            self.out_actions, text="⇄ Test Decrypt", command=self._send_output_to_decrypt,
            bg=th.bg_card, fg=th.accent_amber, relief="flat", font=("Segoe UI", 8, "bold"), padx=10, pady=4, cursor="hand2",
        )
        self.send_dec_btn.pack(side="left", fill="x", expand=True, padx=(4, 0))
        self._bind_button_hover(self.copy_out_btn)
        self._bind_button_hover(self.send_dec_btn)

    def _bind_events(self) -> None:
        self.pt_var.trace_add("write", lambda *_: self._refresh_input_previews())
        self.key_var.trace_add("write", lambda *_: self._refresh_input_previews())
        self.pt_entry.bind("<Return>", lambda _e: self._on_start())
        self.key_entry.bind("<Return>", lambda _e: self._on_start())
        self.root.bind("<Right>", lambda _e: self._on_next_step() if self.root.focus_get() not in (self.pt_entry, self.key_entry) else None)
        self.root.bind("<Left>", lambda _e: self._on_prev_step() if self.root.focus_get() not in (self.pt_entry, self.key_entry) else None)
        self.root.bind("<space>", lambda _e: self._on_pause_toggle() if self.root.focus_get() not in (self.pt_entry, self.key_entry) else None)
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

    def _on_close(self) -> None:
        self.animator.stop_loop()
        self.root.destroy()

    # ------------------------------------------------------------------
    # ALGORITHM EXECUTION & STEP NAVIGATION
    # ------------------------------------------------------------------
    def _select_algorithm(self, alg_id: str, initial_step: int = 0, with_wipe: bool = True) -> None:
        self.current_alg = alg_id
        spec = ALG_MAP[alg_id]
        self.pt_var.set(str(spec["default_pt"]))
        self.key_var.set(str(spec["default_key"]))
        self.pt_is_hex = True
        self.key_is_hex = True
        self.pt_fmt_btn.configure(text="Hex")
        self.key_fmt_btn.configure(text="Hex")
        self.selected_sbox = None
        self.canvas.set_selected_sbox(None)
        if self.mode != "encrypt":
            self.mode = "encrypt"
            self._refresh_mode_button()
        self._refresh_input_previews()
        self._compute_trace()
        self.current_step_idx = min(initial_step, len(self.result.steps) - 1) if self.result else 0
        self.current_substep = 0
        self._refresh_alg_indicators()
        self._render_current_step(animate=True)
        if with_wipe:
            self.sound.play_swap()
            self.canvas.trigger_alg_switch_wipe()
            self.title_decode_ticks = 10
            self._animate_sidebar_cascade()

    def _compute_trace(self) -> None:
        spec = ALG_MAP[self.current_alg]
        runner: Callable[..., AlgorithmResult] = spec["runner"]  # type: ignore[assignment]
        self.result = runner(
            self.pt_var.get(),
            self.key_var.get(),
            is_hex=self.pt_is_hex,
            is_key_hex=self.key_is_hex,
            mode=self.mode,
        )

    def _refresh_input_previews(self) -> None:
        th = self.theme
        spec = ALG_MAP[self.current_alg]
        raw_pt = self.pt_var.get()
        if self.pt_is_hex and not is_valid_hex(raw_pt):
            self.pt_entry.configure(highlightbackground=th.accent_pink, highlightcolor=th.accent_pink)
            self.pt_bin_lbl.configure(fg=th.accent_pink)
            self.pt_bin_var.set("⚠ Invalid Hex (use 0-9, A-F)")
        else:
            self.pt_entry.configure(highlightbackground=th.border_glow, highlightcolor=th.accent_cyan)
            self.pt_bin_lbl.configure(fg=th.text_muted)
            pt_b = parse_input_to_bytes(raw_pt, is_hex=self.pt_is_hex, default_bytes=bytes.fromhex(str(spec["default_pt"])))
            self.pt_bin_var.set(bytes_to_bin(pt_b, limit_bytes=4))

        raw_key = self.key_var.get()
        if self.current_alg == "RSA":
            self.key_entry.configure(highlightbackground=th.border_glow)
            self.key_bin_lbl.configure(fg=th.text_muted)
            self.key_bin_var.set(f"Params: {raw_key[:26]}")
        elif self.current_alg == "SHA-1":
            self.key_entry.configure(highlightbackground=th.border_glow)
            self.key_bin_lbl.configure(fg=th.text_muted)
            self.key_bin_var.set("Unkeyed Hash Function")
        elif self.key_is_hex and not is_valid_hex(raw_key):
            self.key_entry.configure(highlightbackground=th.accent_pink, highlightcolor=th.accent_pink)
            self.key_bin_lbl.configure(fg=th.accent_pink)
            self.key_bin_var.set("⚠ Invalid Hex Key (0-9, A-F)")
        else:
            self.key_entry.configure(highlightbackground=th.border_glow, highlightcolor=th.accent_purple)
            self.key_bin_lbl.configure(fg=th.text_muted)
            k_b = parse_input_to_bytes(raw_key, is_hex=self.key_is_hex, default_bytes=b"\x00")
            self.key_bin_var.set(bytes_to_bin(k_b, limit_bytes=4))

    def _on_start(self) -> None:
        self._flash_widget(self.btn_start, self.theme.accent_cyan)
        self._compute_trace()
        self.current_step_idx = 0
        self.current_substep = 0
        self.animator.set_paused(False)
        self.btn_pause.configure(text="⏸ Pause")
        self.sound.play_step()
        if self.instant_var.get():
            self._on_instant_encrypt()
        else:
            self._render_current_step(animate=True)

    def _on_prev_step(self) -> None:
        if not self.result:
            self._compute_trace()
        assert self.result is not None
        self._flash_widget(self.btn_prev, self.theme.accent_cyan)
        if self.current_step_idx > 0:
            self.current_step_idx -= 1
            self.current_substep = 0
            self.sound.play_step()
            self._render_current_step(animate=True)
        else:
            self.sound.play_step()
            self.animator.trigger_step_transition(0.8)

    def _on_next_step(self) -> None:
        if not self.result:
            self._compute_trace()
        assert self.result is not None
        self._flash_widget(self.btn_next, self.theme.accent_cyan)
        cur_step = self.result.steps[self.current_step_idx]
        if self.current_step_idx < len(self.result.steps) - 1:
            self.current_step_idx += 1
            self.current_substep = 0
            if self.current_step_idx == len(self.result.steps) - 1:
                self.sound.play_complete()
                if self.auto_play:
                    self._set_auto_play(False)
            else:
                self.sound.play_swap() if "swap" in cur_step.step_id or "shift" in cur_step.step_id else self.sound.play_step()
            self._render_current_step(animate=True)
        else:
            if self.auto_play:
                self._set_auto_play(False)
            self.sound.play_complete()
            self.animator.trigger_step_transition(1.0)

    def _on_auto_toggle(self) -> None:
        self._flash_widget(self.btn_auto, self.theme.accent_emerald)
        self._set_auto_play(not self.auto_play)

    def _set_auto_play(self, enabled: bool) -> None:
        self.auto_play = enabled
        self.animator.set_auto_play(enabled, on_advance=self._on_next_step)
        th = self.theme
        if enabled:
            self.animator.set_paused(False)
            self.btn_pause.configure(text="⏸ Pause")
            new_bg = blend_hex(th.bg_card, th.accent_emerald, 0.30)
            self.btn_auto._base_bg = new_bg  # type: ignore[attr-defined]
            self.btn_auto.configure(text="⏹ Stop\nAuto", bg=new_bg, fg=th.accent_emerald)
            if self.result and self.current_step_idx >= len(self.result.steps) - 1:
                self._on_start()
        else:
            self.btn_auto._base_bg = th.bg_card  # type: ignore[attr-defined]
            self.btn_auto.configure(text="▶ Auto\nPlay", bg=th.bg_card, fg=th.accent_cyan)

    def _on_instant_encrypt(self) -> None:
        self._flash_widget(self.btn_instant, self.theme.accent_amber)
        self._set_auto_play(False)
        self._compute_trace()
        if not self.result:
            return
        self.current_step_idx = len(self.result.steps) - 1
        self.current_substep = 0
        self.animator.complete_immediately()
        self.scramble_ticks = 14
        self.sound.play_complete()
        self._render_current_step(animate=False)

    def _on_pause_toggle(self) -> None:
        paused = not self.animator.paused
        self.animator.set_paused(paused)
        self.btn_pause.configure(text="▶ Resume" if paused else "⏸ Pause")

    def _on_reset(self) -> None:
        self._flash_widget(self.btn_reset, self.theme.accent_cyan)
        self._set_auto_play(False)
        self.animator.set_paused(False)
        self.btn_pause.configure(text="⏸ Pause")
        self._compute_trace()
        self.current_step_idx = 0
        self.current_substep = 0
        self.sound.play_step()
        self._render_current_step(animate=True)

    def _jump_to_step(self, idx: int) -> None:
        if not self.result:
            return
        self.current_step_idx = max(0, min(len(self.result.steps) - 1, idx))
        self.current_substep = 0
        self.sound.play_step()
        self._render_current_step(animate=True)

    def _select_substep(self, sub_idx: int) -> None:
        self.current_substep = sub_idx
        self.sound.play_swap()
        self.canvas.set_substep(sub_idx)
        self.animator.trigger_step_transition(0.85)
        self._populate_substep_buttons()

    def _select_sbox(self, sbox_idx: Optional[int]) -> None:
        self.selected_sbox = sbox_idx
        self.sound.play_step()
        self.canvas.set_selected_sbox(sbox_idx)
        self._populate_substep_buttons()

    # ------------------------------------------------------------------
    # RENDERING UI PANELS FOR CURRENT STEP
    # ------------------------------------------------------------------
    def _render_current_step(self, animate: bool = True) -> None:
        if not self.result:
            return
        step = self.result.steps[self.current_step_idx]
        self.title_target_text = step.full_title
        if self.title_decode_ticks == 0:
            self.step_title_var.set(step.full_title)
        self.breadcrumb_var.set(step.breadcrumb)
        t_title, t_points = get_step_theory(step, self.lang)
        is_ar = self.lang == "ar"
        self.theory_title_lbl.configure(
            text=t_title,
            justify="right" if is_ar else "left",
        )
        self.theory_title_lbl.pack_configure(anchor="e" if is_ar else "w")
        self.theory_body_lbl.configure(
            text="\n".join(f"• {pt}" for pt in t_points),
            justify="right" if is_ar else "left",
        )
        self.theory_body_lbl.pack_configure(anchor="e" if is_ar else "w")

        if self.current_alg == "SHA-1":
            out_label = "Digest (Hex):"
        elif self.mode == "decrypt":
            out_label = "Recovered Plaintext (Hex):"
        else:
            out_label = "Ciphertext (Hex):"
        self.output_title_var.set(out_label)
        if self.scramble_ticks == 0:
            self.output_hex_var.set(step.live_output_hex)
            self.output_bin_var.set(f"{step.live_output_bin}  [{step.output_status}]")

        self.exec_full_btn.configure(text=f"⚡ Execute Entire Algorithm (Full {self.current_alg})")
        self._populate_workflow_steps()
        self._populate_substep_buttons()

        self.canvas.set_step(step, self.current_substep)
        if animate:
            self.animator.trigger_step_transition(1.1)

    def _populate_workflow_steps(self) -> None:
        th = self.theme
        for child in self.steps_container.winfo_children():
            child.destroy()
        if not self.result:
            return
        self.steps_header.configure(text=f"GUIDED WORKFLOW STEPS ({self.current_alg})")
        total = len(self.result.steps)
        for idx, st in enumerate(self.result.steps):
            is_done = idx < self.current_step_idx
            is_active = idx == self.current_step_idx
            bg = blend_hex(th.bg_sidebar, th.accent_purple, 0.28) if is_active else th.bg_sidebar
            border = th.accent_cyan if is_active else th.bg_sidebar
            row = tk.Frame(self.steps_container, bg=bg, highlightbackground=border, highlightthickness=1, cursor="hand2")
            row.pack(fill="x", pady=1)

            # Vertical glowing progress rail connecting steps
            rail = tk.Canvas(row, width=10, height=22, bg=bg, highlightthickness=0, bd=0)
            rail.pack(side="left", padx=(4, 0))
            if idx > 0:
                top_col = th.accent_emerald if (is_done or is_active) else th.border
                rail.create_line(5, 0, 5, 11, fill=top_col, width=2)
            if idx < total - 1:
                bot_col = th.accent_emerald if is_done else th.border
                rail.create_line(5, 11, 5, 22, fill=bot_col, width=2)
            dot_col = th.accent_emerald if is_done else (th.accent_cyan if is_active else th.text_muted)
            rail.create_oval(2, 8, 8, 14, fill=dot_col, outline="")

            icon_txt = "✓" if is_done else ("▶" if is_active else f"{idx + 1}")
            icon_fg = th.accent_emerald if is_done else (th.accent_cyan if is_active else th.text_muted)
            lbl_icon = tk.Label(row, text=icon_txt, bg=bg, fg=icon_fg, font=("Segoe UI", 8, "bold"), width=2)
            lbl_icon.pack(side="left", padx=(2, 2), pady=4)

            txt_fg = th.active_row_fg if is_active else (th.text_secondary if is_done else th.text_muted)
            lbl_title = tk.Label(row, text=st.short_title, bg=bg, fg=txt_fg, font=("Segoe UI", 8, "bold" if is_active else "normal"), anchor="w")
            lbl_title.pack(side="left", fill="x", expand=True, pady=4)

            hover_bg = blend_hex(th.bg_sidebar, th.accent_cyan, 0.16)
            for w in (row, rail, lbl_icon, lbl_title):
                w.bind("<Button-1>", lambda _e, i=idx: self._jump_to_step(i))
                if not is_active:
                    w.bind("<Enter>", lambda _e, r=row, rl=rail, li=lbl_icon, lt=lbl_title: (r.configure(bg=hover_bg, highlightbackground=th.border_glow), rl.configure(bg=hover_bg), li.configure(bg=hover_bg), lt.configure(bg=hover_bg)))
                    w.bind("<Leave>", lambda _e, r=row, rl=rail, li=lbl_icon, lt=lbl_title, b=bg, br=border: (r.configure(bg=b, highlightbackground=br), rl.configure(bg=b), li.configure(bg=b), lt.configure(bg=b)))

    def _populate_substep_buttons(self) -> None:
        th = self.theme
        for child in self.substep_grid.winfo_children():
            child.destroy()
        if not self.result:
            return
        step = self.result.steps[self.current_step_idx]
        count = step.substeps_count
        if count <= 1:
            self.substep_label.pack_forget()
            self.substep_grid.pack_forget()
            return
        self.substep_label.pack(anchor="w", padx=12, pady=(8, 4))
        self.substep_grid.pack(fill="x", padx=12, pady=(0, 8))

        if step.visual_type in ("des_shifts", "des_pc2", "des_feistel"):
            indices = list(range(16))
            prefix = "K" if step.visual_type in ("des_shifts", "des_pc2") else "R"
            cols = 4
        elif step.visual_type == "sha1_compress":
            indices = [0, 10, 19, 20, 39, 40, 59, 60, 70, 79]
            prefix = "t"
            cols = 5
        elif step.visual_type == "cc20_rounds":
            indices = list(range(10))
            prefix = "DR"
            cols = 5
        else:
            indices = list(range(min(count, 8)))
            prefix = "#"
            cols = 4

        last_row = 0
        for k, val in enumerate(indices):
            r, c = divmod(k, cols)
            last_row = max(last_row, r)
            is_act = self.current_substep == val
            lbl = f"{prefix}{val + (0 if prefix == 't' else 1)}"
            btn = tk.Button(
                self.substep_grid, text=lbl, command=lambda v=val: self._select_substep(v),
                bg=th.accent_purple if is_act else th.bg_card,
                fg="#FFFFFF" if is_act else th.text_secondary,
                relief="flat", font=("Consolas", 7, "bold"), width=5, pady=3, cursor="hand2",
            )
            btn.grid(row=r, column=c, padx=2, pady=2, sticky="ew")

        # Interactive S1..S8 Selector Pills for DES Feistel step
        if step.visual_type == "des_feistel":
            s_hdr = tk.Label(self.substep_grid, text="S-Box Selector (S1–S8):", bg=th.bg_panel, fg=th.accent_cyan, font=("Segoe UI", 7, "bold"))
            s_hdr.grid(row=last_row + 1, column=0, columnspan=cols, sticky="w", pady=(6, 2))
            for s_i in range(8):
                sr, sc = divmod(s_i, 4)
                is_s_act = self.selected_sbox == s_i
                sb_btn = tk.Button(
                    self.substep_grid, text=f"S{s_i + 1}",
                    command=lambda si=s_i: self._select_sbox(None if self.selected_sbox == si else si),
                    bg=th.accent_cyan if is_s_act else th.bg_card,
                    fg=("#FFFFFF" if th.is_light else "#090E1A") if is_s_act else th.text_secondary,
                    relief="flat", font=("Consolas", 7, "bold"), width=5, pady=2, cursor="hand2",
                )
                sb_btn.grid(row=last_row + 2 + sr, column=sc, padx=2, pady=2, sticky="ew")

        for c in range(cols):
            self.substep_grid.grid_columnconfigure(c, weight=1)

    def _refresh_alg_indicators(self) -> None:
        th = self.theme
        for aid, (card, lbl_n, lbl_s, dot) in self.sidebar_alg_items.items():
            active = aid == self.current_alg
            bg = blend_hex(th.bg_sidebar, th.accent_purple, 0.25) if active else th.bg_sidebar
            card.configure(bg=bg, highlightbackground=th.accent_cyan if active else th.bg_sidebar)
            for child in card.winfo_children():
                if isinstance(child, tk.Frame):
                    child.configure(bg=bg)
            lbl_n.configure(bg=bg, fg=th.active_row_fg if active else th.text_primary)
            lbl_s.configure(bg=bg, fg=th.accent_cyan if active else th.text_muted)
            dot.configure(bg=bg, fg=th.accent_cyan if active else bg)

        for aid, btn in self.top_tab_btns.items():
            active = aid == self.current_alg
            btn.configure(
                text=f"{aid} (Active)" if active else aid,
                bg=blend_hex(th.bg_card, th.accent_cyan, 0.22) if active else th.bg_card,
                fg=th.accent_cyan if active else th.text_secondary,
                highlightbackground=th.accent_cyan if active else th.border,
                highlightthickness=1,
            )

    # ------------------------------------------------------------------
    # ANIMATION LOOP & CONTROLS
    # ------------------------------------------------------------------
    def _on_animation_tick(self, progress: float, pulse: float) -> None:
        if self.title_decode_ticks > 0 and self.title_target_text:
            self.title_decode_ticks -= 1
            if self.title_decode_ticks > 0:
                glyphs = "0123456789ABCDEF#"
                chars = [
                    ch if (i % 3 == 0 or ch == " ") else random.choice(glyphs)
                    for i, ch in enumerate(self.title_target_text[:48])
                ]
                self.step_title_var.set("".join(chars))
            else:
                self.step_title_var.set(self.title_target_text)

        if self.scramble_ticks > 0 and self.result:
            self.scramble_ticks -= 1
            if self.scramble_ticks > 0:
                hex_chars = "0123456789ABCDEF"
                target_len = min(32, max(16, len(self.result.final_hex)))
                self.output_hex_var.set("".join(random.choice(hex_chars) for _ in range(target_len)))
                self.output_bin_var.set("".join(random.choice("01 ") for _ in range(28)) + "[Scanning...]")
            else:
                step = self.result.steps[self.current_step_idx]
                self.output_hex_var.set(step.live_output_hex)
                self.output_bin_var.set(f"{step.live_output_bin}  [{step.output_status}]")

        self.canvas.update_animation(progress, pulse, self.motion_blur)

    def _on_alg_hover(self, card: tk.Frame, alg_id: str, entering: bool) -> None:
        if alg_id == self.current_alg:
            return
        th = self.theme
        bg = blend_hex(th.bg_sidebar, th.accent_cyan, 0.14) if entering else th.bg_sidebar
        border = th.accent_cyan if entering else th.bg_sidebar
        card.configure(bg=bg, highlightbackground=border)
        for child in card.winfo_children():
            if isinstance(child, tk.Frame):
                child.configure(bg=bg)
                for lbl in child.winfo_children():
                    lbl.configure(bg=bg)
            elif isinstance(child, tk.Label):
                child.configure(bg=bg, fg=bg if child.cget("text") == "●" else th.text_primary)

    def _bind_button_hover(self, btn: tk.Button) -> None:
        btn._base_bg = btn.cget("bg")  # type: ignore[attr-defined]

        def on_enter(_e: tk.Event) -> None:
            base = getattr(btn, "_base_bg", btn.cget("bg"))
            hover_tint = "#0F172A" if self.theme.is_light else "#FFFFFF"
            btn.configure(bg=blend_hex(base, hover_tint, 0.14))

        def on_leave(_e: tk.Event) -> None:
            base = getattr(btn, "_base_bg", None)
            if base:
                btn.configure(bg=base)

        btn.bind("<Enter>", on_enter)
        btn.bind("<Leave>", on_leave)

    def _flash_widget(self, widget: tk.Widget, flash_color: str) -> None:
        try:
            base = getattr(widget, "_base_bg", widget.cget("bg"))
            widget.configure(bg=blend_hex(base, flash_color, 0.50))

            def restore() -> None:
                if widget.winfo_exists():
                    target = getattr(widget, "_base_bg", base)
                    widget.configure(bg=target)

            self.root.after(110, restore)
        except Exception:
            pass

    def _copy_final_output(self) -> None:
        if not self.result:
            return
        self._flash_widget(self.copy_out_btn, self.theme.accent_emerald)
        self.root.clipboard_clear()
        self.root.clipboard_append(self.result.final_hex)
        self.sound.play_step()
        self.copy_out_btn.configure(text="✓ Copied!")
        self.root.after(1000, lambda: self.copy_out_btn.configure(text="📋 Copy Hex") if self.copy_out_btn.winfo_exists() else None)

    def _send_output_to_decrypt(self) -> None:
        if not self.result or self.current_alg == "SHA-1":
            return
        self._flash_widget(self.send_dec_btn, self.theme.accent_amber)
        self.pt_var.set(self.result.final_hex)
        self.pt_is_hex = True
        self.pt_fmt_btn.configure(text="Hex")
        self.mode = "decrypt" if self.mode == "encrypt" else "encrypt"
        self._refresh_mode_button()
        self._refresh_input_previews()
        self.sound.play_swap()
        self._on_instant_encrypt()

    def _animate_sidebar_cascade(self) -> None:
        th = self.theme
        children = self.steps_container.winfo_children()
        for idx, row in enumerate(children):
            def pulse_row(r: tk.Widget = row, i: int = idx) -> None:
                if not r.winfo_exists():
                    return
                if i != self.current_step_idx:
                    r.configure(highlightbackground=th.accent_cyan)
                    self.root.after(130, lambda: r.configure(highlightbackground=th.bg_sidebar) if r.winfo_exists() else None)
            self.root.after(idx * 35, pulse_row)

    def _toggle_language(self) -> None:
        self.lang = "ar" if self.lang == "en" else "en"
        is_ar = self.lang == "ar"
        self.lang_btn.configure(text="🌐 EN" if is_ar else "🌐 العربية")
        self._flash_widget(self.lang_btn, self.theme.accent_cyan)
        self.sound.play_step()
        self.theory_hdr_lbl.configure(text=UI_LABELS_AR["THEORY EXPLANATION"] if is_ar else "THEORY EXPLANATION")
        self.exec_hdr_lbl.configure(text=UI_LABELS_AR["EXECUTION CONTROLS"] if is_ar else "EXECUTION CONTROLS")
        self.output_hdr_lbl.configure(text=UI_LABELS_AR["LIVE OUTPUT"] if is_ar else "LIVE OUTPUT")
        self.alg_header.configure(text=UI_LABELS_AR["ALGORITHMS"] if is_ar else "ALGORITHMS")
        self.util_header.configure(text=UI_LABELS_AR["UTILITIES"] if is_ar else "UTILITIES")
        self.substep_label.configure(text=UI_LABELS_AR["Rounds / Sub-steps:"] if is_ar else "Rounds / Sub-steps:")
        self._render_current_step(animate=False)

    def _toggle_mode(self) -> None:
        if self.current_alg == "SHA-1":
            self.mode = "encrypt"
            self._refresh_mode_button()
            self._flash_widget(self.mode_btn, self.theme.accent_amber)
            return
        self.mode = "decrypt" if self.mode == "encrypt" else "encrypt"
        self._refresh_mode_button()
        self._flash_widget(self.mode_btn, self.theme.accent_amber)
        self.sound.play_swap()
        self._compute_trace()
        self._render_current_step(animate=True)

    def _refresh_mode_button(self) -> None:
        th = self.theme
        if self.mode == "decrypt":
            new_bg = blend_hex(th.bg_card, th.accent_amber, 0.25)
            self.mode_btn._base_bg = new_bg  # type: ignore[attr-defined]
            self.mode_btn.configure(
                text="🔓 Mode: Decrypt",
                bg=new_bg,
                fg=th.accent_amber,
                highlightbackground=th.accent_amber,
            )
            self.pt_title_lbl.configure(text="Ciphertext Input")
            self.btn_instant.configure(text="⚡ Instant\nDecrypt")
            self.send_dec_btn.configure(text="⇄ Test Encrypt")
        else:
            new_bg = blend_hex(th.bg_card, th.accent_emerald, 0.22)
            self.mode_btn._base_bg = new_bg  # type: ignore[attr-defined]
            self.mode_btn.configure(
                text="🔒 Mode: Encrypt",
                bg=new_bg,
                fg=th.accent_emerald,
                highlightbackground=th.accent_emerald,
            )
            self.pt_title_lbl.configure(text="Plaintext")
            self.btn_instant.configure(text="⚡ Instant\nEncrypt")
            self.send_dec_btn.configure(text="⇄ Test Decrypt")

    def _on_speed_change(self, _val: str) -> None:
        spd = float(self.speed_var.get())
        self.animator.set_speed(spd)
        desc = "Slow Study" if spd < 1.0 else ("Smooth Flow" if spd <= 2.0 else "Turbo")
        self.speed_label_var.set(f"Speed: {spd:.1f}x ({desc})")

    def _on_instant_toggle(self) -> None:
        self.instant_mode = bool(self.instant_var.get())
        if self.instant_mode:
            self._on_instant_encrypt()

    def _toggle_pt_format(self) -> None:
        self.pt_is_hex = not self.pt_is_hex
        self.pt_fmt_btn.configure(text="Hex" if self.pt_is_hex else "Txt")
        self._refresh_input_previews()

    def _toggle_key_format(self) -> None:
        self.key_is_hex = not self.key_is_hex
        self.key_fmt_btn.configure(text="Hex" if self.key_is_hex else "Txt")
        self._refresh_input_previews()

    def _toggle_motion_blur(self) -> None:
        self.motion_blur = not self.motion_blur
        self.animator.set_motion_blur(self.motion_blur)
        self.blur_btn.configure(
            text=f"✨ Motion Blur: {'ON' if self.motion_blur else 'OFF'}",
            fg=self.theme.accent_cyan if self.motion_blur else self.theme.text_muted,
        )

    def _toggle_mute(self) -> None:
        self.muted = not self.muted
        self.sound.set_muted(self.muted)
        self.mute_btn.configure(
            text="🔇 Muted" if self.muted else "🔊 Sound",
            fg=self.theme.accent_pink if self.muted else self.theme.text_secondary,
        )

    def _cycle_theme(self) -> None:
        self.theme_idx = (self.theme_idx + 1) % len(THEMES)
        self.theme = THEMES[self.theme_idx]
        self.sound.play_theme()
        self._apply_theme_everywhere()

    def _apply_theme_everywhere(self) -> None:
        th = self.theme
        self.root.configure(bg=th.bg_root)
        self.sidebar.configure(bg=th.bg_sidebar, highlightbackground=th.border)
        self.brand_frame.configure(bg=th.bg_sidebar)
        self.title_box.configure(bg=th.bg_sidebar)
        self.alg_buttons_frame.configure(bg=th.bg_sidebar)
        self.main_area.configure(bg=th.bg_root)
        self.body_frame.configure(bg=th.bg_root)
        self.topbar.configure(bg=th.bg_topbar, highlightbackground=th.border)
        self.row1.configure(bg=th.bg_topbar)
        self.row2.configure(bg=th.bg_topbar)
        self.tabs_frame.configure(bg=th.bg_topbar)
        self.pt_box.configure(bg=th.bg_topbar)
        self.pt_head.configure(bg=th.bg_topbar)
        self.key_box.configure(bg=th.bg_topbar)
        self.key_head.configure(bg=th.bg_topbar)
        self.btns_frame.configure(bg=th.bg_topbar)
        self.spd_box.configure(bg=th.bg_topbar)
        self.pt_title_lbl.configure(bg=th.bg_topbar, fg=th.text_secondary)
        self.key_title_lbl.configure(bg=th.bg_topbar, fg=th.text_secondary)
        self.pt_fmt_btn.configure(bg=th.bg_card, fg=th.accent_cyan)
        self.key_fmt_btn.configure(bg=th.bg_card, fg=th.accent_purple)
        self.pt_bin_lbl.configure(bg=th.bg_topbar)
        self.key_bin_lbl.configure(bg=th.bg_topbar)
        self.spd_title_lbl.configure(bg=th.bg_topbar, fg=th.text_primary)
        self.spd_val_lbl.configure(bg=th.bg_topbar, fg=th.text_secondary)
        self.header_strip.configure(bg=th.bg_root)
        self.step_title_lbl.configure(bg=th.bg_root, fg=th.text_primary)
        self.breadcrumb_lbl.configure(bg=th.bg_card, fg=th.text_secondary)
        self.right_panel.configure(bg=th.bg_root)
        self.theory_card.configure(bg=th.bg_panel, highlightbackground=th.border)
        self.theory_hdr_row.configure(bg=th.bg_panel)
        self.theory_hdr_lbl.configure(bg=th.bg_panel, fg=th.text_muted)
        self.lang_btn.configure(bg=th.bg_card, fg=th.accent_cyan, highlightbackground=th.border_glow)
        self.theory_title_lbl.configure(bg=th.bg_panel, fg=th.accent_cyan)
        self.theory_body_lbl.configure(bg=th.bg_panel, fg=th.text_primary)
        self.substep_label.configure(bg=th.bg_panel, fg=th.text_secondary)
        self.substep_grid.configure(bg=th.bg_panel)
        self.exec_card.configure(bg=th.bg_panel, highlightbackground=th.border)
        self.exec_hdr_lbl.configure(bg=th.bg_panel, fg=th.text_muted)
        self.exec_chk.configure(bg=th.bg_panel, fg=th.text_primary, selectcolor=th.bg_input, activebackground=th.bg_panel, activeforeground=th.text_primary)
        self.exec_full_btn.configure(bg=th.bg_card, fg=th.accent_amber, highlightbackground=th.border_glow)
        self.output_card.configure(bg=th.bg_panel, highlightbackground=th.border)
        self.output_hdr_lbl.configure(bg=th.bg_panel, fg=th.text_muted)
        self.output_sub_lbl.configure(bg=th.bg_panel, fg=th.text_secondary)
        self.output_hex_lbl.configure(bg=th.bg_panel, fg=th.accent_emerald)
        self.bin_box.configure(bg=th.bg_input, highlightbackground=th.border)
        self.output_bin_lbl.configure(bg=th.bg_input, fg=th.accent_cyan)
        self.out_actions.configure(bg=th.bg_panel)
        self.copy_out_btn.configure(bg=th.bg_card, fg=th.accent_cyan)
        self.send_dec_btn.configure(bg=th.bg_card, fg=th.accent_amber)
        self.brand_lbl1.configure(bg=th.bg_sidebar, fg=th.text_primary)
        self.brand_lbl2.configure(bg=th.bg_sidebar, fg=th.accent_cyan)
        self.alg_header.configure(bg=th.bg_sidebar, fg=th.text_muted)
        self.steps_header.configure(bg=th.bg_sidebar, fg=th.text_muted)
        self.steps_container.configure(bg=th.bg_sidebar)
        self.util_frame.configure(bg=th.bg_sidebar)
        self.util_header.configure(bg=th.bg_sidebar, fg=th.text_muted)
        for ub in self.util_btns:
            ub.configure(bg=th.bg_sidebar, fg=th.text_secondary, activebackground=th.bg_card, activeforeground=th.accent_cyan)
        self.pt_entry.configure(bg=th.bg_input, fg=th.text_primary, insertbackground=th.accent_cyan, highlightbackground=th.border_glow)
        self.key_entry.configure(bg=th.bg_input, fg=th.text_primary, insertbackground=th.accent_purple, highlightbackground=th.border_glow)
        self.speed_scale.configure(bg=th.bg_topbar, fg=th.accent_cyan, troughcolor=th.bg_input)
        self.blur_btn.configure(bg=th.bg_card, fg=th.accent_cyan if self.motion_blur else th.text_muted)
        self.mute_btn.configure(bg=th.bg_card, fg=th.accent_pink if self.muted else th.text_secondary)
        self.instant_chip.configure(bg=th.bg_card, fg=th.accent_amber, selectcolor=th.bg_input, activebackground=th.bg_card)
        self.btn_pause.configure(bg=th.bg_card, fg=th.text_primary)
        self.btn_reset.configure(bg=th.bg_card, fg=th.text_primary)
        self.btn_prev.configure(bg=th.bg_card, fg=th.text_primary)
        self.btn_auto.configure(
            bg=blend_hex(th.bg_card, th.accent_emerald, 0.30) if self.auto_play else th.bg_card,
            fg=th.accent_emerald if self.auto_play else th.accent_cyan,
        )
        self._refresh_mode_button()
        self.theme_btn_frame.configure(bg=th.bg_card, highlightbackground=th.border_glow)
        self.theme_lbl.configure(text=f"🎨 Theme: {th.name} (Click)", bg=th.bg_card, fg=th.text_primary)
        for sl, sw in zip(self.swatch_labels, th.swatches):
            sl.configure(bg=sw)
        self.btn_start.configure(bg=th.btn_start)
        self.btn_next.configure(bg=th.btn_next)
        self.btn_instant.configure(bg=th.btn_instant)
        for b in (self.btn_start, self.btn_prev, self.btn_next, self.btn_auto, self.btn_instant, self.btn_pause, self.btn_reset, self.mute_btn, self.copy_out_btn, self.send_dec_btn, self.lang_btn):
            b._base_bg = b.cget("bg")  # type: ignore[attr-defined]
        self._refresh_input_previews()
        self._draw_logo()
        self._refresh_alg_indicators()
        self._populate_workflow_steps()
        self._populate_substep_buttons()
        self.canvas.set_theme(th, with_ripple=True)

    # ------------------------------------------------------------------
    # UTILITY MODALS
    # ------------------------------------------------------------------
    def _open_keygen(self) -> None:
        def apply_key(val: str, hex_mode: bool) -> None:
            self.key_is_hex = hex_mode
            self.key_fmt_btn.configure(text="Hex" if hex_mode else "Txt")
            self.key_var.set(val)
            self._on_start()

        open_key_generator(self.root, self.theme, self.current_alg, apply_key)

    def _open_bench(self) -> None:
        open_benchmarks(self.root, self.theme)

    def _open_settings(self) -> None:
        def apply_settings(cfg: Dict[str, object]) -> None:
            hex_mode = bool(cfg["is_hex"])
            self.pt_is_hex = hex_mode
            self.key_is_hex = hex_mode
            self.motion_blur = bool(cfg["motion_blur"])
            self.muted = bool(cfg["muted"])
            self.sound.set_muted(self.muted)
            self.animator.set_motion_blur(self.motion_blur)
            self.pt_fmt_btn.configure(text="Hex" if self.pt_is_hex else "Txt")
            self.key_fmt_btn.configure(text="Hex" if self.key_is_hex else "Txt")
            self.blur_btn.configure(text=f"✨ Motion Blur: {'ON' if self.motion_blur else 'OFF'}")
            self.mute_btn.configure(text="🔇 Muted" if self.muted else "🔊 Sound")
            self._refresh_input_previews()

        open_settings(
            self.root, self.theme,
            {"is_hex": self.pt_is_hex, "motion_blur": self.motion_blur, "muted": self.muted},
            apply_settings,
        )
