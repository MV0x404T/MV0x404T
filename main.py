"""Entry point for CryptoTool Suite — Interactive Cryptographic Visualizer & Workbench."""

import ctypes
import tkinter as tk

from gui.app import CryptoToolSuiteApp


def _enable_hidpi_awareness() -> None:
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        pass


def main() -> None:
    _enable_hidpi_awareness()
    root = tk.Tk()
    CryptoToolSuiteApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
