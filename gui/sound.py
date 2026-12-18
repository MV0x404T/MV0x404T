"""Lightweight non-blocking UI sound effects for Windows (with mute toggle)."""

import threading

try:
    import winsound

    _HAS_WINSOUND = True
except ImportError:
    _HAS_WINSOUND = False


class SoundEngine:
    """Plays subtle synthesized tones asynchronously without blocking the UI thread."""

    def __init__(self) -> None:
        self.muted: bool = False

    def set_muted(self, muted: bool) -> None:
        self.muted = muted

    def _play_async(self, freq: int, duration_ms: int) -> None:
        if self.muted or not _HAS_WINSOUND:
            return

        def worker() -> None:
            try:
                winsound.Beep(max(37, min(32767, freq)), max(15, duration_ms))
            except Exception:
                pass

        threading.Thread(target=worker, daemon=True).start()

    def play_step(self) -> None:
        """Soft click tone when advancing to a step."""
        self._play_async(620, 35)

    def play_swap(self) -> None:
        """Subtle high-pitched chime for swaps / permutations."""
        self._play_async(860, 30)

    def play_complete(self) -> None:
        """Pleasant two-note chime when encryption finishes."""
        if self.muted or not _HAS_WINSOUND:
            return

        def worker() -> None:
            try:
                winsound.Beep(740, 45)
                winsound.Beep(1046, 75)
            except Exception:
                pass

        threading.Thread(target=worker, daemon=True).start()

    def play_theme(self) -> None:
        self._play_async(520, 30)
