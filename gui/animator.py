"""Time-based 60fps Canvas Animation Engine with Speed Scaling & Motion Trails."""

import math
import time
from typing import Callable, Optional
import tkinter as tk


def ease_out_cubic(t: float) -> float:
    t = max(0.0, min(1.0, t))
    return 1.0 - (1.0 - t) ** 3


def ease_in_out_sine(t: float) -> float:
    t = max(0.0, min(1.0, t))
    return -(math.cos(math.pi * t) - 1.0) / 2.0


def quad_bezier(p0: tuple[float, float], p1: tuple[float, float], p2: tuple[float, float], t: float) -> tuple[float, float]:
    """Evaluate quadratic Bezier curve at parameter t in [0, 1]."""
    u = 1.0 - t
    x = u * u * p0[0] + 2.0 * u * t * p1[0] + t * t * p2[0]
    y = u * u * p0[1] + 2.0 * u * t * p1[1] + t * t * p2[1]
    return x, y


class AnimationEngine:
    """Drives continuous pulse ticks and finite step transitions on a Tkinter root."""

    def __init__(self, root: tk.Misc) -> None:
        self.root = root
        self.speed: float = 1.5
        self.motion_blur: bool = True
        self.paused: bool = False
        self.auto_play: bool = False
        self._auto_dwell: float = 0.0
        self._auto_interval: float = 2.6
        self._on_auto_advance: Optional[Callable[[], None]] = None

        self.pulse_phase: float = 0.0
        self.step_progress: float = 1.0  # 0.0 -> 1.0 for active step transition
        self._step_duration: float = 1.2
        self._last_time: float = time.perf_counter()
        self._running: bool = False
        self._after_id: Optional[str] = None
        self._on_tick: Optional[Callable[[float, float], None]] = None
        self._on_step_anim_done: Optional[Callable[[], None]] = None
        self._step_done_fired: bool = True

    def start_loop(self, on_tick: Callable[[float, float], None]) -> None:
        self._on_tick = on_tick
        if self._running:
            return
        self._running = True
        self._last_time = time.perf_counter()
        self._schedule_next()

    def stop_loop(self) -> None:
        self._running = False
        if self._after_id is not None:
            try:
                self.root.after_cancel(self._after_id)
            except Exception:
                pass
            self._after_id = None

    def trigger_step_transition(
        self, duration_sec: float = 1.15, on_done: Optional[Callable[[], None]] = None
    ) -> None:
        """Reset step_progress to 0 so the canvas plays the step's bespoke animation."""
        self.step_progress = 0.0
        self._step_duration = max(0.25, duration_sec)
        self._on_step_anim_done = on_done
        self._step_done_fired = False

    def complete_immediately(self) -> None:
        self.step_progress = 1.0
        self._step_done_fired = True

    def set_speed(self, speed: float) -> None:
        self.speed = max(0.5, min(4.0, speed))

    def set_paused(self, paused: bool) -> None:
        self.paused = paused

    def set_auto_play(self, enabled: bool, on_advance: Optional[Callable[[], None]] = None) -> None:
        self.auto_play = enabled
        if on_advance is not None:
            self._on_auto_advance = on_advance
        self._auto_dwell = 0.0

    def set_motion_blur(self, enabled: bool) -> None:
        self.motion_blur = enabled

    def _schedule_next(self) -> None:
        if not self._running:
            return
        self._after_id = self.root.after(16, self._tick)

    def _tick(self) -> None:
        if not self._running:
            return
        now = time.perf_counter()
        dt = min(0.08, max(0.001, now - self._last_time))
        self._last_time = now

        if not self.paused:
            scaled_dt = dt * self.speed
            self.pulse_phase = (self.pulse_phase + scaled_dt * 0.85) % 1000.0
            if self.step_progress < 1.0:
                self.step_progress = min(1.0, self.step_progress + scaled_dt / self._step_duration)
                if self.step_progress >= 1.0 and not self._step_done_fired:
                    self._step_done_fired = True
                    self._auto_dwell = 0.0
                    if self._on_step_anim_done:
                        self._on_step_anim_done()
            elif self.auto_play and self._on_auto_advance:
                self._auto_dwell += scaled_dt
                if self._auto_dwell >= self._auto_interval:
                    self._auto_dwell = 0.0
                    self._on_auto_advance()

        if self._on_tick:
            try:
                self._on_tick(self.step_progress, self.pulse_phase)
            except tk.TclError:
                self._running = False
                return

        self._schedule_next()
