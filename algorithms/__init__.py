"""Shared data structures and registry for CryptoTool Suite algorithms."""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class AlgorithmStep:
    """Represents a single educational/visualizable step in an algorithm."""

    step_id: str
    step_number: int
    short_title: str
    full_title: str
    breadcrumb: str
    theory_title: str
    theory_points: List[str]
    visual_type: str
    visual_data: Dict[str, Any]
    live_output_hex: str
    live_output_bin: str
    output_status: str = "Calculating"
    bit_origins: Dict[str, List[str]] = field(default_factory=dict)
    substeps_count: int = 1
    meta: Dict[str, Any] = field(default_factory=dict)


@dataclass
class AlgorithmResult:
    """Complete execution trace and final result from an algorithm run."""

    algorithm_id: str
    algorithm_name: str
    category: str
    plaintext_hex: str
    plaintext_bin: str
    key_hex: str
    key_bin: str
    final_hex: str
    final_bin: str
    steps: List[AlgorithmStep]
    elapsed_ms: float = 0.0
    extra_info: Dict[str, Any] = field(default_factory=dict)


def bytes_to_hex(data: bytes, spaced: bool = False) -> str:
    """Convert bytes to uppercase hexadecimal string."""
    if spaced:
        return " ".join(f"{b:02X}" for b in data)
    return data.hex().upper()


def bytes_to_bin(data: bytes, limit_bytes: Optional[int] = None) -> str:
    """Convert bytes to space-separated 8-bit binary groups."""
    view = data[:limit_bytes] if limit_bytes is not None else data
    text = " ".join(f"{b:08b}" for b in view)
    if limit_bytes is not None and len(data) > limit_bytes:
        text += " ..."
    return text


def bits_to_str(bits: List[int], group: int = 4) -> str:
    """Format a bit list as grouped binary string."""
    raw = "".join(str(b) for b in bits)
    if group <= 0:
        return raw
    return " ".join(raw[i : i + group] for i in range(0, len(raw), group))


def bits_to_hex(bits: List[int]) -> str:
    """Convert a bit list (length multiple of 4) to uppercase hex."""
    pad = (-len(bits)) % 4
    padded = [0] * pad + bits
    out = []
    for i in range(0, len(padded), 4):
        val = (padded[i] << 3) | (padded[i + 1] << 2) | (padded[i + 2] << 1) | padded[i + 3]
        out.append(f"{val:X}")
    return "".join(out)


def hex_to_bits(hex_str: str) -> List[int]:
    """Convert a hex string to a list of bits."""
    clean = "".join(ch for ch in hex_str if ch in "0123456789abcdefABCDEF")
    if len(clean) % 2 == 1:
        clean = "0" + clean
    bits: List[int] = []
    for ch in clean:
        val = int(ch, 16)
        bits.extend([(val >> 3) & 1, (val >> 2) & 1, (val >> 1) & 1, val & 1])
    return bits


def is_valid_hex(raw: str) -> bool:
    """Return True if raw (ignoring spaces/colons/0x) contains valid hex digits."""
    text = raw.strip().replace(" ", "").replace(":", "")
    if text.lower().startswith("0x"):
        text = text[2:]
    if not text:
        return True
    return all(ch in "0123456789abcdefABCDEF" for ch in text)


def parse_input_to_bytes(raw: str, is_hex: bool = True, default_bytes: bytes = b"") -> bytes:
    """Parse user input either as hex or UTF-8 text cleanly."""
    text = raw.strip()
    if not text:
        return default_bytes
    if is_hex:
        clean = "".join(ch for ch in text if ch in "0123456789abcdefABCDEF")
        if not clean:
            return text.encode("utf-8")
        if len(clean) % 2 == 1:
            clean = "0" + clean
        return bytes.fromhex(clean)
    return text.encode("utf-8")
