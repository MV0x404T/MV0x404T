"""RFC 8439 ChaCha20 Stream Cipher with 4x4 ARX Matrix educational trace."""

import struct
import time
from typing import Any, Dict, List, Tuple

from . import (
    AlgorithmResult,
    AlgorithmStep,
    bytes_to_bin,
    bytes_to_hex,
    parse_input_to_bytes,
)

# RFC 8439 Section 2.3.2 default test vector compatible defaults
DEFAULT_PLAINTEXT_HEX = "4C616469657320616E642047656E746C656D656E206F662074686520636C6173"
DEFAULT_KEY_HEX = (
    "000102030405060708090A0B0C0D0E0F"
    "101112131415161718191A1B1C1D1E1F"
)
DEFAULT_NONCE = bytes.fromhex("000000000000004A00000000")
DEFAULT_COUNTER = 1
CONSTANTS = (0x61707865, 0x3320646E, 0x79622D32, 0x6B206574)  # "expand 32-byte k"


def _rotl32(v: int, c: int) -> int:
    v &= 0xFFFFFFFF
    return ((v << c) | (v >> (32 - c))) & 0xFFFFFFFF


def _quarter_round_trace(
    state: List[int], a: int, b: int, c: int, d: int, label: str
) -> Dict[str, Any]:
    s = state[:]
    arx_ops: List[Dict[str, Any]] = []

    def step_op(rot: int, idx_target: int, idx_src: int, mode: str) -> None:
        if mode == "add_xor_rot":
            s[idx_target] = (s[idx_target] + s[idx_src]) & 0xFFFFFFFF
            s[idx_src ^ 0]  # no-op clarity
        arx_ops.append({"rot": rot, "state": s[:]})

    # 1: a += b; d ^= a; d <<<= 16
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF
    s[d] ^= s[a]
    s[d] = _rotl32(s[d], 16)
    arx_ops.append({"op": "a+=b; d^=a; d<<<=16", "rot": 16, "cells": (a, b, d), "state": s[:]})

    # 2: c += d; b ^= c; b <<<= 12
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF
    s[b] ^= s[c]
    s[b] = _rotl32(s[b], 12)
    arx_ops.append({"op": "c+=d; b^=c; b<<<=12", "rot": 12, "cells": (c, d, b), "state": s[:]})

    # 3: a += b; d ^= a; d <<<= 8
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF
    s[d] ^= s[a]
    s[d] = _rotl32(s[d], 8)
    arx_ops.append({"op": "a+=b; d^=a; d<<<=8", "rot": 8, "cells": (a, b, d), "state": s[:]})

    # 4: c += d; b ^= c; b <<<= 7
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF
    s[b] ^= s[c]
    s[b] = _rotl32(s[b], 7)
    arx_ops.append({"op": "c+=d; b^=c; b<<<=7", "rot": 7, "cells": (c, d, b), "state": s[:]})

    state[:] = s
    return {
        "label": label,
        "indices": (a, b, c, d),
        "arx_ops": arx_ops,
        "after": s[:],
    }


def _chacha20_block(
    key32: bytes, counter: int, nonce12: bytes, capture_trace: bool = False
) -> Tuple[bytes, Dict[str, Any]]:
    key_words = list(struct.unpack("<8I", key32))
    nonce_words = list(struct.unpack("<3I", nonce12))
    init_state = list(CONSTANTS) + key_words + [counter & 0xFFFFFFFF] + nonce_words
    working = init_state[:]

    column_qrs: List[Dict[str, Any]] = []
    diagonal_qrs: List[Dict[str, Any]] = []
    double_rounds: List[Dict[str, Any]] = []

    for dr in range(10):
        # Odd round: columns
        c_traces = [
            _quarter_round_trace(working, 0, 4, 8, 12, "Col 0 (0,4,8,12)"),
            _quarter_round_trace(working, 1, 5, 9, 13, "Col 1 (1,5,9,13)"),
            _quarter_round_trace(working, 2, 6, 10, 14, "Col 2 (2,6,10,14)"),
            _quarter_round_trace(working, 3, 7, 11, 15, "Col 3 (3,7,11,15)"),
        ]
        after_cols = working[:]
        # Even round: diagonals
        d_traces = [
            _quarter_round_trace(working, 0, 5, 10, 15, "Diag 0 (0,5,10,15)"),
            _quarter_round_trace(working, 1, 6, 11, 12, "Diag 1 (1,6,11,12)"),
            _quarter_round_trace(working, 2, 7, 8, 13, "Diag 2 (2,7,8,13)"),
            _quarter_round_trace(working, 3, 4, 9, 14, "Diag 3 (3,4,9,14)"),
        ]
        if capture_trace:
            if dr == 0:
                column_qrs = c_traces
                diagonal_qrs = d_traces
            double_rounds.append(
                {
                    "double_round": dr + 1,
                    "odd_round": dr * 2 + 1,
                    "even_round": dr * 2 + 2,
                    "after_cols": after_cols,
                    "after_diags": working[:],
                }
            )

    added_state = [(working[i] + init_state[i]) & 0xFFFFFFFF for i in range(16)]
    keystream_block = struct.pack("<16I", *added_state)
    trace = {
        "init_state": init_state,
        "after_20_rounds": working,
        "added_state": added_state,
        "column_qrs": column_qrs,
        "diagonal_qrs": diagonal_qrs,
        "double_rounds": double_rounds,
        "keystream_block": keystream_block,
    }
    return keystream_block, trace


def run_chacha20(
    plaintext_raw: str,
    key_raw: str,
    is_hex: bool = True,
    is_key_hex: bool | None = None,
    mode: str = "encrypt",
    nonce: bytes = DEFAULT_NONCE,
    counter: int = DEFAULT_COUNTER,
) -> AlgorithmResult:
    """Execute RFC 8439 ChaCha20 encryption/decryption and return a 7-step ARX trace."""
    t0 = time.perf_counter()
    key_hex_flag = is_hex if is_key_hex is None else is_key_hex
    is_dec = mode.lower() == "decrypt"
    out_noun = "Recovered Plaintext" if is_dec else "Ciphertext"

    pt_bytes = parse_input_to_bytes(
        plaintext_raw, is_hex=is_hex, default_bytes=bytes.fromhex(DEFAULT_PLAINTEXT_HEX)
    )
    key_bytes_raw = parse_input_to_bytes(
        key_raw, is_hex=key_hex_flag, default_bytes=bytes.fromhex(DEFAULT_KEY_HEX)
    )
    # Fit key to 32 bytes (256-bit) by padding or truncating cleanly
    key32 = key_bytes_raw[:32].ljust(32, b"\x00")
    nonce12 = nonce[:12].ljust(12, b"\x00")

    keystream = bytearray()
    block0_trace: Dict[str, Any] = {}
    num_blocks = max(1, (len(pt_bytes) + 63) // 64)
    for b_idx in range(num_blocks):
        ks_blk, tr = _chacha20_block(
            key32, counter + b_idx, nonce12, capture_trace=(b_idx == 0)
        )
        keystream.extend(ks_blk)
        if b_idx == 0:
            block0_trace = tr

    ks_trimmed = bytes(keystream[: len(pt_bytes)])
    cipher_bytes = bytes(p ^ k for p, k in zip(pt_bytes, ks_trimmed))
    final_hex = bytes_to_hex(cipher_bytes)
    final_bin = bytes_to_bin(cipher_bytes, limit_bytes=8)

    init_state = block0_trace["init_state"]
    added_state = block0_trace["added_state"]

    steps: List[AlgorithmStep] = [
        AlgorithmStep(
            step_id="cc20_overview",
            step_number=1,
            short_title="1. Overview",
            full_title="STEP 1: ChaCha20 Overview — 4×4 ARX Stream Cipher (RFC 8439)",
            breadcrumb="MODE: Guided Walkthrough | STEP 1: ChaCha20 Architecture Overview",
            theory_title="ChaCha20 Stream Cipher",
            theory_points=[
                "Operates on a 4×4 matrix of 16 32-bit words (512 bits total).",
                "Uses pure ARX operations: Modular Addition (⊞), Bitwise XOR (⊕), and Bit Rotation (<<<).",
                "Constant-time by design — completely immune to cache-timing attacks.",
                "Executes 20 rounds (10 column + 10 diagonal) before XORing keystream with plaintext.",
            ],
            visual_type="cc20_overview",
            visual_data={
                "pt_hex": bytes_to_hex(pt_bytes),
                "key_hex": bytes_to_hex(key32),
                "nonce_hex": bytes_to_hex(nonce12),
                "counter": counter,
            },
            live_output_hex="-- PENDING -- (Initializing ChaCha20)",
            live_output_bin=bytes_to_bin(pt_bytes, limit_bytes=6) + " [Plaintext]",
            output_status="Ready",
        ),
        AlgorithmStep(
            step_id="cc20_matrix",
            step_number=2,
            short_title="2. 4×4 State Matrix Setup",
            full_title="STEP 2: 4×4 State Matrix — Constants, 256-bit Key, Counter & 96-bit Nonce",
            breadcrumb="MODE: Guided Walkthrough | STEP 2: 4×4 Matrix Initialization",
            theory_title="512-bit Matrix Layout",
            theory_points=[
                'Row 0: 4 fixed ASCII constants ("expand 32-byte k").',
                "Rows 1–2: 8 words (256-bit key) parsed in little-endian order.",
                f"Row 3: Word 12 = Block Counter ({counter}), Words 13–15 = 96-bit Nonce.",
                "Every cell holds an unsigned 32-bit integer displayed in Hex.",
            ],
            visual_type="cc20_matrix",
            visual_data={"state": init_state},
            live_output_hex=" ".join(f"{w:08X}" for w in init_state[:4]) + " ...",
            live_output_bin=f"{init_state[4]:032b} [Key Word 0]",
            output_status="Matrix Loaded",
        ),
        AlgorithmStep(
            step_id="cc20_col_qr",
            step_number=3,
            short_title="3. Column Quarter-Rounds",
            full_title="STEP 3: Odd Round — Column Quarter-Rounds ARX (a+=b, d^=a, d<<<=16/12/8/7)",
            breadcrumb="MODE: Guided Walkthrough | STEP 3: Column ARX Mixing",
            theory_title="Column Quarter-Round (QR)",
            theory_points=[
                "Applies the 4-step ARX Quarter-Round independently to all 4 columns.",
                "Columns: (0,4,8,12), (1,5,9,13), (2,6,10,14), (3,7,11,15).",
                "Rotation constants are 16, 12, 8, and 7 bits per Quarter-Round.",
                "Highlighted cells show the 4 active words being mixed vertically.",
            ],
            visual_type="cc20_col_qr",
            visual_data={
                "init_state": init_state,
                "column_qrs": block0_trace["column_qrs"],
            },
            live_output_hex=" ".join(f"{w:08X}" for w in block0_trace["column_qrs"][-1]["after"][:4]) + " ...",
            live_output_bin=f"{block0_trace['column_qrs'][-1]['after'][0]:032b} [Cell 0]",
            output_status="Column QR (Odd Round)",
            substeps_count=4,
        ),
        AlgorithmStep(
            step_id="cc20_diag_qr",
            step_number=4,
            short_title="4. Diagonal Quarter-Rounds",
            full_title="STEP 4: Even Round — Diagonal Quarter-Rounds ARX Cross-Column Mixing",
            breadcrumb="MODE: Guided Walkthrough | STEP 4: Diagonal ARX Mixing",
            theory_title="Diagonal Quarter-Round (QR)",
            theory_points=[
                "Mixes across columns along the 4 wrapping diagonals of the 4×4 matrix.",
                "Diagonals: (0,5,10,15), (1,6,11,12), (2,7,8,13), (3,4,9,14).",
                "Alternating Column and Diagonal rounds diffuses every bit across all 16 words.",
            ],
            visual_type="cc20_diag_qr",
            visual_data={
                "start_state": block0_trace["column_qrs"][-1]["after"],
                "diagonal_qrs": block0_trace["diagonal_qrs"],
            },
            live_output_hex=" ".join(f"{w:08X}" for w in block0_trace["diagonal_qrs"][-1]["after"][:4]) + " ...",
            live_output_bin=f"{block0_trace['diagonal_qrs'][-1]['after'][0]:032b} [Cell 0]",
            output_status="Diagonal QR (Even Round)",
            substeps_count=4,
        ),
        AlgorithmStep(
            step_id="cc20_rounds",
            step_number=5,
            short_title="5. 20 Rounds Progression",
            full_title="STEP 5: Completing 20 Rounds (10 Column + 10 Diagonal Double Rounds)",
            breadcrumb="MODE: Guided Walkthrough | STEP 5: 20-Round ARX Evolution",
            theory_title="20 Rounds (10 Double Rounds)",
            theory_points=[
                "ChaCha20 repeats the Column + Diagonal pair 10 times (20 rounds total).",
                "Each double round applies 8 Quarter-Rounds = 32 modular adds, 32 XORs, 32 rotations.",
                "Step through Double Rounds 1..10 to inspect the evolving 4×4 Hex state.",
            ],
            visual_type="cc20_rounds",
            visual_data={"double_rounds": block0_trace["double_rounds"]},
            live_output_hex=" ".join(f"{w:08X}" for w in block0_trace["after_20_rounds"][:4]) + " ...",
            live_output_bin=f"{block0_trace['after_20_rounds'][0]:032b} [R20 Cell 0]",
            output_status="20 Rounds Complete",
            substeps_count=10,
        ),
        AlgorithmStep(
            step_id="cc20_add_serialize",
            step_number=6,
            short_title="6. State Addition & Keystream",
            full_title="STEP 6: Feed-Forward Addition (Working + Initial State) & Little-Endian Serialize",
            breadcrumb="MODE: Guided Walkthrough | STEP 6: Keystream Block Extraction",
            theory_title="Feed-Forward & Serialization",
            theory_points=[
                "Adds each word of the final 20-round state back to the initial state (mod 2³²).",
                "Prevents running the 20 rounds backward if keystream is observed.",
                "Serializes the 16 32-bit words in little-endian byte order into a 64-byte keystream block.",
            ],
            visual_type="cc20_add",
            visual_data={
                "init_state": init_state,
                "working_state": block0_trace["after_20_rounds"],
                "added_state": added_state,
                "ks_hex": bytes_to_hex(ks_trimmed),
            },
            live_output_hex=bytes_to_hex(ks_trimmed[:16]) + ("..." if len(ks_trimmed) > 16 else ""),
            live_output_bin=bytes_to_bin(ks_trimmed, limit_bytes=6) + " [Keystream]",
            output_status="Keystream Ready",
        ),
        AlgorithmStep(
            step_id="cc20_final",
            step_number=7,
            short_title=f"7. Stream XOR & {out_noun}",
            full_title=f"STEP 7: Final ChaCha20 {out_noun} — Input ⊕ Keystream Complete",
            breadcrumb=f"MODE: {'Decryption' if is_dec else 'Encryption'} | STEP 7: Final ChaCha20 Output",
            theory_title=f"ChaCha20 {'Decryption' if is_dec else 'Encryption'} Complete",
            theory_points=[
                f"Input ({len(pt_bytes)} bytes): {bytes_to_hex(pt_bytes[:16])}{'...' if len(pt_bytes) > 16 else ''}",
                f"Keystream ({len(ks_trimmed)} bytes): {bytes_to_hex(ks_trimmed[:16])}{'...' if len(ks_trimmed) > 16 else ''}",
                f"Final {out_noun}: {final_hex}",
            ],
            visual_type="cc20_final",
            visual_data={
                "pt_bytes": pt_bytes,
                "ks_bytes": ks_trimmed,
                "cipher_bytes": cipher_bytes,
                "cipher_hex": final_hex,
                "added_state": added_state,
            },
            live_output_hex=final_hex,
            live_output_bin=final_bin,
            output_status="Complete",
        ),
    ]

    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return AlgorithmResult(
        algorithm_id="ChaCha20",
        algorithm_name="ChaCha20 Stream Cipher (RFC 8439)",
        category="Stream Cipher",
        plaintext_hex=bytes_to_hex(pt_bytes),
        plaintext_bin=bytes_to_bin(pt_bytes, limit_bytes=8),
        key_hex=bytes_to_hex(key32),
        key_bin=bytes_to_bin(key32, limit_bytes=8),
        final_hex=final_hex,
        final_bin=final_bin,
        steps=steps,
        elapsed_ms=elapsed_ms,
        extra_info={"nonce_hex": bytes_to_hex(nonce12), "counter": counter},
    )
