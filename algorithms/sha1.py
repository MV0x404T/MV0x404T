"""FIPS 180-4 SHA-1 Hash Function with full step-by-step educational trace."""

import struct
import time
from typing import Any, Dict, List

from . import (
    AlgorithmResult,
    AlgorithmStep,
    bytes_to_bin,
    bytes_to_hex,
    parse_input_to_bytes,
)

DEFAULT_PLAINTEXT_HEX = "616263"  # "abc"
DEFAULT_KEY_HEX = "00"  # Hash functions are unkeyed; optional salt/seed unused in standard SHA-1

H_INIT = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0]
K_CONST = [0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xCA62C1D6]


def _rotl32(val: int, bits: int) -> int:
    val &= 0xFFFFFFFF
    return ((val << bits) | (val >> (32 - bits))) & 0xFFFFFFFF


def _pad_message(msg: bytes) -> Dict[str, Any]:
    bit_len = len(msg) * 8
    padded = bytearray(msg)
    padded.append(0x80)
    zero_pad_bytes = 0
    while (len(padded) % 64) != 56:
        padded.append(0x00)
        zero_pad_bytes += 1
    len_bytes = struct.pack(">Q", bit_len)
    padded.extend(len_bytes)
    return {
        "original": msg,
        "bit_len": bit_len,
        "zero_pad_bytes": zero_pad_bytes,
        "len_bytes": len_bytes,
        "padded": bytes(padded),
        "num_blocks": len(padded) // 64,
    }


def run_sha1(
    plaintext_raw: str,
    key_raw: str = "",
    is_hex: bool = True,
    is_key_hex: bool | None = None,
    mode: str = "encrypt",
) -> AlgorithmResult:
    """Execute SHA-1 and return a detailed 7-step educational trace (one-way hash)."""
    t0 = time.perf_counter()

    msg = parse_input_to_bytes(
        plaintext_raw, is_hex=is_hex, default_bytes=bytes.fromhex(DEFAULT_PLAINTEXT_HEX)
    )
    pad_info = _pad_message(msg)
    padded = pad_info["padded"]

    h = H_INIT[:]
    first_block = padded[:64]

    # Process all 512-bit blocks, capturing full trace for block 0
    block0_w: List[int] = []
    block0_rounds: List[Dict[str, Any]] = []
    block0_final_h: List[int] = []

    for b_idx in range(0, len(padded), 64):
        block = padded[b_idx : b_idx + 64]
        w = list(struct.unpack(">16I", block))
        for t in range(16, 80):
            val = _rotl32(w[t - 3] ^ w[t - 8] ^ w[t - 14] ^ w[t - 16], 1)
            w.append(val)

        a, b, c, d, e = h
        rounds_trace: List[Dict[str, Any]] = []
        for t in range(80):
            if t < 20:
                f = (b & c) | ((~b) & d)
                k = K_CONST[0]
                stage_name = "Stage 1: Ch(B,C,D)"
            elif t < 40:
                f = b ^ c ^ d
                k = K_CONST[1]
                stage_name = "Stage 2: Parity(B,C,D)"
            elif t < 60:
                f = (b & c) | (b & d) | (c & d)
                k = K_CONST[2]
                stage_name = "Stage 3: Maj(B,C,D)"
            else:
                f = b ^ c ^ d
                k = K_CONST[3]
                stage_name = "Stage 4: Parity(B,C,D)"

            rot_a = _rotl32(a, 5)
            temp = (rot_a + f + e + k + w[t]) & 0xFFFFFFFF
            new_e = d
            new_d = c
            new_c = _rotl32(b, 30)
            new_b = a
            new_a = temp

            if b_idx == 0:
                rounds_trace.append(
                    {
                        "t": t,
                        "stage": stage_name,
                        "k": k,
                        "wt": w[t],
                        "f": f & 0xFFFFFFFF,
                        "rot_a5": rot_a,
                        "rot_b30": new_c,
                        "prev": [a, b, c, d, e],
                        "next": [new_a, new_b, new_c, new_d, new_e],
                    }
                )
            a, b, c, d, e = new_a, new_b, new_c, new_d, new_e

        h = [
            (h[0] + a) & 0xFFFFFFFF,
            (h[1] + b) & 0xFFFFFFFF,
            (h[2] + c) & 0xFFFFFFFF,
            (h[3] + d) & 0xFFFFFFFF,
            (h[4] + e) & 0xFFFFFFFF,
        ]
        if b_idx == 0:
            block0_w = w
            block0_rounds = rounds_trace
            block0_final_h = h[:]

    digest_bytes = struct.pack(">5I", *h)
    digest_hex = bytes_to_hex(digest_bytes)
    digest_bin = bytes_to_bin(digest_bytes, limit_bytes=8)

    steps: List[AlgorithmStep] = [
        AlgorithmStep(
            step_id="sha1_overview",
            step_number=1,
            short_title="1. Overview",
            full_title="STEP 1: SHA-1 Overview — 160-bit Merkle–Damgård Cryptographic Hash",
            breadcrumb="MODE: Guided Walkthrough | STEP 1: SHA-1 Architecture Overview",
            theory_title="SHA-1 Hash Function",
            theory_points=[
                "Produces a fixed 160-bit (20-byte / 40-hex-char) message digest.",
                "Processes input in 512-bit (64-byte) padded message blocks.",
                "Expands 16 words into 80 words using XOR + 1-bit circular left rotation.",
                "Runs 80 compression rounds across five 32-bit state registers: A, B, C, D, E.",
            ],
            visual_type="sha1_overview",
            visual_data={
                "msg_hex": bytes_to_hex(msg),
                "msg_len_bytes": len(msg),
                "msg_len_bits": len(msg) * 8,
                "num_blocks": pad_info["num_blocks"],
            },
            live_output_hex="-- PENDING -- (Initializing SHA-1)",
            live_output_bin=bytes_to_bin(msg, limit_bytes=6) + " [Input]",
            output_status="Ready",
        ),
        AlgorithmStep(
            step_id="sha1_padding",
            step_number=2,
            short_title="2. Message Padding (512-bit)",
            full_title="STEP 2: Bit Padding — Appending '1' Bit, Zeroes & 64-bit Message Length",
            breadcrumb="MODE: Guided Walkthrough | STEP 2: 512-bit Block Padding",
            theory_title="SHA-1 Padding Rules",
            theory_points=[
                f"Original message is {len(msg)} bytes ({pad_info['bit_len']} bits).",
                "Append single '1' bit followed by '0's (0x80 byte, then zero bytes).",
                f"Appended {pad_info['zero_pad_bytes']} zero bytes to reach 448 bits (56 mod 64).",
                f"Final 64 bits encode original bit length ({pad_info['bit_len']}) in big-endian.",
            ],
            visual_type="sha1_padding",
            visual_data={
                "original_hex": bytes_to_hex(msg),
                "original_len": len(msg),
                "zero_pad_bytes": pad_info["zero_pad_bytes"],
                "len_hex": bytes_to_hex(pad_info["len_bytes"]),
                "padded_block0": first_block,
                "bit_len": pad_info["bit_len"],
            },
            live_output_hex=bytes_to_hex(first_block[:16]) + "...",
            live_output_bin=bytes_to_bin(first_block, limit_bytes=6),
            output_status="Padded 512-bit Block",
        ),
        AlgorithmStep(
            step_id="sha1_init",
            step_number=3,
            short_title="3. Initialize H0–H4",
            full_title="STEP 3: Initialize Five 32-bit Hash State Buffers (H₀..H₄)",
            breadcrumb="MODE: Guided Walkthrough | STEP 3: Initial State Registers A..E",
            theory_title="Initial Hash Values (IV)",
            theory_points=[
                "H₀ = 0x67452301  |  H₁ = 0xEFCDAB89",
                "H₂ = 0x98BADCFE  |  H₃ = 0x10325476",
                "H₄ = 0xC3D2E1F0 (standard FIPS 180-4 constants).",
                "Working registers (A, B, C, D, E) are initialized from (H₀..H₄).",
            ],
            visual_type="sha1_init",
            visual_data={"h_init": H_INIT[:]},
            live_output_hex=" ".join(f"{v:08X}" for v in H_INIT),
            live_output_bin=f"{H_INIT[0]:032b} [H0]",
            output_status="Registers Loaded",
        ),
        AlgorithmStep(
            step_id="sha1_schedule",
            step_number=4,
            short_title="4. Word Expansion (W0–W79)",
            full_title="STEP 4: Message Schedule — Expanding 16 Words to 80 Words via ROTL¹",
            breadcrumb="MODE: Guided Walkthrough | STEP 4: Message Schedule W[0..79]",
            theory_title="80-Word Message Schedule",
            theory_points=[
                "First 16 words W[0]..W[15] come directly from the 512-bit block.",
                "For t = 16 to 79: W[t] = ROTL¹(W[t-3] ⊕ W[t-8] ⊕ W[t-14] ⊕ W[t-16]).",
                "The 1-bit left circular rotation provides diffusion across word boundaries.",
                "Click or step through words W[16..79] to watch the XOR & ROTL¹ expansion.",
            ],
            visual_type="sha1_schedule",
            visual_data={"w": block0_w},
            live_output_hex=f"W16={block0_w[16]:08X}  W79={block0_w[79]:08X}",
            live_output_bin=f"{block0_w[16]:032b} [W16]",
            output_status="Schedule Expanded",
            substeps_count=16,
        ),
        AlgorithmStep(
            step_id="sha1_compress",
            step_number=5,
            short_title="5. Compression (80 Rounds)",
            full_title="STEP 5: Compression Function — 80 Rounds of ROTL⁵, f(B,C,D), Kₜ & ROTL³⁰",
            breadcrumb="MODE: Guided Walkthrough | STEP 5: 80-Round State Compression",
            theory_title="SHA-1 Compression Loop",
            theory_points=[
                "80 rounds divided into 4 stages of 20 rounds each with distinct fₜ and Kₜ.",
                "TEMP = ROTL⁵(A) + fₜ(B, C, D) + E + Kₜ + W[t] (mod 2³²).",
                "State shifts: E←D, D←C, C←ROTL³⁰(B), B←A, A←TEMP.",
                "Watch registers A, B, C, D, E cascade and rotate in each round.",
            ],
            visual_type="sha1_compress",
            visual_data={
                "rounds": block0_rounds,
                "h_init": H_INIT[:],
            },
            live_output_hex=" ".join(f"{v:08X}" for v in block0_rounds[-1]["next"]),
            live_output_bin=f"{block0_rounds[-1]['next'][0]:032b} [A₇₉]",
            output_status="Compressing Rounds 0–79",
            substeps_count=80,
        ),
        AlgorithmStep(
            step_id="sha1_add",
            step_number=6,
            short_title="6. State Addition (Hᵢ + A..E)",
            full_title="STEP 6: Feed-Forward Addition — Hᵢ ← (Hᵢ + Register) mod 2³²",
            breadcrumb="MODE: Guided Walkthrough | STEP 6: Modulo 2³² Digest Accumulation",
            theory_title="Davies–Meyer Feed-Forward",
            theory_points=[
                "After 80 rounds, final A..E values are added back to initial H₀..H₄ mod 2³².",
                "Prevents reversibility even if compression round permutation were inverted.",
                f"Block 1 Result: {' '.join(f'{v:08X}' for v in block0_final_h)}",
            ],
            visual_type="sha1_add",
            visual_data={
                "h_prev": H_INIT[:],
                "regs": block0_rounds[-1]["next"],
                "h_next": block0_final_h,
            },
            live_output_hex="".join(f"{v:08X}" for v in block0_final_h),
            live_output_bin=bytes_to_bin(struct.pack(">5I", *block0_final_h), limit_bytes=8),
            output_status="Feed-Forward Complete",
        ),
        AlgorithmStep(
            step_id="sha1_final",
            step_number=7,
            short_title="7. Final 160-bit Digest",
            full_title="STEP 7: Final SHA-1 Digest — 160-bit Output Ready",
            breadcrumb="MODE: Guided Walkthrough | STEP 7: Final 160-bit Hex Digest",
            theory_title="SHA-1 Digest Complete",
            theory_points=[
                f"Input Length: {len(msg)} bytes ({pad_info['num_blocks']} block(s)).",
                f"Final 160-bit Digest: {digest_hex}",
                "Concatenates H₀ || H₁ || H₂ || H₃ || H₄ into 40 hexadecimal characters.",
            ],
            visual_type="sha1_final",
            visual_data={
                "h_final": h,
                "digest_hex": digest_hex,
                "digest_bytes": digest_bytes,
                "msg_hex": bytes_to_hex(msg),
            },
            live_output_hex=digest_hex,
            live_output_bin=digest_bin,
            output_status="Complete",
        ),
    ]

    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return AlgorithmResult(
        algorithm_id="SHA-1",
        algorithm_name="Secure Hash Algorithm 1 (SHA-1)",
        category="Hash Function",
        plaintext_hex=bytes_to_hex(msg),
        plaintext_bin=bytes_to_bin(msg, limit_bytes=8),
        key_hex="(Unkeyed Hash)",
        key_bin="N/A (Deterministic Digest)",
        final_hex=digest_hex,
        final_bin=digest_bin,
        steps=steps,
        elapsed_ms=elapsed_ms,
    )
