"""FIPS 46-3 Data Encryption Standard (DES) with full step-by-step educational trace."""

import time
from typing import Any, Dict, List, Tuple

from . import (
    AlgorithmResult,
    AlgorithmStep,
    bits_to_hex,
    bits_to_str,
    bytes_to_bin,
    bytes_to_hex,
    parse_input_to_bytes,
)

# Standard FIPS 46-3 DES Tables (1-indexed positions)
PC1 = [
    57, 49, 41, 33, 25, 17, 9,
    1, 58, 50, 42, 34, 26, 18,
    10, 2, 59, 51, 43, 35, 27,
    19, 11, 3, 60, 52, 44, 36,
    63, 55, 47, 39, 31, 23, 15,
    7, 62, 54, 46, 38, 30, 22,
    14, 6, 61, 53, 45, 37, 29,
    21, 13, 5, 28, 20, 12, 4,
]

PC2 = [
    14, 17, 11, 24, 1, 5,
    3, 28, 15, 6, 21, 10,
    23, 19, 12, 4, 26, 8,
    16, 7, 27, 20, 13, 2,
    41, 52, 31, 37, 47, 55,
    30, 40, 51, 45, 33, 48,
    44, 49, 39, 56, 34, 53,
    46, 42, 50, 36, 29, 32,
]

SHIFT_SCHEDULE = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1]

IP = [
    58, 50, 42, 34, 26, 18, 10, 2,
    60, 52, 44, 36, 28, 20, 12, 4,
    62, 54, 46, 38, 30, 22, 14, 6,
    64, 56, 48, 40, 32, 24, 16, 8,
    57, 49, 41, 33, 25, 17, 9, 1,
    59, 51, 43, 35, 27, 19, 11, 3,
    61, 53, 45, 37, 29, 21, 13, 5,
    63, 55, 47, 39, 31, 23, 15, 7,
]

IP_INV = [
    40, 8, 48, 16, 56, 24, 64, 32,
    39, 7, 47, 15, 55, 23, 63, 31,
    38, 6, 46, 14, 54, 22, 62, 30,
    37, 5, 45, 13, 53, 21, 61, 29,
    36, 4, 44, 12, 52, 20, 60, 28,
    35, 3, 43, 11, 51, 19, 59, 27,
    34, 2, 42, 10, 50, 18, 58, 26,
    33, 1, 41, 9, 49, 17, 57, 25,
]

E_TABLE = [
    32, 1, 2, 3, 4, 5,
    4, 5, 6, 7, 8, 9,
    8, 9, 10, 11, 12, 13,
    12, 13, 14, 15, 16, 17,
    16, 17, 18, 19, 20, 21,
    20, 21, 22, 23, 24, 25,
    24, 25, 26, 27, 28, 29,
    28, 29, 30, 31, 32, 1,
]

P_TABLE = [
    16, 7, 20, 21,
    29, 12, 28, 17,
    1, 15, 23, 26,
    5, 18, 31, 10,
    2, 8, 24, 14,
    32, 27, 3, 9,
    19, 13, 30, 6,
    22, 11, 4, 25,
]

S_BOXES = [
    # S1
    [
        [14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7],
        [0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8],
        [4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0],
        [15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13],
    ],
    # S2
    [
        [15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10],
        [3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5],
        [0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15],
        [13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9],
    ],
    # S3
    [
        [10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8],
        [13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1],
        [13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7],
        [1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12],
    ],
    # S4
    [
        [7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15],
        [13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9],
        [10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4],
        [3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14],
    ],
    # S5
    [
        [2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9],
        [14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6],
        [4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14],
        [11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3],
    ],
    # S6
    [
        [12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11],
        [10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8],
        [9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6],
        [4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13],
    ],
    # S7
    [
        [4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1],
        [13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6],
        [1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2],
        [6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12],
    ],
    # S8
    [
        [13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7],
        [1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2],
        [7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8],
        [2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11],
    ],
]

DEFAULT_PLAINTEXT_HEX = "0123456789ABCDEF"
DEFAULT_KEY_HEX = "133457799BBCDFF1"


def _permute(bits: List[int], table: List[int]) -> List[int]:
    return [bits[idx - 1] for idx in table]


def _rotl(bits: List[int], count: int) -> List[int]:
    n = len(bits)
    c = count % n
    return bits[c:] + bits[:c]


def _xor(a: List[int], b: List[int]) -> List[int]:
    return [x ^ y for x, y in zip(a, b)]


def _bytes_to_bits(data: bytes) -> List[int]:
    bits: List[int] = []
    for byte in data:
        for shift in range(7, -1, -1):
            bits.append((byte >> shift) & 1)
    return bits


def _bits_to_bytes(bits: List[int]) -> bytes:
    out = bytearray()
    for i in range(0, len(bits), 8):
        val = 0
        for b in bits[i : i + 8]:
            val = (val << 1) | b
        out.append(val)
    return bytes(out)


def _pad_or_fit_8bytes(data: bytes) -> Tuple[bytes, bool]:
    """Ensure block-aligned 8-byte blocks (zero-pads short/single block cleanly for educational vectors)."""
    if len(data) == 8:
        return data, False
    if len(data) < 8:
        return data.ljust(8, b"\x00"), True
    rem = len(data) % 8
    if rem == 0:
        return data, False
    return data + b"\x00" * (8 - rem), True


def _encrypt_block_core(block_bits: List[int], subkeys: List[List[int]]) -> List[int]:
    ip_bits = _permute(block_bits, IP)
    left, right = ip_bits[:32], ip_bits[32:]
    for r in range(16):
        expanded = _permute(right, E_TABLE)
        xored = _xor(expanded, subkeys[r])
        sbox_out: List[int] = []
        for s_idx in range(8):
            chunk = xored[s_idx * 6 : (s_idx + 1) * 6]
            row = (chunk[0] << 1) | chunk[5]
            col = (chunk[1] << 3) | (chunk[2] << 2) | (chunk[3] << 1) | chunk[4]
            val = S_BOXES[s_idx][row][col]
            sbox_out.extend([(val >> 3) & 1, (val >> 2) & 1, (val >> 1) & 1, val & 1])
        p_out = _permute(sbox_out, P_TABLE)
        new_right = _xor(left, p_out)
        left, right = right, new_right
    pre_output = right + left
    return _permute(pre_output, IP_INV)


def run_des(
    plaintext_raw: str,
    key_raw: str,
    is_hex: bool = True,
    is_key_hex: bool | None = None,
    mode: str = "encrypt",
) -> AlgorithmResult:
    """Execute DES encryption or decryption and return full 9-step trace for the primary 64-bit block."""
    t0 = time.perf_counter()
    key_hex_flag = is_hex if is_key_hex is None else is_key_hex
    is_dec = mode.lower() == "decrypt"

    pt_bytes_orig = parse_input_to_bytes(
        plaintext_raw, is_hex=is_hex, default_bytes=bytes.fromhex(DEFAULT_PLAINTEXT_HEX)
    )
    key_bytes_orig = parse_input_to_bytes(
        key_raw, is_hex=key_hex_flag, default_bytes=bytes.fromhex(DEFAULT_KEY_HEX)
    )

    pt_bytes, pt_padded = _pad_or_fit_8bytes(pt_bytes_orig)
    key_block = key_bytes_orig[:8].ljust(8, b"\x00")
    key_bits = _bytes_to_bits(key_block)
    block0_bits = _bytes_to_bits(pt_bytes[:8])

    # Key Schedule: PC-1
    pc1_bits = _permute(key_bits, PC1)
    c_reg = pc1_bits[:28]
    d_reg = pc1_bits[28:]

    shift_rounds: List[Dict[str, Any]] = []
    subkeys: List[List[int]] = []
    c_curr, d_curr = c_reg[:], d_reg[:]
    for r_idx, shift_amt in enumerate(SHIFT_SCHEDULE, start=1):
        c_prev, d_prev = c_curr[:], d_curr[:]
        c_curr = _rotl(c_prev, shift_amt)
        d_curr = _rotl(d_prev, shift_amt)
        cd_combined = c_curr + d_curr
        ki = _permute(cd_combined, PC2)
        subkeys.append(ki)
        shift_rounds.append(
            {
                "round": r_idx,
                "shift": shift_amt,
                "c_prev": c_prev,
                "d_prev": d_prev,
                "c_next": c_curr[:],
                "d_next": d_curr[:],
                "cd_combined": cd_combined,
                "subkey": ki,
                "subkey_hex": bits_to_hex(ki),
            }
        )

    # Initial Permutation
    ip_bits = _permute(block0_bits, IP)
    l0, r0 = ip_bits[:32], ip_bits[32:]

    active_subkeys = list(reversed(subkeys)) if is_dec else subkeys

    # 16 Feistel Rounds
    feistel_rounds: List[Dict[str, Any]] = []
    left, right = l0[:], r0[:]
    for r_idx in range(16):
        expanded = _permute(right, E_TABLE)
        ki = active_subkeys[r_idx]
        subkey_label = f"K{16 - r_idx}" if is_dec else f"K{r_idx + 1}"
        xored = _xor(expanded, ki)
        sbox_details: List[Dict[str, Any]] = []
        sbox_out: List[int] = []
        for s_idx in range(8):
            chunk = xored[s_idx * 6 : (s_idx + 1) * 6]
            row = (chunk[0] << 1) | chunk[5]
            col = (chunk[1] << 3) | (chunk[2] << 2) | (chunk[3] << 1) | chunk[4]
            val = S_BOXES[s_idx][row][col]
            out_bits = [(val >> 3) & 1, (val >> 2) & 1, (val >> 1) & 1, val & 1]
            sbox_out.extend(out_bits)
            sbox_details.append(
                {
                    "box": s_idx + 1,
                    "in_bits": chunk,
                    "row": row,
                    "col": col,
                    "val": val,
                    "out_bits": out_bits,
                    "table": S_BOXES[s_idx],
                }
            )
        p_out = _permute(sbox_out, P_TABLE)
        new_right = _xor(left, p_out)
        feistel_rounds.append(
            {
                "round": r_idx + 1,
                "subkey_label": subkey_label,
                "l_prev": left[:],
                "r_prev": right[:],
                "expanded": expanded,
                "subkey": ki,
                "subkey_hex": bits_to_hex(ki),
                "xored": xored,
                "sbox_details": sbox_details,
                "sbox_out": sbox_out,
                "p_out": p_out,
                "l_next": right[:],
                "r_next": new_right[:],
                "l_next_hex": bits_to_hex(right),
                "r_next_hex": bits_to_hex(new_right),
            }
        )
        left, right = right, new_right

    # Final Swap (R16 || L16)
    l16, r16 = left[:], right[:]
    swapped_bits = r16 + l16

    # Inverse IP
    cipher_block0_bits = _permute(swapped_bits, IP_INV)

    # Encrypt or decrypt all 8-byte blocks for complete output
    all_cipher_bytes = bytearray()
    for offset in range(0, len(pt_bytes), 8):
        blk_bits = _bytes_to_bits(pt_bytes[offset : offset + 8])
        enc_bits = _encrypt_block_core(blk_bits, active_subkeys)
        all_cipher_bytes.extend(_bits_to_bytes(enc_bits))

    final_bytes = bytes(all_cipher_bytes)
    final_hex = bytes_to_hex(final_bytes)
    final_bin = bytes_to_bin(final_bytes, limit_bytes=8)

    block0_hex = bits_to_hex(cipher_block0_bits)
    block0_bin = bits_to_str(cipher_block0_bits, group=8)

    # Build origin maps for interactive hover across PC-1, PC-2, IP, Feistel (E & P), and IP-1
    pc1_origins = {f"pc1_{i}": [f"key_{src - 1}"] for i, src in enumerate(PC1)}
    pc2_origins = {f"pc2_{i}": [f"cd_{src - 1}"] for i, src in enumerate(PC2)}
    ip_origins = {f"ip_{i}": [f"pt_{src - 1}"] for i, src in enumerate(IP)}
    ip_inv_origins = {f"ipinv_{i}": [f"swap_{src - 1}"] for i, src in enumerate(IP_INV)}
    feistel_origins: Dict[str, List[str]] = {}
    for i, src in enumerate(E_TABLE):
        feistel_origins[f"exp_{i}"] = [f"rprev_{src - 1}"]
    for i, src in enumerate(P_TABLE):
        feistel_origins[f"pout_{i}"] = [f"sboxout_{src - 1}"]
    for s_idx in range(8):
        for bit_k in range(4):
            feistel_origins[f"sboxout_{s_idx * 4 + bit_k}"] = [f"xor_{s_idx * 6 + j}" for j in range(6)]
    mode_tag = "Decryption (K₁₆→K₁)" if is_dec else "Encryption (K₁→K₁₆)"
    out_noun = "Recovered Plaintext" if is_dec else "Ciphertext"

    steps: List[AlgorithmStep] = [
        AlgorithmStep(
            step_id="des_overview",
            step_number=1,
            short_title="1. Overview",
            full_title="STEP 1: DES Overview — 64-bit Feistel Block Cipher Architecture",
            breadcrumb="MODE: Guided Walkthrough | STEP 1: DES Block Cipher Overview",
            theory_title="Data Encryption Standard (DES)",
            theory_points=[
                "Symmetric block cipher operating on 64-bit plaintext blocks.",
                "Uses a 64-bit key (56 effective bits + 8 parity bits).",
                "Applies Initial Permutation (IP), 16 Feistel Rounds, Final Swap, and Inverse IP (IP⁻¹).",
                "Each round expands 32-bit R to 48 bits, XORs with subkey Kᵢ, passes through 8 S-Boxes, and permutes with P.",
            ],
            visual_type="des_overview",
            visual_data={
                "plaintext_hex": bytes_to_hex(pt_bytes[:8]),
                "key_hex": bytes_to_hex(key_block),
                "pt_bits": block0_bits,
                "key_bits": key_bits,
                "total_blocks": len(pt_bytes) // 8,
                "padded": pt_padded,
            },
            live_output_hex="-- PENDING -- (Initializing DES)",
            live_output_bin=bits_to_str(block0_bits[:32], group=8) + " ... [Plaintext]",
            output_status="Ready",
        ),
        AlgorithmStep(
            step_id="des_pc1",
            step_number=2,
            short_title="2. Permuted Choice 1 (PC-1)",
            full_title="STEP 2: Key Schedule — Permuted Choice 1 (64-bit Key → 56-bit C₀, D₀)",
            breadcrumb="MODE: Guided Walkthrough | STEP 2: PC-1 Parity Drop & Permutation",
            theory_title="Permuted Choice 1 (PC-1)",
            theory_points=[
                "64-bit Master Key is reduced to 56 active bits via PC-1 table.",
                "Every 8th bit (bits 8, 16, 24, 32, 40, 48, 56, 64) is a parity bit and is discarded.",
                "The 56 selected bits are split into two 28-bit halves: C₀ (left) and D₀ (right).",
                "Hover any bit in C₀/D₀ to trace its exact source bit in the 64-bit key.",
            ],
            visual_type="des_pc1",
            visual_data={
                "key_bits": key_bits,
                "pc1_table": PC1,
                "pc1_bits": pc1_bits,
                "c0": c_reg,
                "d0": d_reg,
            },
            live_output_hex=f"C0={bits_to_hex(c_reg)}  D0={bits_to_hex(d_reg)}",
            live_output_bin=bits_to_str(pc1_bits[:32], group=8) + " ... [56-bit PC-1]",
            output_status="Key Schedule 1/3",
            bit_origins=pc1_origins,
            substeps_count=56,
        ),
        AlgorithmStep(
            step_id="des_shifts",
            step_number=3,
            short_title="3. Left Shifts (K1–K16)",
            full_title="STEP 3: Key Schedule — Left Shifts (Circular Shift on C and D Registers)",
            breadcrumb="MODE: Guided Walkthrough | STEP 3: Key Schedule — Left Shifts (C₀, D₀ → Cᵢ, Dᵢ)",
            theory_title="Key Schedule Generation (Left Shifts)",
            theory_points=[
                "56-bit key split into C₀ and D₀ (28 bits each).",
                "For each round i (1 to 16): Cᵢ = LSᵢ(Cᵢ₋₁), Dᵢ = LSᵢ(Dᵢ₋₁).",
                "Shift 1 bit left for rounds 1, 2, 9, 16; shift 2 bits left for all other rounds.",
                "Bits shifted off the left wrap around in an arc to the rightmost positions.",
                "Total cumulative shift across 16 rounds is 28 bits, returning to C₀, D₀.",
            ],
            visual_type="des_shifts",
            visual_data={
                "c0": c_reg,
                "d0": d_reg,
                "rounds": shift_rounds,
                "feistel_preview": feistel_rounds[0],
                "pc1_table": PC1,
            },
            live_output_hex="-- PENDING -- (Simulating Round 1/16)",
            live_output_bin=bits_to_str(shift_rounds[0]["cd_combined"][:24], group=8) + " ... [Calculating]",
            output_status="Key Schedule 2/3",
            substeps_count=16,
        ),
        AlgorithmStep(
            step_id="des_pc2",
            step_number=4,
            short_title="4. Permuted Choice 2 (PC-2)",
            full_title="STEP 4: Key Schedule — Permuted Choice 2 (56-bit CᵢDᵢ → 48-bit Subkey Kᵢ)",
            breadcrumb="MODE: Guided Walkthrough | STEP 4: PC-2 Compression Permutation (K1–K16)",
            theory_title="Permuted Choice 2 (PC-2)",
            theory_points=[
                "PC-2 compresses each 56-bit register pair (Cᵢ || Dᵢ) into a 48-bit round subkey Kᵢ.",
                "8 bits from CᵢDᵢ are dropped per round while the remaining 48 are permuted.",
                "Produces 16 unique 48-bit subkeys K₁ through K₁₆ used in the 16 Feistel rounds.",
                "Select any subkey K₁..K₁₆ on the right to inspect its PC-2 bit mapping.",
            ],
            visual_type="des_pc2",
            visual_data={
                "pc2_table": PC2,
                "rounds": shift_rounds,
            },
            live_output_hex=f"K1={shift_rounds[0]['subkey_hex']} ... K16={shift_rounds[15]['subkey_hex']}",
            live_output_bin=bits_to_str(subkeys[0][:24], group=6) + " ... [48-bit K1]",
            output_status="Key Schedule 3/3",
            bit_origins=pc2_origins,
            substeps_count=16,
        ),
        AlgorithmStep(
            step_id="des_ip",
            step_number=5,
            short_title="5. Initial Permutation (IP)",
            full_title="STEP 5: Initial Permutation (IP) — Rearranging 64-bit Plaintext into L₀ and R₀",
            breadcrumb="MODE: Guided Walkthrough | STEP 5: Initial Permutation (64-bit → L₀, R₀)",
            theory_title="Initial Permutation (IP)",
            theory_points=[
                "The 64-bit plaintext block is rearranged according to the fixed IP table.",
                "IP has no cryptographic secrecy on its own, but structures input bits across S-Boxes.",
                "After permutation, the block is split into two 32-bit halves: L₀ and R₀.",
                "L₀ = " + bits_to_hex(l0) + "  |  R₀ = " + bits_to_hex(r0),
            ],
            visual_type="des_ip",
            visual_data={
                "pt_bits": block0_bits,
                "ip_table": IP,
                "ip_bits": ip_bits,
                "l0": l0,
                "r0": r0,
            },
            live_output_hex=f"L0={bits_to_hex(l0)}  R0={bits_to_hex(r0)}",
            live_output_bin=bits_to_str(ip_bits[:32], group=8) + " ... [L0 | R0]",
            output_status="Permuting Input",
            bit_origins=ip_origins,
            substeps_count=64,
        ),
        AlgorithmStep(
            step_id="des_feistel",
            step_number=6,
            short_title="6. Feistel Round (F, S-Box, XOR)",
            full_title=f"STEP 6: Feistel Network ({mode_tag}) — Expansion, XOR, S-Boxes & P",
            breadcrumb=f"MODE: {mode_tag} | STEP 6: 16 Feistel Rounds (F-Function)",
            theory_title=f"Feistel Round F(Rᵢ₋₁, Kᵢ) • {mode_tag}",
            theory_points=[
                "Expansion (E): 32-bit Rᵢ₋₁ is expanded to 48 bits by duplicating edge bits of 4-bit nibbles.",
                "Key Mixing: 48-bit E(Rᵢ₋₁) is XORed (⊕) with round subkey " + ("K₁₇₋ᵢ (reversed)." if is_dec else "Kᵢ."),
                "S-Box Substitution: 8 S-Boxes each map 6 bits → 4 bits (outer 2 bits = row, inner 4 bits = col).",
                "Permutation (P): 32-bit S-Box output is permuted, then XORed with Lᵢ₋₁ to form Rᵢ.",
            ],
            visual_type="des_feistel",
            visual_data={
                "rounds": feistel_rounds,
                "e_table": E_TABLE,
                "p_table": P_TABLE,
                "mode": mode,
            },
            live_output_hex=f"L16={bits_to_hex(l16)}  R16={bits_to_hex(r16)}",
            live_output_bin=bits_to_str(r16, group=8) + " [R16]",
            output_status="Feistel Rounds 1–16",
            bit_origins=feistel_origins,
            substeps_count=16,
        ),
        AlgorithmStep(
            step_id="des_swap",
            step_number=7,
            short_title="7. Final Swap",
            full_title="STEP 7: Final 32-bit Swap — Combining R₁₆ || L₁₆",
            breadcrumb="MODE: Guided Walkthrough | STEP 7: Final Half-Block Swap (L₁₆, R₁₆ → R₁₆L₁₆)",
            theory_title="Final Swap (Pre-Output)",
            theory_points=[
                "After Round 16 completes, the final left and right halves (L₁₆ and R₁₆) are swapped.",
                "Pre-output block becomes R₁₆ || L₁₆ (64 bits) instead of L₁₆ || R₁₆.",
                "This swap ensures decryption can run the exact same Feistel structure with reversed subkeys K₁₆..K₁.",
                f"R₁₆ = {bits_to_hex(r16)}  ||  L₁₆ = {bits_to_hex(l16)}",
            ],
            visual_type="des_swap",
            visual_data={
                "l16": l16,
                "r16": r16,
                "swapped": swapped_bits,
            },
            live_output_hex=bits_to_hex(swapped_bits),
            live_output_bin=bits_to_str(swapped_bits[:32], group=8) + " ... [Swapped]",
            output_status="Final Swap",
        ),
        AlgorithmStep(
            step_id="des_ip_inv",
            step_number=8,
            short_title="8. Inverse IP (IP⁻¹)",
            full_title="STEP 8: Inverse Initial Permutation (IP⁻¹) — Mapping R₁₆L₁₆ to Ciphertext",
            breadcrumb="MODE: Guided Walkthrough | STEP 8: Inverse Permutation IP⁻¹",
            theory_title="Inverse Initial Permutation (IP⁻¹)",
            theory_points=[
                "IP⁻¹ is the exact mathematical inverse of the Initial Permutation (IP).",
                "Rearranges the 64 bits of R₁₆ || L₁₆ into the final ciphertext bit positions.",
                "Restores standard byte alignment and completes the DES block cipher transformation.",
                f"Block 1 Output: {block0_hex}",
            ],
            visual_type="des_ip_inv",
            visual_data={
                "swapped": swapped_bits,
                "ip_inv_table": IP_INV,
                "cipher_bits": cipher_block0_bits,
            },
            live_output_hex=block0_hex,
            live_output_bin=block0_bin,
            output_status="Inverse Permuting",
            bit_origins=ip_inv_origins,
            substeps_count=64,
        ),
        AlgorithmStep(
            step_id="des_final",
            step_number=9,
            short_title=f"9. Final {out_noun}",
            full_title=f"STEP 9: Final DES {out_noun} — {mode_tag} Complete",
            breadcrumb=f"MODE: {mode_tag} | STEP 9: Final Verified {out_noun}",
            theory_title=f"DES {mode_tag} Complete",
            theory_points=[
                f"Input Block: {bytes_to_hex(pt_bytes[:8])}",
                f"Key (64-bit): {bytes_to_hex(key_block)}",
                f"Final {out_noun} (Hex): {final_hex}",
                "Every output bit depends on all 64 input bits and 56 active key bits (avalanche effect).",
            ],
            visual_type="des_final",
            visual_data={
                "plaintext_hex": bytes_to_hex(pt_bytes),
                "key_hex": bytes_to_hex(key_block),
                "cipher_hex": final_hex,
                "cipher_bits": cipher_block0_bits,
                "pt_bits": block0_bits,
                "rounds_summary": [
                    {"round": fr["round"], "l": fr["l_next_hex"], "r": fr["r_next_hex"], "k": fr["subkey_hex"]}
                    for fr in feistel_rounds
                ],
            },
            live_output_hex=final_hex,
            live_output_bin=final_bin,
            output_status="Complete",
        ),
    ]

    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return AlgorithmResult(
        algorithm_id="DES",
        algorithm_name="Data Encryption Standard (DES)",
        category="Block Cipher",
        plaintext_hex=bytes_to_hex(pt_bytes),
        plaintext_bin=bytes_to_bin(pt_bytes, limit_bytes=8),
        key_hex=bytes_to_hex(key_block),
        key_bin=bytes_to_bin(key_block, limit_bytes=8),
        final_hex=final_hex,
        final_bin=final_bin,
        steps=steps,
        elapsed_ms=elapsed_ms,
        extra_info={"subkeys_hex": [bits_to_hex(k) for k in subkeys]},
    )
