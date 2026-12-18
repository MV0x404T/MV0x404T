"""RC4 Stream Cipher (KSA + PRGA + XOR) with full step-by-step educational trace."""

import time
from typing import Any, Dict, List

from . import (
    AlgorithmResult,
    AlgorithmStep,
    bytes_to_bin,
    bytes_to_hex,
    parse_input_to_bytes,
)

DEFAULT_PLAINTEXT_HEX = "506C61696E74657874"  # "Plaintext"
DEFAULT_KEY_HEX = "4B6579"  # "Key"


def run_rc4(
    plaintext_raw: str,
    key_raw: str,
    is_hex: bool = True,
    is_key_hex: bool | None = None,
    mode: str = "encrypt",
) -> AlgorithmResult:
    """Execute RC4 stream cipher (symmetric encrypt/decrypt) and return a 6-step trace."""
    t0 = time.perf_counter()
    key_hex_flag = is_hex if is_key_hex is None else is_key_hex
    is_dec = mode.lower() == "decrypt"
    out_noun = "Recovered Plaintext" if is_dec else "Ciphertext"

    pt_bytes = parse_input_to_bytes(
        plaintext_raw, is_hex=is_hex, default_bytes=bytes.fromhex(DEFAULT_PLAINTEXT_HEX)
    )
    key_bytes = parse_input_to_bytes(
        key_raw, is_hex=key_hex_flag, default_bytes=bytes.fromhex(DEFAULT_KEY_HEX)
    )
    if not key_bytes:
        key_bytes = b"\x00"

    # Step 2: S-Box Initialization
    s_init = list(range(256))
    t_arr = [key_bytes[i % len(key_bytes)] for i in range(256)]

    # Step 3: Key-Scheduling Algorithm (KSA)
    s = s_init[:]
    j = 0
    ksa_swaps: List[Dict[str, Any]] = []
    for i in range(256):
        j_prev = j
        j = (j + s[i] + t_arr[i]) & 0xFF
        val_i, val_j = s[i], s[j]
        s[i], s[j] = s[j], s[i]
        # Store first 24 swaps plus last 4 swaps for crisp animation + final array
        if i < 24 or i >= 252:
            ksa_swaps.append(
                {
                    "i": i,
                    "j_prev": j_prev,
                    "j": j,
                    "key_byte": t_arr[i],
                    "val_i": val_i,
                    "val_j": val_j,
                    "s_snapshot": s[:32],
                }
            )
    s_after_ksa = s[:]

    # Step 4 & 5: PRGA & XOR
    i = 0
    j = 0
    prga_steps: List[Dict[str, Any]] = []
    keystream = bytearray()
    ciphertext = bytearray()
    for idx, p_byte in enumerate(pt_bytes):
        i = (i + 1) & 0xFF
        j = (j + s[i]) & 0xFF
        si, sj = s[i], s[j]
        s[i], s[j] = s[j], s[i]
        t_idx = (s[i] + s[j]) & 0xFF
        k_byte = s[t_idx]
        c_byte = p_byte ^ k_byte
        keystream.append(k_byte)
        ciphertext.append(c_byte)
        prga_steps.append(
            {
                "byte_idx": idx,
                "i": i,
                "j": j,
                "si": si,
                "sj": sj,
                "t_idx": t_idx,
                "k_byte": k_byte,
                "p_byte": p_byte,
                "c_byte": c_byte,
                "s_head": s[:32],
            }
        )

    final_bytes = bytes(ciphertext)
    final_hex = bytes_to_hex(final_bytes)
    final_bin = bytes_to_bin(final_bytes, limit_bytes=8)
    ks_hex = bytes_to_hex(bytes(keystream))

    steps: List[AlgorithmStep] = [
        AlgorithmStep(
            step_id="rc4_overview",
            step_number=1,
            short_title="1. Overview",
            full_title="STEP 1: RC4 Overview — Byte-Oriented Stream Cipher Architecture",
            breadcrumb="MODE: Guided Walkthrough | STEP 1: RC4 Stream Cipher Overview",
            theory_title="RC4 Stream Cipher",
            theory_points=[
                "Maintains a 256-byte secret permutation table S[0..255].",
                "Phase 1 (KSA): Key-Scheduling Algorithm scrambles S using the secret key.",
                "Phase 2 (PRGA): Pseudo-Random Generation Algorithm emits 1 keystream byte per step.",
                "Ciphertext is produced by XORing plaintext bytes with keystream bytes: Cᵢ = Pᵢ ⊕ Kᵢ.",
            ],
            visual_type="rc4_overview",
            visual_data={
                "pt_hex": bytes_to_hex(pt_bytes),
                "key_hex": bytes_to_hex(key_bytes),
                "pt_len": len(pt_bytes),
                "key_len": len(key_bytes),
            },
            live_output_hex="-- PENDING -- (Initializing RC4)",
            live_output_bin=bytes_to_bin(pt_bytes, limit_bytes=6) + " [Plaintext]",
            output_status="Ready",
        ),
        AlgorithmStep(
            step_id="rc4_init",
            step_number=2,
            short_title="2. State Init (S[0..255])",
            full_title="STEP 2: State Vector Initialization — Identity Permutation S & Key Array T",
            breadcrumb="MODE: Guided Walkthrough | STEP 2: S-Array Identity Setup",
            theory_title="Identity Permutation & Key Tiling",
            theory_points=[
                "S[i] is initialized linearly to i for i = 0..255 (0x00 to 0xFF).",
                f"Key ({len(key_bytes)} bytes) is repeated across T[0..255]: T[i] = Key[i mod {len(key_bytes)}].",
                "This forms the starting state before key-dependent swapping begins.",
            ],
            visual_type="rc4_init",
            visual_data={"s_init": s_init, "t_arr": t_arr, "key_bytes": key_bytes},
            live_output_hex="00 01 02 03 ... FC FD FE FF",
            live_output_bin="00000000 00000001 00000010 ... [S Init]",
            output_status="State Initialized",
        ),
        AlgorithmStep(
            step_id="rc4_ksa",
            step_number=3,
            short_title="3. KSA (Key Scheduling)",
            full_title="STEP 3: Key-Scheduling Algorithm (KSA) — Scrambling S with Pointers i & j",
            breadcrumb="MODE: Guided Walkthrough | STEP 3: KSA 256-Step Swap Loop",
            theory_title="Key-Scheduling Algorithm (KSA)",
            theory_points=[
                "Iterates i from 0 to 255 across the entire 256-byte state array.",
                "Updates j = (j + S[i] + T[i]) mod 256.",
                "Swaps S[i] ↔ S[j] in place, injecting key entropy into every entry.",
                "Watch pointers i and j jump and swap cells in S.",
            ],
            visual_type="rc4_ksa",
            visual_data={"swaps": ksa_swaps, "s_after_ksa": s_after_ksa},
            live_output_hex=bytes_to_hex(bytes(s_after_ksa[:8])) + " ... [S After KSA]",
            live_output_bin=bytes_to_bin(bytes(s_after_ksa[:6])) + " [Scrambled S]",
            output_status="KSA Complete",
            substeps_count=len(ksa_swaps),
        ),
        AlgorithmStep(
            step_id="rc4_prga",
            step_number=4,
            short_title="4. PRGA (Keystream)",
            full_title="STEP 4: PRGA — Generating Keystream Bytes K = S[(S[i] + S[j]) mod 256]",
            breadcrumb="MODE: Guided Walkthrough | STEP 4: Pseudo-Random Keystream Generation",
            theory_title="PRGA Keystream Emission",
            theory_points=[
                "For each plaintext byte: i = (i + 1) mod 256, j = (j + S[i]) mod 256.",
                "Swap S[i] ↔ S[j], then compute lookup index t = (S[i] + S[j]) mod 256.",
                "Emit keystream byte K = S[t].",
                f"Generated Keystream ({len(keystream)} bytes): {ks_hex}",
            ],
            visual_type="rc4_prga",
            visual_data={"prga_steps": prga_steps, "s_after_ksa": s_after_ksa, "ks_hex": ks_hex},
            live_output_hex=f"Keystream: {ks_hex}",
            live_output_bin=bytes_to_bin(bytes(keystream), limit_bytes=6) + " [Keystream]",
            output_status="Keystream Generated",
            substeps_count=max(1, len(prga_steps)),
        ),
        AlgorithmStep(
            step_id="rc4_xor",
            step_number=5,
            short_title="5. Stream XOR (P ⊕ K)",
            full_title="STEP 5: Byte-by-Byte Stream XOR — Combining Plaintext with Keystream",
            breadcrumb="MODE: Guided Walkthrough | STEP 5: Plaintext ⊕ Keystream → Ciphertext",
            theory_title="Stream Cipher XOR Mixing",
            theory_points=[
                "Each plaintext byte Pₙ is XORed directly with its corresponding keystream byte Kₙ.",
                "XOR is self-inverse: encrypting and decrypting use the exact same operation.",
                f"Plaintext: {bytes_to_hex(pt_bytes)}  ⊕  Keystream: {ks_hex}",
            ],
            visual_type="rc4_xor",
            visual_data={"prga_steps": prga_steps, "pt_bytes": pt_bytes, "keystream": bytes(keystream), "cipher": final_bytes},
            live_output_hex=final_hex,
            live_output_bin=final_bin,
            output_status="XOR Mixing",
            substeps_count=max(1, len(prga_steps)),
        ),
        AlgorithmStep(
            step_id="rc4_final",
            step_number=6,
            short_title=f"6. Final {out_noun}",
            full_title=f"STEP 6: Final RC4 {out_noun} — Stream {'Decryption' if is_dec else 'Encryption'} Complete",
            breadcrumb=f"MODE: {'Decryption' if is_dec else 'Encryption'} | STEP 6: Final RC4 Output",
            theory_title=f"RC4 {'Decryption' if is_dec else 'Encryption'} Complete",
            theory_points=[
                f"Input Hex: {bytes_to_hex(pt_bytes)}",
                f"Keystream Hex: {ks_hex}",
                f"Final {out_noun}: {final_hex}",
            ],
            visual_type="rc4_final",
            visual_data={
                "pt_hex": bytes_to_hex(pt_bytes),
                "key_hex": bytes_to_hex(key_bytes),
                "ks_hex": ks_hex,
                "cipher_hex": final_hex,
                "prga_steps": prga_steps,
            },
            live_output_hex=final_hex,
            live_output_bin=final_bin,
            output_status="Complete",
        ),
    ]

    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return AlgorithmResult(
        algorithm_id="RC4",
        algorithm_name="Rivest Cipher 4 (RC4)",
        category="Stream Cipher",
        plaintext_hex=bytes_to_hex(pt_bytes),
        plaintext_bin=bytes_to_bin(pt_bytes, limit_bytes=8),
        key_hex=bytes_to_hex(key_bytes),
        key_bin=bytes_to_bin(key_bytes, limit_bytes=8),
        final_hex=final_hex,
        final_bin=final_bin,
        steps=steps,
        elapsed_ms=elapsed_ms,
        extra_info={"keystream_hex": ks_hex},
    )
