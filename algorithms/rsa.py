"""Educational RSA Asymmetric Encryption with full modular arithmetic trace."""

import math
import time
from typing import Any, Dict, List, Tuple

from . import (
    AlgorithmResult,
    AlgorithmStep,
    bytes_to_bin,
    bytes_to_hex,
    parse_input_to_bytes,
)

DEFAULT_PLAINTEXT_HEX = "4849"  # "HI" -> fits cleanly in textbook & 1024-bit RSA
DEFAULT_KEY_HEX = "3D:3B:11"  # p=61, q=53, e=17 (or custom "p,q,e" / hex seed)


def _is_prime(n: int) -> bool:
    if n < 2:
        return False
    small = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)
    for p in small:
        if n == p:
            return True
        if n % p == 0:
            return False
    d = n - 1
    s = 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for a in (2, 3, 5, 7, 11, 13, 17):
        if a >= n:
            continue
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(s - 1):
            x = (x * x) % n
            if x == n - 1:
                break
        else:
            return False
    return True


def _next_prime(start: int) -> int:
    cand = start | 1
    if cand < 17:
        cand = 17
    while not _is_prime(cand):
        cand += 2
    return cand


def _egcd(a: int, b: int) -> Tuple[int, int, int]:
    if a == 0:
        return b, 0, 1
    g, x1, y1 = _egcd(b % a, a)
    return g, y1 - (b // a) * x1, x1


def _parse_rsa_key(key_raw: str) -> Tuple[int, int, int]:
    """Parse p, q, e from comma/colon separated ints or derive educational primes from hex seed."""
    text = key_raw.strip()
    if not text:
        return 61, 53, 17

    for sep in (",", ":", ";", " "):
        if sep in text:
            parts = [p.strip() for p in text.replace(",", sep).replace(":", sep).split(sep) if p.strip()]
            if len(parts) >= 2:
                try:
                    p = int(parts[0], 0)
                    q = int(parts[1], 0)
                    e = int(parts[2], 0) if len(parts) >= 3 else 65537
                    p = _next_prime(max(17, p))
                    q = _next_prime(max(19, q))
                    if p == q:
                        q = _next_prime(q + 2)
                    phi = (p - 1) * (q - 1)
                    if math.gcd(e, phi) != 1 or e >= phi:
                        for cand in (17, 3, 5, 7, 11, 13, 65537):
                            if cand < phi and math.gcd(cand, phi) == 1:
                                e = cand
                                break
                    return p, q, e
                except ValueError:
                    pass

    # Derive two clean primes from key seed bytes so arbitrary keys work seamlessly
    seed_bytes = parse_input_to_bytes(text, is_hex=True, default_bytes=b"\x3D\x3B")
    if len(seed_bytes) == 1:
        p = _next_prime(53 + seed_bytes[0])
        q = _next_prime(101 + seed_bytes[0] * 3)
    else:
        half = max(1, len(seed_bytes) // 2)
        a = int.from_bytes(seed_bytes[:half], "big") % 5000 + 53
        b = int.from_bytes(seed_bytes[half:], "big") % 5000 + 67
        p = _next_prime(a)
        q = _next_prime(b)
    if p == q:
        q = _next_prime(q + 4)
    phi = (p - 1) * (q - 1)
    e = 17 if math.gcd(17, phi) == 1 else 65537
    while math.gcd(e, phi) != 1:
        e += 2
    return p, q, e


def _square_and_multiply_trace(base: int, exp: int, mod: int) -> List[Dict[str, Any]]:
    bits = bin(exp)[2:]
    trace: List[Dict[str, Any]] = []
    acc = 1
    for idx, bit_ch in enumerate(bits):
        before = acc
        squared = (acc * acc) % mod
        if bit_ch == "1":
            after = (squared * (base % mod)) % mod
            op = f"Square & Multiply (bit=1): ({before}² × {base % mod}) mod {mod}"
        else:
            after = squared
            op = f"Square Only (bit=0): {before}² mod {mod}"
        trace.append(
            {
                "step": idx + 1,
                "bit": int(bit_ch),
                "before": before,
                "squared": squared,
                "after": after,
                "op": op,
            }
        )
        acc = after
    return trace


def run_rsa(
    plaintext_raw: str,
    key_raw: str,
    is_hex: bool = True,
    is_key_hex: bool | None = None,
    mode: str = "encrypt",
) -> AlgorithmResult:
    """Execute RSA key generation, encryption or decryption, and verification trace."""
    t0 = time.perf_counter()
    is_dec = mode.lower() == "decrypt"

    pt_bytes = parse_input_to_bytes(
        plaintext_raw, is_hex=is_hex, default_bytes=bytes.fromhex(DEFAULT_PLAINTEXT_HEX)
    )
    p, q, e = _parse_rsa_key(key_raw)

    # Ensure modulus n > 255 so byte-wise or multi-byte encoding always stays < n
    while p * q <= 255:
        q = _next_prime(q + 2)
    n = p * q
    phi = (p - 1) * (q - 1)
    if math.gcd(e, phi) != 1 or e >= phi:
        e = 3
        while math.gcd(e, phi) != 1:
            e += 2
    _, d_raw, _ = _egcd(e, phi)
    d = d_raw % phi

    c_width = max(2, (n.bit_length() + 7) // 8)
    if is_dec:
        # Parse fixed-width ciphertext blocks or single integer block
        if len(pt_bytes) >= c_width and len(pt_bytes) % c_width == 0:
            msg_blocks = [int.from_bytes(pt_bytes[i : i + c_width], "big") % n for i in range(0, len(pt_bytes), c_width)]
            block_mode = f"{c_width}-byte Ciphertext Blocks"
        else:
            msg_blocks = [int.from_bytes(pt_bytes, "big") % n]
            block_mode = "Single Ciphertext Integer"
        active_exp = d
        m0 = msg_blocks[0]
        exp_trace = _square_and_multiply_trace(m0, active_exp, n)
        out_blocks = [pow(c, d, n) for c in msg_blocks]
        verify_blocks = [pow(m, e, n) for m in out_blocks]
        if all(b <= 255 for b in out_blocks):
            out_bytes = bytes(out_blocks)
        else:
            out_bytes = b"".join(b.to_bytes(max(1, (b.bit_length() + 7) // 8), "big") for b in out_blocks)
        out_noun = "Recovered Plaintext"
        exp_sym = "d"
    else:
        # Encode plaintext: if entire integer < n, single block; otherwise byte-by-byte blocks
        pt_int_full = int.from_bytes(pt_bytes, "big")
        if pt_int_full < n:
            msg_blocks = [pt_int_full]
            block_mode = "Single Integer Block"
        else:
            msg_blocks = list(pt_bytes)
            block_mode = "Byte-wise Blocks (Mᵢ < n)"
        active_exp = e
        m0 = msg_blocks[0]
        exp_trace = _square_and_multiply_trace(m0, active_exp, n)
        out_blocks = [pow(m, e, n) for m in msg_blocks]
        verify_blocks = [pow(c, d, n) for c in out_blocks]
        out_bytes = b"".join(c.to_bytes(c_width, "big") for c in out_blocks)
        out_noun = "Ciphertext"
        exp_sym = "e"

    final_hex = bytes_to_hex(out_bytes)
    final_bin = bytes_to_bin(out_bytes, limit_bytes=8)

    key_repr = f"p={p}, q={q}, e={e}"
    key_bytes = n.to_bytes(c_width, "big")

    steps: List[AlgorithmStep] = [
        AlgorithmStep(
            step_id="rsa_overview",
            step_number=1,
            short_title="1. Overview",
            full_title="STEP 1: RSA Overview — Public-Key Asymmetric Cryptosystem",
            breadcrumb="MODE: Guided Walkthrough | STEP 1: RSA Architecture Overview",
            theory_title="Rivest–Shamir–Adleman (RSA)",
            theory_points=[
                "Asymmetric cryptosystem using Public Key (e, n) and Private Key (d, n).",
                "Security relies on the hardness of factoring large n = p × q.",
                "Encryption computes C = Mᵉ mod n; Decryption recovers M = Cᵈ mod n.",
                f"Active Parameters: p = {p}, q = {q}, e = {e} ({block_mode}).",
            ],
            visual_type="rsa_overview",
            visual_data={"p": p, "q": q, "e": e, "n": n, "pt_hex": bytes_to_hex(pt_bytes)},
            live_output_hex="-- PENDING -- (Initializing RSA)",
            live_output_bin=bytes_to_bin(pt_bytes, limit_bytes=6) + " [Plaintext]",
            output_status="Ready",
        ),
        AlgorithmStep(
            step_id="rsa_primes",
            step_number=2,
            short_title="2. Primes p, q → n & φ(n)",
            full_title="STEP 2: Modulus & Totient — Computing n = p × q and φ(n) = (p−1)(q−1)",
            breadcrumb="MODE: Guided Walkthrough | STEP 2: Prime Multiplication & Totient",
            theory_title="Modulus n and Euler Totient φ(n)",
            theory_points=[
                f"Selected prime p = {p} and distinct prime q = {q}.",
                f"RSA Modulus n = p × q = {p} × {q} = {n}.",
                f"Euler Totient φ(n) = (p − 1)(q − 1) = {p - 1} × {q - 1} = {phi}.",
                "φ(n) counts integers < n coprime to n and remains secret.",
            ],
            visual_type="rsa_primes",
            visual_data={"p": p, "q": q, "n": n, "phi": phi},
            live_output_hex=f"n=0x{n:X} ({n})  phi={phi}",
            live_output_bin=f"{n:b}"[:32] + " [Modulus n]",
            output_status="Modulus Computed",
        ),
        AlgorithmStep(
            step_id="rsa_keys",
            step_number=3,
            short_title="3. Exponents (e, d)",
            full_title="STEP 3: Key Pair — Public Exponent e & Modular Inverse d = e⁻¹ mod φ(n)",
            breadcrumb="MODE: Guided Walkthrough | STEP 3: Public/Private Exponent Derivation",
            theory_title="Public & Private Exponents",
            theory_points=[
                f"Public exponent e = {e} satisfies gcd({e}, {phi}) = 1.",
                f"Private exponent d = {d} via Extended Euclidean Algorithm.",
                f"Verification: (e × d) mod φ(n) = ({e} × {d}) mod {phi} = {(e * d) % phi}.",
                f"Public Key = ({e}, {n})  |  Private Key = ({d}, {n}).",
            ],
            visual_type="rsa_keys",
            visual_data={"e": e, "d": d, "n": n, "phi": phi},
            live_output_hex=f"Pub=({e},{n}) Priv=({d},{n})",
            live_output_bin=f"{d:b}"[:32] + " [Private d]",
            output_status="Key Pair Ready",
        ),
        AlgorithmStep(
            step_id="rsa_encode",
            step_number=4,
            short_title="4. Message Encoding (M)",
            full_title="STEP 4: Message Encoding — Mapping Plaintext Bytes to Integer M < n",
            breadcrumb="MODE: Guided Walkthrough | STEP 4: Plaintext Integer Representation",
            theory_title="Message Integer Mapping",
            theory_points=[
                f"Input bytes ({bytes_to_hex(pt_bytes)}) mapped to {len(msg_blocks)} block(s) < n.",
                f"Primary block M₀ = {m0} (0x{m0:X}).",
                "RSA requires 0 ≤ M < n so encryption modulo n is uniquely invertible.",
            ],
            visual_type="rsa_encode",
            visual_data={"pt_bytes": pt_bytes, "msg_blocks": msg_blocks, "n": n, "mode": block_mode},
            live_output_hex=f"M0=0x{m0:X} ({m0})",
            live_output_bin=f"{m0:016b} [M0]",
            output_status="Message Encoded",
        ),
        AlgorithmStep(
            step_id="rsa_modexp",
            step_number=5,
            short_title=f"5. Modular Exp ({'Cᵈ' if is_dec else 'Mᵉ'} mod n)",
            full_title=f"STEP 5: Square-and-Multiply — Computing {'M = Cᵈ' if is_dec else 'C = Mᵉ'} mod n",
            breadcrumb="MODE: Guided Walkthrough | STEP 5: Modular Exponentiation Ring",
            theory_title="Fast Modular Exponentiation",
            theory_points=[
                f"Exponent {exp_sym} = {active_exp} in binary is {bin(active_exp)[2:]}.",
                "Scans bits left-to-right: always square, and multiply by base when bit = 1.",
                f"Intermediate values are reduced mod n ({n}) at every step to prevent overflow.",
                f"Block 0 Output = {m0}^{active_exp} mod {n} = {out_blocks[0]} (0x{out_blocks[0]:X}).",
            ],
            visual_type="rsa_modexp",
            visual_data={
                "m": m0,
                "e": active_exp,
                "n": n,
                "c": out_blocks[0],
                "trace": exp_trace,
            },
            live_output_hex=f"Out0=0x{out_blocks[0]:X} ({out_blocks[0]})",
            live_output_bin=f"{out_blocks[0]:016b} [Out0]",
            output_status="Modular Exponentiation",
            substeps_count=len(exp_trace),
        ),
        AlgorithmStep(
            step_id="rsa_verify",
            step_number=6,
            short_title=f"6. Inverse Check ({'Mᵉ' if is_dec else 'Cᵈ'} mod n)",
            full_title="STEP 6: Round-Trip Verification — Confirming Euler Bijection",
            breadcrumb="MODE: Guided Walkthrough | STEP 6: Inverse Exponent Check",
            theory_title="Euler's Theorem Verification",
            theory_points=[
                f"Applying inverse exponent {'e' if is_dec else 'd'} = {e if is_dec else d}: {out_blocks[0]}^{e if is_dec else d} mod {n}.",
                f"Recovered input block = {verify_blocks[0]} == original ({m0}).",
                "Confirms mathematical bijection M^(e·d) ≡ M (mod n).",
            ],
            visual_type="rsa_verify",
            visual_data={
                "c0": out_blocks[0],
                "d": e if is_dec else d,
                "n": n,
                "m0": m0,
                "recovered": verify_blocks[0],
            },
            live_output_hex=f"Check={verify_blocks[0]} (Match: {verify_blocks == msg_blocks})",
            live_output_bin=f"{verify_blocks[0]:016b} [Verified]",
            output_status="Verified",
        ),
        AlgorithmStep(
            step_id="rsa_final",
            step_number=7,
            short_title=f"7. Final {out_noun}",
            full_title=f"STEP 7: Final RSA {out_noun} — Complete",
            breadcrumb=f"MODE: {'Decryption' if is_dec else 'Encryption'} | STEP 7: Final RSA Output",
            theory_title=f"RSA {'Decryption' if is_dec else 'Encryption'} Complete",
            theory_points=[
                f"Public Key (e, n): ({e}, {n})  |  Private d: {d}",
                f"Output Blocks: {out_blocks[:6]}{'...' if len(out_blocks) > 6 else ''}",
                f"Final Encoded Hex: {final_hex}",
            ],
            visual_type="rsa_final",
            visual_data={
                "p": p,
                "q": q,
                "n": n,
                "e": e,
                "d": d,
                "msg_blocks": msg_blocks,
                "cipher_blocks": out_blocks,
                "cipher_hex": final_hex,
            },
            live_output_hex=final_hex,
            live_output_bin=final_bin,
            output_status="Complete",
        ),
    ]

    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return AlgorithmResult(
        algorithm_id="RSA",
        algorithm_name="RSA Public-Key Cryptosystem",
        category="Asymmetric Cipher",
        plaintext_hex=bytes_to_hex(pt_bytes),
        plaintext_bin=bytes_to_bin(pt_bytes, limit_bytes=8),
        key_hex=key_repr,
        key_bin=bytes_to_bin(key_bytes, limit_bytes=6),
        final_hex=final_hex,
        final_bin=final_bin,
        steps=steps,
        elapsed_ms=elapsed_ms,
        extra_info={"n": n, "e": e, "d": d, "p": p, "q": q},
    )
