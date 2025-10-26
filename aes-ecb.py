#!/usr/bin/env python3

"""
=========================================
Demonstrating why AES-ECB is bad
=========================================

Usage:
  python3 aes-ecb.py --input myimage.png

This encrypts ONLY the raw pixel bytes (not headers/metadata) and rebuilds
images from the ciphertext to show that ECB leaks structure while CBC does not.

Requirements:
  pip install pillow cryptography
"""

import os
import sys
import argparse
from pathlib import Path
from PIL import Image
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
import secrets

# --------- crypto helpers ---------
BLOCK = 16  # AES block size in bytes


def pkcs7_pad(b: bytes, block_size: int = BLOCK) -> bytes:
    pad_len = block_size - (len(b) % block_size)
    return b + bytes([pad_len]) * pad_len


def aes_ecb_encrypt(plaintext: bytes, key: bytes) -> bytes:
    """ECB, with no IV as you can see"""
    cipher = Cipher(algorithms.AES(key), modes.ECB(), backend=default_backend())
    enc = cipher.encryptor()
    return enc.update(plaintext) + enc.finalize()


def aes_cbc_encrypt(plaintext: bytes, key: bytes, iv: bytes) -> bytes:
    """CBC, using IVs to make things more secure"""
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    enc = cipher.encryptor()
    return enc.update(plaintext) + enc.finalize()


# --------- main routine ---------
def process_image(input_path: Path) -> None:
    # Loads in grayscale for 1 byte/pixel for simplicity
    try:
        img = Image.open(input_path).convert("L")
    except Exception as e:
        print(f"[-] Failed to open image: {e}", file=sys.stderr)
        sys.exit(2)

    w, h = img.size
    raw = img.tobytes()
    orig_len = len(raw)

    # Pad the raw pixel buffer to AES block size
    padded = pkcs7_pad(raw, BLOCK)
    key = secrets.token_bytes(16)  # AES-128
    iv = secrets.token_bytes(16)
    ct_ecb = aes_ecb_encrypt(padded, key)[:orig_len]
    ct_cbc = aes_cbc_encrypt(padded, key, iv)[:orig_len]

    # Rebuild images from ciphertext bytes
    img_ecb = Image.frombytes("L", (w, h), ct_ecb)
    img_cbc = Image.frombytes("L", (w, h), ct_cbc)

    # Output paths
    stem = input_path.with_suffix("")
    out_ecb = Path(f"{stem}_ecb.png")
    out_cbc = Path(f"{stem}_cbc.png")

    img_ecb.save(out_ecb)
    img_cbc.save(out_cbc)

    print("[+] Saved:")
    print(f"    - ECB leaks structure: {out_ecb}")
    print(f"    - CBC hides structure: {out_cbc}")
    print(
        "\nNote: This demo encrypts only pixel data for visualization. "
        "Never use ECB for anything really."
    )


def main():
    parser = argparse.ArgumentParser(
        description="AES-ECB vs CBC image demo (encrypts raw pixel bytes)."
    )
    parser.add_argument(
        "--input", "-i", required=True, help="Path to input image (e.g., myimage.png)"
    )
    args = parser.parse_args()

    process_image(Path(args.input))


if __name__ == "__main__":
    main()
