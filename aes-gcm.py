#!/usr/bin/env python3

"""
=========================================
AES-GCM Demo
=========================================

"""

import os, json
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from colorama import Fore, Back, Style, init


def normal_encrypt_decrypt():
    """Shows a normal encrypt/decrypt with AES-GCM"""
    plaintext = "This is a plaintext string to be encrypted"
    print(Fore.GREEN + "Encrypting: " + Fore.WHITE + plaintext)

    # AAD: bind headers. In the AWS KMS ESDK, this is encryption context
    aad = str({"platform": "python", "usage": "gcm", "version": 1})
    print(Fore.GREEN + "AAD: " + Fore.WHITE + aad)

    # Key generate
    key = AESGCM.generate_key(bit_length=128)
    print(Fore.GREEN + "Secret key: " + Fore.WHITE + key.hex())

    # IV generation: "nonce", not secret. Never reuse.
    iv = os.urandom(12)
    print(Fore.GREEN + "IV: " + Fore.WHITE + iv.hex())

    # Initalize key and gcm class
    aes_gcm_init = AESGCM(key)
    print(Fore.MAGENTA + "=======Encrypting=======")

    # Encrypt
    ciphertext = aes_gcm_init.encrypt(iv, plaintext.encode(), aad.encode())
    print(Fore.GREEN + "Ciphertext: " + Fore.WHITE + ciphertext.hex())

    # Decrypt
    print(Fore.MAGENTA + "=======Decrypting=======")
    decrypted_plaintext = aes_gcm_init.decrypt(iv, ciphertext, aad.encode())
    print(Fore.GREEN + "AAD: " + Fore.WHITE + aad)
    print(Fore.GREEN + "Secret key: " + Fore.WHITE + key.hex())
    print(Fore.GREEN + "IV: " + Fore.WHITE + iv.hex())
    print(Fore.GREEN + "Decrypted Plaintext: " + Fore.WHITE + decrypted_plaintext.hex())


def iv_reuse():
    """Shows why it's a bad idea to re-use IVs in GCM"""

    def xor_bytes(a: bytes, b: bytes) -> bytes:
        """Standard XOR"""
        return bytes(x ^ y for x, y in zip(a, b))

    # Fixed key/iv (demo only) – reusing this IV is the vulnerability
    key = AESGCM.generate_key(bit_length=128)
    iv = os.urandom(12)

    # AAD
    aad_bytes = json.dumps(
        {"platform": "python", "usage": "gcm", "version": 2},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")

    print(Fore.GREEN + "Secret key: " + Fore.WHITE + key.hex())
    print(Fore.GREEN + "IV (being reused): " + Fore.WHITE + iv.hex())
    print(Fore.GREEN + "AAD: " + Fore.WHITE + aad_bytes.decode())

    aes = AESGCM(key)

    # Two plaintexts of exactly the same length
    plaintext_one = b"this is plaintext1"
    plaintext_two = b"this is plaintext2"

    print(
        Fore.GREEN
        + "Scenario:"
        + Fore.WHITE
        + f"""
        Encrypt two same length plaintexts with the SAME (key, IV, AAD).
        Assume I only know plaintext 1, not plaintext 2.
        Plaintext 1: {plaintext_one.decode()}
        """
    )

    ciphertext_one = aes.encrypt(iv, plaintext_one, aad_bytes)
    ciphertext_two = aes.encrypt(iv, plaintext_two, aad_bytes)

    tag_len = 16
    ciphertext_one, ciphertext_two = (
        ciphertext_one[:-tag_len],
        ciphertext_two[:-tag_len],
    )

    input("Press space to continue...")

    # Leakage equality: ciphertext_one xor ciphertext_two == plaintext_one xor plaintext_two
    print("XORing Ciphertext 1 and Ciphertext 2")
    leak_ciphertext = xor_bytes(ciphertext_one, ciphertext_two)
    print("XORing Plaintext 1 and Plaintext 2")
    leak_plaintext = xor_bytes(plaintext_one, plaintext_two)
    print(
        "Is Ciphertext 1 XOR Ciphertext 2 == Plaintext 1 XOR Plaintext 2?: ",
        leak_ciphertext == leak_plaintext,
    )
    print("We now know that Plaintext 1 and Plaintext 2 are the same length")
    print(Fore.GREEN + "If plaintext 1 is known, recover plaintext 2")
    input("Press space to continue...")

    print("XOR ciphertext 1 and plaintext 1")
    keystream = xor_bytes(ciphertext_one, plaintext_one)
    print("Get Plaintext 2 without any known Secret Key, AAD, or IV.")
    print("XOR ciphertext 2 and keystream of ciphertext 1 and plaintext 1")
    recovered_two = xor_bytes(ciphertext_two, keystream)
    print("Recovered plaintext two:", recovered_two.decode())


def main():
    init(autoreset=True)
    print(Fore.CYAN + "=======================AES-GCM Demo=======================")
    normal_encrypt_decrypt()
    print(Fore.CYAN + "==========================================================\n")
    input("Press space to continue...")
    print(
        Fore.RED + "=======================IV Reuse in AES-GCM======================="
    )
    iv_reuse()
    input("Press space to continue...")


if __name__ == "__main__":
    main()
