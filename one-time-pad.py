#!/usr/bin/env python3

"""
=========================================
One Time Pad Demo
=========================================

"""


def main():
    plaintext = input("Enter your message: ").encode("utf-8")
    key = input(f"Enter a key of length {len(plaintext)} characters: ")
    pad = key.encode("utf-8")

    if len(pad) != len(plaintext):
        raise ValueError("Key length must exactly match the message length!")

    ciphertext, pad = otp_encrypt(plaintext, pad)
    decrypted_text = otp_decrypt(ciphertext, pad)

    print("Ciphertext (hex):", ciphertext.hex())
    print("Pad        (hex):", pad.hex())
    print("Recovered message:", decrypted_text.decode("utf-8"))


def xor_bytes(a: bytes, b: bytes):
    """Standard XOR"""
    if len(a) != len(b):
        raise ValueError("Inputs must be the same length")
    return bytes(x ^ y for x, y in zip(a, b))


def otp_encrypt(plaintext: bytes, pad: bytes) -> tuple[bytes, bytes]:
    """Encrypt plaintext with a one-time pad"""
    if len(pad) != len(plaintext):
        raise ValueError("Pad length must equal plaintext length.")
    ciphertext = xor_bytes(plaintext, pad)
    return ciphertext, pad


def otp_decrypt(ciphertext: bytes, pad: bytes) -> bytes:
    """Decrypt ciphertext with a one-time pad"""
    if len(ciphertext) != len(pad):
        raise ValueError("Ciphertext and pad must be the same length.")
    return xor_bytes(ciphertext, pad)


if __name__ == "__main__":
    main()
