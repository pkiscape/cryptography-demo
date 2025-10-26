#!/usr/bin/env python3

"""
=========================================
Eliptic Curve Diffie Hellman Demo
=========================================

"""
import os
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def generate_keys():
    """Generate Keys and plot EC params"""

    # Generate Keypair for Bob
    bob_private_key = ec.generate_private_key(ec.SECP384R1())

    # Generate Keypair for Alice
    alice_private_key = ec.generate_private_key(ec.SECP384R1())

    # Fetch public key for Alice and Bob
    alice_public_key = alice_private_key.public_key()
    bob_public_key = bob_private_key.public_key()

    return {
        "bob": {"private_key": bob_private_key, "public_key": bob_public_key},
        "alice": {"private_key": alice_private_key, "public_key": alice_public_key},
    }


def ecdh(keys):
    """Using ECDH and a KDF to derive a Symmetric key"""

    print("Bob will now perform ECDH with his private key and Alice's public key")

    bob_private_key = keys.get("bob").get("private_key")
    alice_public_key = keys.get("alice").get("public_key")
    bob_shared_secret = bob_private_key.exchange(ec.ECDH(), alice_public_key)

    print(f"Bob's Shared secret: {bob_shared_secret.hex()}")
    input("Press enter to continue...")
    print("Bob will now perform a KDF (HKDF)")
    shared_salt = os.urandom(16)
    print(f"Bob using salt: {shared_salt}")
    bob_derived_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=shared_salt,
        info=b"hello there!",
    ).derive(bob_shared_secret)
    print(f"Derived Symmetric Key: {bob_derived_key.hex()}")

    input("Press enter to continue...")

    print("Alice will now perform ECDH with her private key and Bob's public key")
    alice_private_key = keys.get("alice").get("private_key")
    bob_public_key = keys.get("bob").get("public_key")

    alice_shared_secret = alice_private_key.exchange(ec.ECDH(), bob_public_key)
    print(f"Alice's Shared secret: {alice_shared_secret.hex()}")
    input("Press enter to continue...")
    print("Alice will now perform a KDF (HKDF)")
    print(f"Alice using salt (must be the same as Bob's): {shared_salt}")

    alice_derived_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=shared_salt,
        info=b"hello there!",
    ).derive(alice_shared_secret)
    print(f"Derived Symmetric Key: {alice_derived_key.hex()}")


def main():
    print("Generating keypairs for Alice and Bob")
    keys = generate_keys()
    print("Type: ECC SECP384R1")
    input("Press enter to continue...")

    ecdh(keys)
    input("Press enter to continue...")


if __name__ == "__main__":
    main()
