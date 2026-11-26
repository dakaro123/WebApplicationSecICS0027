import json
import os

from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def wipe_buffer(buffer):
    for index in range(len(buffer)):
        buffer[index] = 0


def derive_vault_key(master_password, salt):
    return bytearray(
        hash_secret_raw(
            secret=master_password.encode("utf-8"),
            salt=salt,
            time_cost=3,
            memory_cost=65536,
            parallelism=4,
            hash_len=32,
            type=Type.ID
        )
    )


def encrypt_entry(key, service, username, password, notes):
    data = {
        "service": service,
        "username": username,
        "password": password,
        "notes": notes
    }

    plaintext = bytearray(
        json.dumps(data).encode("utf-8")
    )

    nonce = os.urandom(12)

    aes = AESGCM(key)

    try:
        encrypted_data = aes.encrypt(
            nonce,
            plaintext,
            None
        )

    finally:
        wipe_buffer(plaintext)

    return encrypted_data, nonce


def decrypt_entry(key, encrypted_data, nonce):
    aes = AESGCM(key)

    plaintext = bytearray(
        aes.decrypt(
            nonce,
            encrypted_data,
            None
        )
    )

    try:
        return json.loads(
            plaintext.decode("utf-8")
        )

    finally:
        wipe_buffer(plaintext)
