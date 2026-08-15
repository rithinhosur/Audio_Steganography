import os
import struct

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC


# ============================================================
# Payload format
# ============================================================
#
# MAGIC          : 4 bytes
# VERSION        : 1 byte
# PAYLOAD_LENGTH : 4 bytes
# SALT           : 16 bytes
# NONCE          : 12 bytes
# CIPHERTEXT     : variable length
#
# ============================================================

MAGIC = b"SAS1"
VERSION = 1

SALT_SIZE = 16
NONCE_SIZE = 12
KEY_SIZE = 32

HEADER_SIZE = 4 + 1 + 4

PBKDF2_ITERATIONS = 600_000


def derive_key(password: str, salt: bytes) -> bytes:
    """Derive a 256-bit AES key from a password."""

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
    )

    return kdf.derive(password.encode("utf-8"))


def encrypt_message(message: bytes, password: str) -> bytes:
    """Encrypt a message using password-based AES-256-GCM."""

    salt = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)

    key = derive_key(password, salt)

    aes = AESGCM(key)

    ciphertext = aes.encrypt(
        nonce,
        message,
        None
    )

    # Everything after the first 9 bytes
    # is the encrypted payload.
    payload_body = (
        salt
        + nonce
        + ciphertext
    )

    total_payload_length = HEADER_SIZE + len(payload_body)

    # Store the payload length as an unsigned 32-bit integer.
    header = (
        MAGIC
        + bytes([VERSION])
        + struct.pack(">I", total_payload_length)
    )

    return header + payload_body


def get_payload_size(header: bytes) -> int:
    """Read the total payload size from the payload header."""

    if len(header) < HEADER_SIZE:
        raise ValueError("Payload header is incomplete")

    magic = header[0:4]

    if magic != MAGIC:
        raise ValueError("Invalid payload format")

    version = header[4]

    if version != VERSION:
        raise ValueError("Unsupported payload version")

    payload_length = struct.unpack(
        ">I",
        header[5:9]
    )[0]

    if payload_length < HEADER_SIZE + SALT_SIZE + NONCE_SIZE + 16:
        raise ValueError("Invalid payload length")

    return payload_length


def decrypt_message(payload: bytes, password: str) -> bytes:
    """Decrypt a payload created by encrypt_message()."""

    if len(payload) < HEADER_SIZE:
        raise ValueError("Payload is too short")

    expected_length = get_payload_size(
        payload[:HEADER_SIZE]
    )

    if len(payload) != expected_length:
        raise ValueError("Payload length mismatch")

    position = HEADER_SIZE

    salt = payload[
        position:position + SALT_SIZE
    ]
    position += SALT_SIZE

    nonce = payload[
        position:position + NONCE_SIZE
    ]
    position += NONCE_SIZE

    ciphertext = payload[position:]

    if len(ciphertext) < 16:
        raise ValueError("Ciphertext is too short")

    key = derive_key(password, salt)

    aes = AESGCM(key)

    try:
        plaintext = aes.decrypt(
            nonce,
            ciphertext,
            None
        )
    except InvalidTag:
        raise ValueError(
            "Invalid password or corrupted payload"
        )

    return plaintext