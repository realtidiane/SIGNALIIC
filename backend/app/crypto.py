"""AES-256-GCM. Le contexte (AAD) lie un chiffré à sa colonne ou à son fichier."""
import base64
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import config

_aes = AESGCM(config.DATA_KEY)


def encrypt(data: bytes, context: str) -> bytes:
    nonce = os.urandom(12)
    return nonce + _aes.encrypt(nonce, data, context.encode())


def decrypt(blob: bytes, context: str) -> bytes:
    return _aes.decrypt(blob[:12], blob[12:], context.encode())


def encrypt_str(text: str, context: str) -> str:
    return "v1:" + base64.b64encode(encrypt(text.encode(), context)).decode()


def decrypt_str(token: str, context: str) -> str:
    return decrypt(base64.b64decode(token.removeprefix("v1:")), context).decode()
