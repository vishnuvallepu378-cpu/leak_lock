from __future__ import annotations

import ctypes
import ctypes.util
import hashlib
import hmac
import json
import os
import secrets
import threading
from typing import Any

_key_lock = threading.Lock()
_runtime_ephemeral_key: bytes | None = None


def _load_libcrypto():
    lib_name = ctypes.util.find_library("crypto") or "libcrypto.so.3"
    lib = ctypes.CDLL(lib_name)

    lib.EVP_CIPHER_CTX_new.restype = ctypes.c_void_p
    lib.EVP_CIPHER_CTX_free.argtypes = [ctypes.c_void_p]
    lib.EVP_aes_256_gcm.restype = ctypes.c_void_p

    lib.EVP_EncryptInit_ex.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.c_char_p,
    ]
    lib.EVP_EncryptInit_ex.restype = ctypes.c_int

    lib.EVP_EncryptUpdate.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.POINTER(ctypes.c_int),
        ctypes.c_char_p,
        ctypes.c_int,
    ]
    lib.EVP_EncryptUpdate.restype = ctypes.c_int

    lib.EVP_EncryptFinal_ex.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.POINTER(ctypes.c_int),
    ]
    lib.EVP_EncryptFinal_ex.restype = ctypes.c_int

    lib.EVP_CIPHER_CTX_ctrl.argtypes = [
        ctypes.c_void_p,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_void_p,
    ]
    lib.EVP_CIPHER_CTX_ctrl.restype = ctypes.c_int

    lib.EVP_DecryptInit_ex.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.c_char_p,
    ]
    lib.EVP_DecryptInit_ex.restype = ctypes.c_int

    lib.EVP_DecryptUpdate.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.POINTER(ctypes.c_int),
        ctypes.c_char_p,
        ctypes.c_int,
    ]
    lib.EVP_DecryptUpdate.restype = ctypes.c_int

    lib.EVP_DecryptFinal_ex.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.POINTER(ctypes.c_int),
    ]
    lib.EVP_DecryptFinal_ex.restype = ctypes.c_int

    return lib


_LIBCRYPTO = _load_libcrypto()
_EVP_CTRL_GCM_SET_IVLEN = 0x9
_EVP_CTRL_GCM_GET_TAG = 0x10
_EVP_CTRL_GCM_SET_TAG = 0x11


def _get_audit_key() -> bytes:
    global _runtime_ephemeral_key
    configured = (os.environ.get("AUDIT_ENCRYPTION_KEY") or "").strip()
    if configured:
        return hashlib.sha256(configured.encode("utf-8")).digest()
    with _key_lock:
        if _runtime_ephemeral_key is None:
            _runtime_ephemeral_key = secrets.token_bytes(32)
        return _runtime_ephemeral_key


def hash_password(password: str) -> str:
    salt_hex = secrets.token_bytes(16).hex()
    derived = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt_hex.encode("ascii"),
        n=16384,
        r=8,
        p=1,
        maxmem=32 * 1024 * 1024,
        dklen=64,
    ).hex()
    return f"scrypt${salt_hex}${derived}"


def verify_password(password: str, stored_hash: str | None) -> bool:
    if not stored_hash or not stored_hash.startswith("scrypt$"):
        return False
    parts = stored_hash.split("$")
    if len(parts) != 3:
        return False
    _, salt_hex, hex_digest = parts
    try:
        stored_bytes = bytes.fromhex(hex_digest)
        derived = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt_hex.encode("ascii"),
            n=16384,
            r=8,
            p=1,
            maxmem=32 * 1024 * 1024,
            dklen=64,
        )
        if len(derived) != len(stored_bytes):
            return False
        return hmac.compare_digest(derived, stored_bytes)
    except Exception:
        return False


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def generate_random_token(byte_length: int = 32) -> str:
    return secrets.token_bytes(byte_length).hex()


def encrypt_audit_payload(payload: dict[str, Any]) -> str:
    key = _get_audit_key()
    iv = secrets.token_bytes(12)
    plaintext = json.dumps(payload, separators=(",", ":")).encode("utf-8")

    ctx = _LIBCRYPTO.EVP_CIPHER_CTX_new()
    if not ctx:
        raise RuntimeError("Failed to allocate OpenSSL EVP_CIPHER_CTX")
    try:
        if _LIBCRYPTO.EVP_EncryptInit_ex(ctx, _LIBCRYPTO.EVP_aes_256_gcm(), None, None, None) != 1:
            raise RuntimeError("EVP_EncryptInit_ex cipher init failed")
        if _LIBCRYPTO.EVP_CIPHER_CTX_ctrl(ctx, _EVP_CTRL_GCM_SET_IVLEN, len(iv), None) != 1:
            raise RuntimeError("EVP_CIPHER_CTX_ctrl IVLEN failed")
        if _LIBCRYPTO.EVP_EncryptInit_ex(ctx, None, None, key, iv) != 1:
            raise RuntimeError("EVP_EncryptInit_ex key/iv failed")

        out_buf = ctypes.create_string_buffer(len(plaintext) + 16)
        out_len = ctypes.c_int(0)
        if plaintext:
            if _LIBCRYPTO.EVP_EncryptUpdate(ctx, out_buf, ctypes.byref(out_len), plaintext, len(plaintext)) != 1:
                raise RuntimeError("EVP_EncryptUpdate failed")
        ciphertext = out_buf.raw[: out_len.value]

        final_buf = ctypes.create_string_buffer(16)
        final_len = ctypes.c_int(0)
        if _LIBCRYPTO.EVP_EncryptFinal_ex(ctx, final_buf, ctypes.byref(final_len)) != 1:
            raise RuntimeError("EVP_EncryptFinal_ex failed")
        ciphertext += final_buf.raw[: final_len.value]

        tag_buf = ctypes.create_string_buffer(16)
        if _LIBCRYPTO.EVP_CIPHER_CTX_ctrl(ctx, _EVP_CTRL_GCM_GET_TAG, 16, tag_buf) != 1:
            raise RuntimeError("EVP_CIPHER_CTX_ctrl GET_TAG failed")
        tag = tag_buf.raw[:16]

        return f"aes256gcm${iv.hex()}${tag.hex()}${ciphertext.hex()}"
    finally:
        _LIBCRYPTO.EVP_CIPHER_CTX_free(ctx)


def decrypt_audit_payload(envelope: str) -> dict[str, Any] | None:
    if not envelope or not envelope.startswith("aes256gcm$"):
        return None
    parts = envelope.split("$")
    if len(parts) != 4:
        return None
    try:
        _, iv_hex, tag_hex, data_hex = parts
        iv = bytes.fromhex(iv_hex)
        tag = bytes.fromhex(tag_hex)
        ciphertext = bytes.fromhex(data_hex)
        if len(tag) != 16:
            return None
        key = _get_audit_key()

        ctx = _LIBCRYPTO.EVP_CIPHER_CTX_new()
        if not ctx:
            return None
        try:
            if _LIBCRYPTO.EVP_DecryptInit_ex(ctx, _LIBCRYPTO.EVP_aes_256_gcm(), None, None, None) != 1:
                return None
            if _LIBCRYPTO.EVP_CIPHER_CTX_ctrl(ctx, _EVP_CTRL_GCM_SET_IVLEN, len(iv), None) != 1:
                return None
            if _LIBCRYPTO.EVP_DecryptInit_ex(ctx, None, None, key, iv) != 1:
                return None

            out_buf = ctypes.create_string_buffer(len(ciphertext) + 16)
            out_len = ctypes.c_int(0)
            if ciphertext:
                if _LIBCRYPTO.EVP_DecryptUpdate(ctx, out_buf, ctypes.byref(out_len), ciphertext, len(ciphertext)) != 1:
                    return None
            plaintext = out_buf.raw[: out_len.value]

            tag_buf = ctypes.create_string_buffer(tag, len(tag))
            if _LIBCRYPTO.EVP_CIPHER_CTX_ctrl(ctx, _EVP_CTRL_GCM_SET_TAG, len(tag), tag_buf) != 1:
                return None

            final_buf = ctypes.create_string_buffer(16)
            final_len = ctypes.c_int(0)
            if _LIBCRYPTO.EVP_DecryptFinal_ex(ctx, final_buf, ctypes.byref(final_len)) != 1:
                return None
            plaintext += final_buf.raw[: final_len.value]

            parsed = json.loads(plaintext.decode("utf-8"))
            return parsed if isinstance(parsed, dict) else None
        finally:
            _LIBCRYPTO.EVP_CIPHER_CTX_free(ctx)
    except Exception:
        return None
