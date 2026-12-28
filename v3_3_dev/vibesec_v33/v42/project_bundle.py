from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Any

MAGIC = b"VIBEPROJ42\x00"
SALT_BYTES = 16
NONCE_BYTES = 12
PBKDF2_ITERATIONS = 600_000
MAX_PLAINTEXT_BYTES = 10 * 1024 * 1024
MAX_FILE_BYTES = MAX_PLAINTEXT_BYTES + 4096
SENSITIVE_KEY_PARTS = ("password", "passphrase", "secret", "token", "cookie", "authorization", "api_key", "apikey", "private_key")


class ProjectBundleError(ValueError):
    pass


def _crypto():
    try:
        from cryptography.exceptions import InvalidTag
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    except ImportError as exc:
        raise ProjectBundleError("Encrypted project bundles require the cryptography package. Install VibeSec requirements first.") from exc
    return InvalidTag, hashes, AESGCM, PBKDF2HMAC


def _validate_passphrase(passphrase: str) -> bytes:
    raw = str(passphrase or "").encode("utf-8")
    if len(raw) < 12:
        raise ProjectBundleError("Use a passphrase at least 12 characters long.")
    if len(raw) > 1024:
        raise ProjectBundleError("Passphrase is too long.")
    return raw


def _derive_key(passphrase: bytes, salt: bytes) -> bytes:
    _InvalidTag, hashes, _AESGCM, PBKDF2HMAC = _crypto()
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=PBKDF2_ITERATIONS)
    return kdf.derive(passphrase)


def _remove_secret_fields(value: Any) -> Any:
    if isinstance(value, dict):
        cleaned = {}
        for key, item in value.items():
            normalized = str(key).lower().replace("-", "_")
            if any(part in normalized for part in SENSITIVE_KEY_PARTS):
                continue
            cleaned[str(key)] = _remove_secret_fields(item)
        return cleaned
    if isinstance(value, list):
        return [_remove_secret_fields(item) for item in value[:100_000]]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    raise ProjectBundleError("Project bundle contains a value that cannot be represented as JSON.")


def encrypt_project_bundle(payload: dict, passphrase: str) -> bytes:
    if not isinstance(payload, dict):
        raise ProjectBundleError("Project export must be a JSON object.")
    passphrase_bytes = _validate_passphrase(passphrase)
    cleaned = _remove_secret_fields(payload)
    raw = json.dumps(cleaned, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")
    if len(raw) > MAX_PLAINTEXT_BYTES:
        raise ProjectBundleError("Project export is larger than the 10 MB limit.")
    salt = os.urandom(SALT_BYTES)
    nonce = os.urandom(NONCE_BYTES)
    key = _derive_key(passphrase_bytes, salt)
    _InvalidTag, _hashes, AESGCM, _PBKDF2HMAC = _crypto()
    ciphertext = AESGCM(key).encrypt(nonce, raw, MAGIC)
    return MAGIC + salt + nonce + ciphertext


def decrypt_project_bundle(data: bytes, passphrase: str) -> dict:
    if not isinstance(data, (bytes, bytearray)) or len(data) > MAX_FILE_BYTES:
        raise ProjectBundleError("Encrypted project file is missing or exceeds the file-size limit.")
    raw = bytes(data)
    minimum = len(MAGIC) + SALT_BYTES + NONCE_BYTES + 16
    if len(raw) < minimum or not raw.startswith(MAGIC):
        raise ProjectBundleError("This is not a supported VibeSec 4.2 encrypted project bundle.")
    passphrase_bytes = _validate_passphrase(passphrase)
    offset = len(MAGIC)
    salt = raw[offset:offset + SALT_BYTES]
    nonce_start = offset + SALT_BYTES
    nonce = raw[nonce_start:nonce_start + NONCE_BYTES]
    ciphertext = raw[nonce_start + NONCE_BYTES:]
    _InvalidTag, _hashes, AESGCM, _PBKDF2HMAC = _crypto()
    try:
        plaintext = AESGCM(_derive_key(passphrase_bytes, salt)).decrypt(nonce, ciphertext, MAGIC)
    except _InvalidTag as exc:
        raise ProjectBundleError("Could not decrypt this project. Check the passphrase or file integrity.") from exc
    try:
        payload = json.loads(plaintext.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProjectBundleError("Decrypted project data is invalid.") from exc
    if not isinstance(payload, dict):
        raise ProjectBundleError("Decrypted project data must be an object.")
    return payload


def write_encrypted_bundle(path: Path, payload: dict, passphrase: str) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    encrypted = encrypt_project_bundle(payload, passphrase)
    fd, name = tempfile.mkstemp(prefix="vibeproj-", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(encrypted)
        os.chmod(name, 0o600)
        os.replace(name, path)
    finally:
        try:
            os.unlink(name)
        except FileNotFoundError:
            pass
    return path


def read_encrypted_bundle(path: Path, passphrase: str) -> dict:
    path = Path(path)
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            raise ProjectBundleError("Encrypted project file exceeds the size limit.")
        data = path.read_bytes()
    except OSError as exc:
        raise ProjectBundleError(f"Could not read encrypted project: {exc}") from exc
    return decrypt_project_bundle(data, passphrase)
