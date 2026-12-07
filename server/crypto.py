import base64
import hashlib
import hmac
import os
import secrets
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def generate_key() -> str:
    return secrets.token_hex(32)


def generate_token() -> str:
    return secrets.token_urlsafe(36)


def _derive_agent_key(master_hex: str, agent_id: str) -> bytes:
    """Derive a per-agent 32-byte key from master key + agent id."""
    master = bytes.fromhex(master_hex)
    return hashlib.sha256(master + b"|" + agent_id.encode("utf-8")).digest()


def encrypt_for_agent(master_hex: str, agent_id: str, plaintext: bytes) -> str:
    """AES-256-GCM encrypt. Returns base64(nonce||ciphertext||tag)."""
    key = _derive_agent_key(master_hex, agent_id)
    nonce = os.urandom(12)
    ct = AESGCM(key).encrypt(nonce, plaintext, agent_id.encode("utf-8"))
    return base64.b64encode(nonce + ct).decode("ascii")


def decrypt_from_agent(master_hex: str, agent_id: str, blob_b64: str) -> bytes:
    key = _derive_agent_key(master_hex, agent_id)
    raw = base64.b64decode(blob_b64)
    if len(raw) < 28:
        raise ValueError("ciphertext too short")
    nonce, ct = raw[:12], raw[12:]
    return AESGCM(key).decrypt(nonce, ct, agent_id.encode("utf-8"))


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def secure_compare(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))
