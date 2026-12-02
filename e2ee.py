"""Matrix end-to-end encryption helpers that matrix-nio does not have.

  * Secret storage (SSSS): unlock it with your recovery key or passphrase,
    the same one Element asks for, and read secrets out of it.
  * Key backup (m.megolm_backup.v1.curve25519-aes-sha2): decrypt the room
    keys your other devices backed up, so old messages can be read too.
  * Cross-signing: sign the bridge's own device with your self-signing key,
    so Element shows it as verified (not red) and keeps sending it keys.

Every step checks itself against what the server already holds (the key
check MAC, the backup public key, the self-signing public key), so a wrong
recovery key or a bug fails loudly instead of quietly doing the wrong thing.
"""

import base64
import hashlib
import hmac
import json

from Crypto.Cipher import AES
from olm.pk import PkDecryption, PkMessage, PkSigning
from _libolm import ffi, lib  # python-olm's compiled core

SSSS_ALGO = "m.secret_storage.v1.aes-hmac-sha2"
BACKUP_ALGO = "m.megolm_backup.v1.curve25519-aes-sha2"
B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


class E2EEError(Exception):
    pass


# ---- encoding --------------------------------------------------------------

def b64d(s):
    s = s.strip().replace("-", "+").replace("_", "/")
    return base64.b64decode(s + "=" * (-len(s) % 4))


def b64e(b):
    """Unpadded base64, the Matrix default."""
    return base64.b64encode(b).decode().rstrip("=")


def canonical_json(obj):
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"),
                      sort_keys=True).encode("utf-8")


def b58decode(s):
    n = 0
    for ch in s:
        i = B58.find(ch)
        if i < 0:
            raise E2EEError("That does not look like a recovery key (it has a %r, which never appears in one)." % ch)
        n = n * 58 + i
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    pad = len(s) - len(s.lstrip("1"))
    return b"\0" * pad + raw


def decode_recovery_key(text):
    """Element's recovery key ("EsTc 1234 ...") -> the 32-byte SSSS key."""
    raw = b58decode("".join(text.split()))
    if len(raw) != 35 or raw[0] != 0x8B or raw[1] != 0x01:
        raise E2EEError("That does not look like a recovery key (wrong length or prefix).")
    parity = 0
    for b in raw:
        parity ^= b
    if parity != 0:
        raise E2EEError("The recovery key has a typo in it (its check digit is wrong).")
    return raw[2:34]


def key_from_passphrase(passphrase, info):
    pp = info.get("passphrase") or {}
    if pp.get("algorithm") != "m.pbkdf2":
        raise E2EEError("This account's secret storage has no passphrase; use the recovery key.")
    bits = pp.get("bits", 256)
    return hashlib.pbkdf2_hmac("sha512", passphrase.encode("utf-8"),
                               pp["salt"].encode("utf-8"), pp["iterations"], bits // 8)


# ---- SSSS ------------------------------------------------------------------

def _hkdf(key, name):
    prk = hmac.new(b"\0" * 32, key, hashlib.sha256).digest()
    t1 = hmac.new(prk, name.encode("utf-8") + b"\x01", hashlib.sha256).digest()
    t2 = hmac.new(prk, t1 + name.encode("utf-8") + b"\x02", hashlib.sha256).digest()
    return t1, t2  # AES key, HMAC key


def _aes_ctr(key, iv, data):
    return AES.new(key, AES.MODE_CTR, nonce=b"", initial_value=iv).encrypt(data)


def ssss_encrypt(key, name, plaintext, iv=None):
    """Used by the tests to build secret storage the way Element does."""
    import os
    if iv is None:
        iv = bytearray(os.urandom(16))
        iv[8] &= 0x7F
        iv = bytes(iv)
    aes_key, mac_key = _hkdf(key, name)
    ct = _aes_ctr(aes_key, iv, plaintext.encode("utf-8"))
    mac = hmac.new(mac_key, ct, hashlib.sha256).digest()
    return {"iv": base64.b64encode(iv).decode(), "ciphertext": base64.b64encode(ct).decode(),
            "mac": base64.b64encode(mac).decode()}


def ssss_decrypt(key, name, enc):
    aes_key, mac_key = _hkdf(key, name)
    ct = b64d(enc["ciphertext"])
    mac = hmac.new(mac_key, ct, hashlib.sha256).digest()
    if not hmac.compare_digest(mac, b64d(enc["mac"])):
        raise E2EEError("Secret %r did not decrypt (MAC mismatch)." % name)
    return _aes_ctr(aes_key, b64d(enc["iv"]), ct).decode("utf-8")


def ssss_check_key(key, info):
    """True if `key` is the key described by m.secret_storage.key.<id>."""
    if info.get("algorithm") != SSSS_ALGO:
        raise E2EEError("Unsupported secret storage algorithm %r." % info.get("algorithm"))
    if "iv" not in info or "mac" not in info:
        return True  # very old keys carry no check; the secrets' own MACs still guard
    aes_key, mac_key = _hkdf(key, "")
    ct = _aes_ctr(aes_key, b64d(info["iv"]), b"\0" * 32)
    mac = hmac.new(mac_key, ct, hashlib.sha256).digest()
    return hmac.compare_digest(mac, b64d(info["mac"]))


# ---- key backup ------------------------------------------------------------

def pk_decryption_from_private(priv):
    """libolm can do this, python-olm just does not expose it."""
    obj = PkDecryption.__new__(PkDecryption)
    key_len = lib.olm_pk_key_length()
    key_buf = ffi.new("char[]", key_len)
    priv_buf = ffi.new("char[]", priv)
    ret = lib.olm_pk_key_from_private(obj._pk_decryption, key_buf, key_len, priv_buf, len(priv))
    obj._check_error(ret)
    obj.public_key = ffi.unpack(key_buf, key_len).decode()
    return obj


def backup_decrypt(pk, session_data):
    msg = PkMessage(session_data["ephemeral"], session_data["mac"], session_data["ciphertext"])
    return json.loads(pk.decrypt(msg))


# ---- cross-signing ---------------------------------------------------------

def sign_object(signer_seed, obj):
    """Return (public key, signature) of `obj` minus signatures/unsigned."""
    s = PkSigning(signer_seed)
    body = {k: v for k, v in obj.items() if k not in ("signatures", "unsigned")}
    return s.public_key, s.sign(canonical_json(body).decode("utf-8"))


def seed_public_key(seed):
    return PkSigning(seed).public_key
