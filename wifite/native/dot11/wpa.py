"""WPA/WPA2-PSK key derivation and MIC computation (pure Python).

Ported from wifit3's dot11/wpa.py crypto functions.
"""
from __future__ import annotations

import hashlib
import hmac as hmac_mod
from typing import Tuple


def _prf512(key: bytes, label: bytes, data: bytes) -> bytes:
    """IEEE 802.11i PRF-512."""
    result = b""
    counter = 0
    while len(result) < 512 // 8:
        counter += 1
        counter_bytes = counter.to_bytes(2, "big")
        result += hmac_mod.new(key, label + b"\x00" + data + counter_bytes, hashlib.sha1).digest()
    return result[:512 // 8]


def derive_pmk(passphrase: str, ssid: bytes) -> bytes:
    """PBKDF2-HMAC-SHA1: 4096 iterations, SSID as salt, 32-byte PMK."""
    return hashlib.pbkdf2_hmac("sha1", passphrase.encode("utf-8"), ssid, 4096, 32)


def derive_ptk(pmk: bytes, aa: bytes, spa: bytes, anonce: bytes, snonce: bytes, length: int) -> bytes:
    """IEEE 802.11i PTK derivation: PRF-512(PMK, "Pairwise key expansion", AA||SPA||ANonce||SNonce)."""
    label = b"Pairwise key expansion"
    data = aa + spa + anonce + snonce
    return _prf512(pmk, label, data)[:length]


def derive_ptk_sha256(pmk: bytes, aa: bytes, spa: bytes, anonce: bytes, snonce: bytes, length: int) -> bytes:
    """IEEE 802.11w PTK derivation using SHA-256."""
    result = b""
    counter = 0
    while len(result) < length:
        counter += 1
        counter_bytes = counter.to_bytes(2, "big")
        result += hmac_mod.new(
            pmk,
            b"Pairwise key expansion" + b"\x00" + aa + spa + anonce + snonce + counter_bytes,
            hashlib.sha256,
        ).digest()
    return result[:length]


def eapol_mic(kck: bytes, eapol_payload: bytes) -> bytes:
    """EAPOL MIC for WPA (keyver 2, HMAC-SHA1): HMAC-SHA1(KCK, payload) first 16 bytes."""
    return hmac_mod.new(kck, eapol_payload, hashlib.sha1).digest()[:16]


def eapol_mic_hmac_md5(kck: bytes, eapol_payload: bytes) -> bytes:
    """EAPOL MIC for WPA (keyver 1, HMAC-MD5): HMAC-MD5(KCK, payload) first 16 bytes."""
    return hmac_mod.new(kck, eapol_payload, hashlib.md5).digest()[:16]


def eapol_mic_aes_cmac(kck: bytes, eapol_payload: bytes) -> bytes:
    """EAPOL MIC for WPA2-PSK-SHA256 (keyver 3, AES-128-CMAC): AES-CMAC(KCK, payload) first 16 bytes."""
    from wifite.native.dot11.wsc.crypto import (
        aes128_cbc_encrypt,
        _expand_key,
        _inv_mix_columns,
        _inv_shift_rows,
        _mix_columns,
        _shift_rows,
        _SBOX,
        _INV_SBOX,
        _RCON,
        _xtime,
    )
    # AES-CMAC: generate subkeys, encrypt with padding
    L = aes128_cbc_encrypt(kck, bytes(16), bytes(16))
    # K1: if MSB of L is set, leftshift and XOR 0x87, else just leftshift
    if L[0] & 0x80:
        K1 = bytearray(((b << 1) & 0xFF) for b in L)
        K1[15] ^= 0x87
    else:
        K1 = bytearray(((b << 1) & 0xFF) for b in L)
    # K2: same from K1
    if K1[0] & 0x80:
        K2 = bytearray(((b << 1) & 0xFF) for b in K1)
        K2[15] ^= 0x87
    else:
        K2 = bytearray(((b << 1) & 0xFF) for b in K1)

    n = len(eapol_payload)
    if n % 16 == 0:
        num_blocks = n // 16
        last = eapol_payload[-16:]
        last_xor = K1
    else:
        num_blocks = n // 16 + 1
        pad_len = 16 - (n % 16)
        last = eapol_payload[-(n % 16):] + bytes([0x80]) + bytes(pad_len - 1)
        last_xor = K2

    X = bytes(16)
    for i in range(num_blocks - 1):
        block = bytes(a ^ b for a, b in zip(eapol_payload[i * 16:(i + 1) * 16], X))
        X = aes128_cbc_encrypt(kck, bytes(16), block)
    last_block = bytes(a ^ b for a, b in zip(last, last_xor))
    final = bytes(a ^ b for a, b in zip(last_block, X))
    return aes128_cbc_encrypt(kck, bytes(16), final)[:16]


# FT-PSK functions
def derive_ft_pmk_r0(pmk: bytes, ssid: bytes, mdid: bytes, r0kh_id: bytes, sta_mac: bytes) -> Tuple[bytes, bytes]:
    """FT-PSK: derive PMK-R0 and PMK-R0-Name."""
    data = pmk + b"FT-R0" + ssid + mdid + r0kh_id + sta_mac
    pmk_r0 = hashlib.sha256(data).digest()
    pmk_r0_name = hashlib.sha1(pmk_r0).digest()[:16]
    return pmk_r0, pmk_r0_name


def derive_ft_pmk_r1(pmk_r0: bytes, r1kh_id: bytes, sta_mac: bytes) -> bytes:
    """FT-PSK: derive PMK-R1 from PMK-R0."""
    data = pmk_r0 + b"FT-R1" + r1kh_id + sta_mac
    return hashlib.sha256(data).digest()


def derive_ft_ptk(pmk_r1: bytes, snonce: bytes, anonce: bytes, ap_mac: bytes, sta_mac: bytes, length: int) -> bytes:
    """FT-PSK: derive PTK from PMK-R1."""
    data = pmk_r1 + b"FT-PTK" + snonce + anonce + ap_mac + sta_mac
    return hashlib.sha256(data).digest()[:length]


def ft_pmk_r1_name(pmk_r0_name: bytes, r1kh_id: bytes, sta_mac: bytes) -> bytes:
    """FT-PSK: compute PMK-R1-Name."""
    data = pmk_r0_name + b"FT-R1Name" + r1kh_id + sta_mac
    return hashlib.sha1(data).digest()[:16]


# Key descriptor version constants
HMAC_MD5_RC4 = 1
HMAC_SHA1_AES = 2
AES_128_CMAC = 3
KEY_DESCRIPTOR_VERSION_MASK = 0x0007

# Nonce offsets
_SNONCE_OFFSET = 17
_NONCE_LEN = 32
