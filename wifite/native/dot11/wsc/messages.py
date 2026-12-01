"""WSC (Wi-Fi Simple Config) message codec + EAP/EAPOL/WFA wire framing.

Builds the registrar-side messages (M2/M4/M6/WSC_NACK) and parses the
enrollee-side ones (identity request, M1/M3/M5/M7, NACK, EAP-FAIL).

Framing (reaver ``src/builder.c``; struct layouts ``defs.h``):

    802.11 data hdr (ToDS) │ LLC/SNAP …88 8e │ 802.1X │ EAP │ EAP-Expanded(WFA) │ WSC TLVs

    LLC/SNAP : AA AA 03 00 00 00 88 8E
    802.1X   : version(1)=01  type(1)  length(2 BE)        type 1=EAPOL-Start, 0=EAP-Packet
    EAP      : code(1)  id(1)  length(2 BE)  type(1)        code 1=Request 2=Response, type 254=Expanded
    Expanded : vendor-id(3)=00 37 2A  vendor-type(4)=00 00 00 01  op-code(1)  flags(1)
    WSC      : 2-byte BE attr id │ 2-byte BE len │ value …

A WSC "message" (what the Authenticator HMACs as M_prev/M_curr) is the WSC TLV
byte string only: Version TLV onward, excluding the EAP/WFA headers.

Ported from wifit3's dot11/wsc/messages.py.
"""
from __future__ import annotations

import os
import struct
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Dict, Optional

from wifite.native.dot11.eapol import LLC_SNAP_EAPOL
from wifite.native.dot11.mac import mac_header
from wifite.native.dot11.wsc import crypto as wc

# ---- WSC attribute IDs (hostapd enum wps_attribute) -----------------------
ATTR_AP_CHANNEL = 0x1001
ATTR_ASSOC_STATE = 0x1002
ATTR_AUTH_TYPE = 0x1003
ATTR_AUTH_TYPE_FLAGS = 0x1004
ATTR_AUTHENTICATOR = 0x1005
ATTR_CONFIG_METHODS = 0x1008
ATTR_CONFIG_ERROR = 0x1009
ATTR_CONN_TYPE_FLAGS = 0x100D
ATTR_ENCR_TYPE = 0x100F
ATTR_ENCR_TYPE_FLAGS = 0x1010
ATTR_DEV_NAME = 0x1011
ATTR_DEV_PASSWORD_ID = 0x1012
ATTR_E_HASH1 = 0x1014
ATTR_E_HASH2 = 0x1015
ATTR_E_SNONCE1 = 0x1016
ATTR_E_SNONCE2 = 0x1017
ATTR_ENCR_SETTINGS = 0x1018
ATTR_ENROLLEE_NONCE = 0x101A
ATTR_KEY_WRAP_AUTH = 0x101E
ATTR_MAC_ADDR = 0x1020
ATTR_MANUFACTURER = 0x1021
ATTR_MSG_TYPE = 0x1022
ATTR_MODEL_NAME = 0x1023
ATTR_MODEL_NUMBER = 0x1024
ATTR_NETWORK_INDEX = 0x1026
ATTR_NETWORK_KEY = 0x1027
ATTR_NETWORK_KEY_INDEX = 0x1028
ATTR_PUBLIC_KEY = 0x1032
ATTR_REGISTRAR_NONCE = 0x1039
ATTR_RF_BANDS = 0x103C
ATTR_R_HASH1 = 0x103D
ATTR_R_HASH2 = 0x103E
ATTR_R_SNONCE1 = 0x103F
ATTR_R_SNONCE2 = 0x1040
ATTR_SERIAL_NUMBER = 0x1042
ATTR_SSID = 0x1045
ATTR_UUID_R = 0x1048
ATTR_VERSION = 0x104A
ATTR_PRIMARY_DEV_TYPE = 0x1054
ATTR_OS_VERSION = 0x102D
ATTR_UUID_E = 0x1047
ATTR_WPS_STATE = 0x1044
ATTR_CRED = 0x100E              # Credential (nested TLV blob, carried in M8)
ATTR_AP_SETUP_LOCKED = 0x1057
ATTR_SELECTED_REGISTRAR = 0x1041
ATTR_VENDOR_EXTENSION = 0x1049

# ---- WSC message types (ATTR_MSG_TYPE values) -----------------------------

WSC_MSG_M1 = 1
WSC_MSG_M2 = 2
WSC_MSG_M3 = 3
WSC_MSG_M4 = 4
WSC_MSG_M5 = 5
WSC_MSG_M6 = 6
WSC_MSG_M7 = 7
WSC_MSG_M8 = 8
WSC_MSG_WSC_ACK = 9
WSC_MSG_WSC_NACK = 10
WSC_MSG_WSC_DONE = 11
WSC_MSG_WSC_HTTP_START = 140

# WFA vendor IDs
WFA_VENDOR_ID = bytes.fromhex("00372a")
WFA_VENDOR_TYPE_SIMPLECONFIG = bytes.fromhex("00000001")

# EAP types
EAP_TYPE_EXPANDED = 254


def build_wsc_attr(attr_id: int, value: bytes) -> bytes:
    """Build a single WSC TLV attribute."""
    return struct.pack(">H", attr_id) + struct.pack(">H", len(value)) + value


def build_wsc_message(attrs: List[tuple[int, bytes]]) -> bytes:
    """Build a WSC message from a list of (attr_id, value) tuples."""
    out = b""
    for attr_id, value in attrs:
        out += build_wsc_attr(attr_id, value)
    return out


def parse_wsc_attrs(data: bytes) -> Dict[int, List[bytes]]:
    """Parse WSC TLVs into a dict of attr_id -> list of values."""
    attrs: Dict[int, List[bytes]] = {}
    pos = 0
    while pos + 4 <= len(data):
        attr_id = struct.unpack(">H", data[pos:pos + 2])[0]
        attr_len = struct.unpack(">H", data[pos + 2:pos + 4])[0]
        if pos + 4 + attr_len > len(data):
            break
        value = data[pos + 4:pos + 4 + attr_len]
        attrs.setdefault(attr_id, []).append(value)
        pos += 4 + attr_len
    return attrs


def eapol_start_frame(bssid: bytes, src: bytes) -> bytes:
    """Build an EAPOL-Start frame."""
    return (
        b"\x88\x8e" +   # EtherType EAPOL
        b"\x01\x00" +   # Version 1, Type EAPOL-Start (0)
        b"\x00\x00"     # Length 0
    )


def eapol_logoff_frame(bssid: bytes, src: bytes) -> bytes:
    """Build an EAPOL-Logoff frame."""
    return (
        b"\x88\x8e" +   # EtherType EAPOL
        b"\x01\x02" +   # Version 1, Type EAPOL-Logoff (2)
        b"\x00\x00"     # Length 0
    )


def eap_key_frame(version: int = 2, key_type: int = 3, key_info: int = 0x0100,
                  key_len: int = 0, replay_counter: bytes = b"\x00" * 8,
                  key_nonce: bytes = b"\x00" * 32, key_iv: bytes = b"\x00" * 16,
                  key_rsc: bytes = b"\x00" * 8, key_id: bytes = b"\x00" * 8,
                  key_mic: bytes = b"\x00" * 16, key_data: bytes = b"") -> bytes:
    """Build an EAPOL-Key frame body."""
    body = (
        bytes([3]) +                     # Key Descriptor Type: RSN
        struct.pack(">H", key_info) +
        struct.pack(">H", key_len) +
        replay_counter +
        key_nonce +
        key_iv + key_rsc + key_id +
        key_mic +
        struct.pack(">H", len(key_data)) +
        key_data
    )
    return (
        b"\x88\x8e" +                   # EtherType EAPOL
        bytes([version, key_type]) +
        struct.pack(">H", len(body)) +
        body
    )


def wsc_msg_type(msg_type: int) -> bytes:
    """Build the WSC Message Type attribute."""
    return build_wsc_attr(ATTR_MSG_TYPE, struct.pack(">H", msg_type))


def wsc_version_attr() -> bytes:
    """Build the WSC Version attribute (version 2.0)."""
    return build_wsc_attr(ATTR_VERSION, b"\x02\x0e")


def wsc_config_error(code: int) -> bytes:
    """Build the WSC Config Error attribute."""
    return build_wsc_attr(ATTR_CONFIG_ERROR, struct.pack(">H", code))


# Type imports used in function signatures
from typing import List  # noqa: E402
