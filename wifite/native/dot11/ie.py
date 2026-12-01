"""Information Element (IE) parsing for 802.11 management frames.

Ported from wifit3's dot11/ie.py.
"""
from dataclasses import dataclass
from typing import Iterator, List, Optional, Tuple

from wifite.native.dot11.rsn import RSN_OUI, WPA_OUI

_BIP_CMAC_128 = RSN_OUI + bytes([6])  # CIPHER_AES_128_CMAC


def parse_rsn_element(val: bytes) -> Optional["RsnElement"]:
    """Parse an RSN IE value (after the tag/length bytes) into an RsnElement."""
    if len(val) < 10:
        return None
    version = int.from_bytes(val[:2], "little")
    group_cipher = val[2:6]
    pairwise_count = int.from_bytes(val[6:8], "little")
    offset = 8
    pairwise_cipher_suites: List[int] = []
    pairwise_cipher = None
    for _ in range(pairwise_count):
        suite = int.from_bytes(val[offset:offset + 4], "little")
        pairwise_cipher_suites.append(suite)
        if pairwise_cipher is None:
            if suite == 4:
                pairwise_cipher = "CCMP"
            elif suite == 2:
                pairwise_cipher = "TKIP"
            elif suite == 1:
                pairwise_cipher = "WEP40"
            elif suite == 5:
                pairwise_cipher = "WEP104"
            elif suite == 10:
                pairwise_cipher = "CCMP-256"
            elif suite == 8:
                pairwise_cipher = "GCMP"
        offset += 4
    akm_count = int.from_bytes(val[offset:offset + 2], "little")
    offset += 2
    akm_suites: List[int] = []
    akm_names: List[str] = []
    for _ in range(akm_count):
        suite = int.from_bytes(val[offset:offset + 4], "little")
        akm_suites.append(suite)
        if suite == 1:
            akm_names.append("802.1X")
        elif suite == 2:
            akm_names.append("PSK")
        elif suite == 3:
            akm_names.append("FT-802.1X")
        elif suite == 4:
            akm_names.append("FT-PSK")
        elif suite == 5:
            akm_names.append("802.1X-SHA256")
        elif suite == 6:
            akm_names.append("PSK-SHA256")
        elif suite == 8:
            akm_names.append("SAE")
        elif suite == 9:
            akm_names.append("FT-SAE")
        elif suite == 18:
            akm_names.append("OWE")
        elif suite == 19:
            akm_names.append("FT-PSK-SHA384")
        elif suite == 20:
            akm_names.append("PSK-SHA384")
        else:
            akm_names.append(f"vendor({suite})")
        offset += 4
    rsn_caps = int.from_bytes(val[offset:offset + 2], "little") if offset + 2 <= len(val) else 0
    pmf_capable = bool(rsn_caps & 0x0080)
    pmf_required = bool(rsn_caps & 0x0040)
    group_mgmt_cipher = None
    if offset + 6 <= len(val):
        group_mgmt_cipher = int.from_bytes(val[offset + 4:offset + 8], "little") if offset + 8 <= len(val) else None
    vendor_akm_offered = any(s > 25 for s in akm_suites)
    return RsnElement(
        group_cipher_suite=int.from_bytes(group_cipher, "little"),
        pairwise_cipher=pairwise_cipher,
        pairwise_cipher_suites=tuple(pairwise_cipher_suites),
        pairwise_cipher_count=pairwise_count,
        akms=tuple(akm_names),
        akm_suites=tuple(akm_suites),
        akm_suite_count=akm_count,
        vendor_akm_offered=vendor_akm_offered,
        pmf_capable=pmf_capable,
        pmf_required=pmf_required,
        group_management_cipher_suite=group_mgmt_cipher,
    )


@dataclass(frozen=True, slots=True)
class Elements:
    """A frame's Information Elements, decoded."""
    ssid: Optional[str]
    ssid_bytes: Optional[bytes]
    channel: Optional[int]


def iter_information_elements(data: bytes, start: int = 0) -> Iterator[Tuple[int, bytes, bytes]]:
    """Yield (tag_id, value_bytes, raw_tag_bytes) for each IE in ``data`` starting at ``start``."""
    pos = start
    while pos + 2 <= len(data):
        tag_id = data[pos]
        tag_len = data[pos + 1]
        raw = data[pos:pos + 2 + tag_len]
        val = data[pos + 2:pos + 2 + tag_len]
        yield tag_id, val, raw
        pos += 2 + tag_len


def parse_elements(elements: bytes, privacy: bool) -> Elements:
    """Decode a management frame's Information Elements."""
    ssid_bytes: Optional[bytes] = None
    channel: Optional[int] = None
    for tag_id, val, _raw in iter_information_elements(elements):
        if tag_id == 0:  # SSID
            ssid_bytes = bytes(val)
        elif tag_id == 3 and len(val) >= 1:  # DS Parameter Set (channel)
            channel = val[0]
    ssid: Optional[str] = None
    if ssid_bytes is not None:
        try:
            ssid = ssid_bytes.decode("utf-8")
        except UnicodeDecodeError:
            ssid = None
    return Elements(ssid=ssid, ssid_bytes=ssid_bytes, channel=channel)


def rsn_akm_selection(data: bytes, start: int = 0) -> tuple[Optional[int], bool]:
    """The first RSN IE's AKM when it lists exactly one 00-0F-AC AKM, and whether an RSN IE
    (complete, truncated or malformed) is present without one."""
    end = start
    for tag_id, val, raw in iter_information_elements(data, start=start):
        if tag_id == 48:  # RSN IE (element id 48)
            rsn = parse_rsn_element(val)
            if rsn is not None and rsn.akm_suite_count == 1 and len(rsn.akm_suites) == 1:
                return rsn.akm_suites[0], False
            return None, True
        end += len(raw)
    return None, end < len(data) and data[end] == 48


def force_psk_akm(base_rsn: bytes, akm: int, pmf_capable: bool = False) -> Optional[bytes]:
    """Force a single AKM into an RSN IE value, returning the modified bytes or None."""
    if not base_rsn or len(base_rsn) < 10:
        return None
    # Parse existing RSN
    version = int.from_bytes(base_rsn[:2], "little")
    group_cipher = base_rsn[2:6]
    pairwise_count = int.from_bytes(base_rsn[6:8], "little")
    offset = 8
    pairwise_suites = base_rsn[offset:offset + pairwise_count * 4]
    offset += pairwise_count * 4
    akm_count_pos = offset
    # Replace AKM count with 1
    new_akm = bytes([1, 0]) + RSN_OUI + bytes([akm])
    # RSN capabilities
    rsn_caps_offset = offset + 2
    rsn_caps = base_rsn[rsn_caps_offset:rsn_caps_offset + 2] if rsn_caps_offset + 2 <= len(base_rsn) else b"\x00\x00"
    pmf_capable_byte = 0x0080 if pmf_capable else 0x0000
    pmf_required_byte = 0x0040 if pmf_capable else 0x0000  # only require if capable
    new_caps = (int.from_bytes(rsn_caps, "little") | pmf_capable_byte | pmf_required_byte).to_bytes(2, "little")
    return (base_rsn[:2] + group_cipher + pairwise_count.to_bytes(2, "little") +
            pairwise_suites + (1).to_bytes(2, "little") + new_akm + new_caps +
            base_rsn[rsn_caps_offset + 2:])
