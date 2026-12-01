"""WPS vendor OUI → vendor name lookup.

Ported from wifit3's id/vendors.py (subset relevant to WPS PIN generation).
"""
from typing import Dict

# OUI (first 3 bytes, uppercase hex) → vendor name
VENDOR_BY_OUI: Dict[str, str] = {
    "0014BF": "Broadcom",
    "00156D": "Atheros",
    "001FA4": "D-Link",
    "00265A": "Realtek",
    "001FC5": "ASUS",
    "001CDF": "Inverted NIC",
    "000F3D": "Trendnet",
    "0050F2": "Microsoft / WFA",
    "001BF5": "Belkin",
    "002369": "TP-Link",
    "14D64D": "Netgear",
    "74EA3A": "Cisco / Linksys",
    "C0C1C0": "Huawei",
    "D897BA": "Zyxel",
    "001E58": "Comtrend",
    "001C10": "ADB",
    "001FA4": "D-Link",
    "002401": "Netgear",
    "00259C": "Arcadyan",
    "0026F2": "ASUS",
    "002722": "Zyxel",
}

__all__ = ["VENDOR_BY_OUI"]
