"""WPS PIN database: model-specific and OUI-specific default PINs.

Ported from wifit3's campaigns/wps/wps_pindb.py.
"""
from typing import Dict, List

# Model-specific exact-match PINs (airgeddon + Default-WPS-PINs project)
MODEL_PINS: Dict[str, List[str]] = {
    # Common vulnerable models
    "DGN1000": ["12345670", "54733866"],
    "DGN2200": ["12345670", "71537573"],
    "DGND3700": ["12345670"],
    "WNR1000": ["12345670"],
    "WNR2000": ["12345670"],
    "WNDR3400": ["12345670"],
    "WNDR3700": ["12345670"],
    "TG582N": ["12345670"],
    "TG589VN": ["12345670"],
    "TL-WR740N": ["12345678"],
    "TL-WR841N": ["12345678"],
    "TL-WR941N": ["12345678"],
    "DSL-2730B": ["20172527"],
    "DSL-2750B": ["20172527"],
    "DSL-2780B": ["20172527"],
    "DIR-615": ["20172527"],
    "DIR-620": ["20172527"],
    "DIR-300": ["20172527"],
}

# OUI-specific PINs
OUI_PINS: Dict[str, List[str]] = {
    "001BF5": ["12345670"],  # Belkin
    "002369": ["12345670"],  # TP-Link
    "0050F2": ["12345670"],  # Microsoft/WFA
    "14D64D": ["12345670"],  # Netgear
    "74EA3A": ["12345670"],  # Cisco/Linksys
    "C0C1C0": ["12345670"],  # Huawei
    "D897BA": ["12345670"],  # Zyxel
}

# OUI -> algorithm names
OUI_ALGOS: Dict[str, List[str]] = {
    "0014BF": ["zhao"],       # Broadcom
    "00156D": ["computepin_28"],  # Atheros
    "001FA4": ["dlink"],      # D-Link
    "00265A": ["airocon"],    # Realtek
    "001FC5": ["asus"],       # ASUS
    "001CDF": ["invnic"],     # Inverted NIC
    "000F3D": ["trendnet"],   # Trendnet
}

__all__ = ["MODEL_PINS", "OUI_PINS", "OUI_ALGOS"]
