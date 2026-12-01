"""Pure-Python 802.11 packet parsing and building (no I/O, no hardware deps).

Ported from wifit3's dot11/ layer. Provides:
- MAC address conversion and frame building (mac.py)
- EAPOL-Key payload assembly (eapol.py)
- Deauth/Disassoc frame building (deauth.py)
- RSN cipher/AKM suite numbers and parsers (rsn.py)
- Information Element parsing (ie.py)
- Typed Packet hierarchy (packet.py)
- Native 802.11 frame parser (parser.py)
"""
