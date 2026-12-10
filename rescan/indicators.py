"""Printable strings and indicators of compromise (URLs, IPs, domains, emails, registry keys, wallets, paths).

Strings are pulled in both ASCII and UTF-16LE (Windows binaries store most text as wide strings).
Indicators are extracted from those strings, de-duplicated and capped, with obvious noise removed
(version-number "IPs", private and reserved addresses, file names that look like domains).
"""
import hashlib
import ipaddress
import re

MIN_LEN, MAX_STRINGS, MAX_PER_KIND = 5, 20_000, 200

_ASCII = re.compile(rb"[\x20-\x7e]{%d,}" % MIN_LEN)
_WIDE = re.compile(rb"(?:[\x20-\x7e]\x00){%d,}" % MIN_LEN)

_URL = re.compile(r"\b(?:https?|ftp)://[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]{4,300}", re.I)
_IPV4 = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
_DOMAIN = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|ru|cn|info|xyz|top|biz|onion|co|me|cc|su|tk|pw|online|site)\b", re.I)
_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,24}\b")
_REGISTRY = re.compile(r"\b(?:HKEY_(?:LOCAL_MACHINE|CURRENT_USER|CLASSES_ROOT|USERS)|HKLM|HKCU)\\[\\\w .{}-]{3,250}", re.I)
_BTC = re.compile(r"\b(?:bc1[a-z0-9]{25,59}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b")
_ETH = re.compile(r"\b0x[a-fA-F0-9]{40}\b")
_WINPATH = re.compile(r"\b[A-Za-z]:\\(?:[^\\/:*?\"<>|\r\n]{1,64}\\){1,12}[^\\/:*?\"<>|\r\n]{1,64}")

_NOT_DOMAINS = {"microsoft.com", "windows.com", "w3.org", "xmlsoap.org", "verisign.com", "digicert.com", "globalsign.com", "symantec.com"}


def extract_strings(data: bytes) -> list[str]:
    out: list[str] = []
    for m in _ASCII.finditer(data):
        out.append(m.group().decode("ascii"))
        if len(out) >= MAX_STRINGS:
            return out
    for m in _WIDE.finditer(data):
        out.append(m.group().decode("utf-16-le"))
        if len(out) >= MAX_STRINGS:
            break
    return out


_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_BECH32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _base58check(addr: str) -> bool:
    """Legacy Bitcoin address: base58 with a 4-byte double-SHA256 checksum. Random text almost never passes."""
    n = 0
    for ch in addr:
        n = n * 58 + _B58.index(ch)
    raw = n.to_bytes(25, "big") if n.bit_length() <= 200 else b""
    return len(raw) == 25 and raw[0] in (0, 5) and hashlib.sha256(hashlib.sha256(raw[:21]).digest()).digest()[:4] == raw[21:]


def _bech32(addr: str) -> bool:
    """SegWit address (BIP-173/350): verifies the bech32 / bech32m checksum."""
    hrp, _, data = addr.lower().rpartition("1")
    if hrp != "bc" or len(data) < 6 or any(c not in _BECH32 for c in data):
        return False
    values = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp] + [_BECH32.index(c) for c in data]
    chk = 1
    for v in values:
        top = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i, g in enumerate((0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)):
            chk ^= g if (top >> i) & 1 else 0
    return chk in (1, 0x2BC830A3)


def _valid_wallet(addr: str) -> bool:
    if addr.startswith("0x"):
        return True  # Ethereum addresses have no mandatory checksum; the strict 40-hex pattern is the filter
    return _bech32(addr) if addr.lower().startswith("bc1") else _base58check(addr)


def _public_ip(s: str) -> bool:
    ip = ipaddress.ip_address(s)
    return not (ip.is_private or ip.is_loopback or ip.is_reserved or ip.is_multicast or ip.is_unspecified or ip.is_link_local)


def extract_indicators(strings: list[str]) -> dict[str, list[str]]:
    found: dict[str, dict[str, None]] = {k: {} for k in ("urls", "ips", "domains", "emails", "registry", "wallets", "paths")}

    def add(kind: str, value: str) -> None:
        if len(found[kind]) < MAX_PER_KIND:
            found[kind][value] = None

    for s in strings:
        for m in _URL.finditer(s):
            add("urls", m.group().rstrip(".,;)\"'"))
        for m in _IPV4.finditer(s):
            ip = m.group()
            # "1.2.3.4" inside a longer dotted run is a version number, not an address
            before, after = s[:m.start()], s[m.end():]
            if before.endswith(".") or after.startswith("."):
                continue
            if _public_ip(ip):
                add("ips", ip)
        for m in _DOMAIN.finditer(s):
            d = m.group().lower()
            if d not in _NOT_DOMAINS and not any(d.endswith("." + x) for x in _NOT_DOMAINS):
                add("domains", d)
        for m in _EMAIL.finditer(s):
            add("emails", m.group())
        for m in _REGISTRY.finditer(s):
            add("registry", m.group())
        for rx in (_BTC, _ETH):
            for m in rx.finditer(s):
                if _valid_wallet(m.group()):
                    add("wallets", m.group())
        for m in _WINPATH.finditer(s):
            add("paths", m.group())
    return {k: list(v) for k, v in found.items() if v}
