"""Bounds-checked binary reading.

Every parser in rescan reads through this class. Untrusted files lie about offsets, sizes and counts;
a read that would leave the buffer raises ParseError instead of returning garbage or crashing, and
every loop over a count from the file is capped by the caller.
"""
import math
import struct
from collections import Counter


class ParseError(Exception):
    """The file is malformed in a way that stops parsing of a structure."""


class Reader:
    def __init__(self, data: bytes, little_endian: bool = True):
        self.data = data
        self.size = len(data)
        self.prefix = "<" if little_endian else ">"

    def _unpack(self, fmt: str, offset: int):
        width = struct.calcsize(fmt)
        if offset < 0 or offset + width > self.size:
            raise ParseError(f"read of {width} bytes at {offset:#x} is outside the file ({self.size:#x} bytes)")
        return struct.unpack_from(self.prefix + fmt, self.data, offset)

    def u8(self, o: int) -> int: return self._unpack("B", o)[0]
    def u16(self, o: int) -> int: return self._unpack("H", o)[0]
    def u32(self, o: int) -> int: return self._unpack("I", o)[0]
    def u64(self, o: int) -> int: return self._unpack("Q", o)[0]

    def bytes(self, o: int, n: int) -> bytes:
        if o < 0 or n < 0 or o + n > self.size:
            raise ParseError(f"slice {o:#x}+{n:#x} is outside the file")
        return self.data[o:o + n]

    def cstr(self, o: int, limit: int = 256) -> str:
        """NUL-terminated string, at most `limit` bytes, decoded leniently."""
        if o < 0 or o >= self.size:
            raise ParseError(f"string at {o:#x} is outside the file")
        end = self.data.find(b"\x00", o, min(self.size, o + limit))
        raw = self.data[o:end if end != -1 else min(self.size, o + limit)]
        return raw.decode("ascii", errors="replace")


def entropy(data: bytes) -> float:
    """Shannon entropy in bits per byte (0 = constant, 8 = random). Packed or encrypted data sits above ~7.2."""
    if not data:
        return 0.0
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in Counter(data).values())
