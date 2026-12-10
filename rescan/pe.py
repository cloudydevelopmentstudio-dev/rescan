"""Portable Executable (Windows .exe / .dll / .sys) parser.

Reads only what triage needs: headers, sections, imports, exports, the security directory and the
overlay. Every count and offset from the file is validated or capped, so a crafted header can make a
structure unreadable (recorded in `warnings`) but can't hang or crash the parser.
"""
import hashlib
from dataclasses import dataclass, field
from datetime import UTC, datetime

from .reader import ParseError, Reader, entropy

MACHINES = {0x14C: "x86", 0x8664: "x64", 0x1C0: "arm", 0xAA64: "arm64"}
SUBSYSTEMS = {1: "native", 2: "windows-gui", 3: "windows-console", 10: "efi-application"}
SCN_EXECUTE, SCN_WRITE = 0x20000000, 0x80000000

MAX_SECTIONS, MAX_DLLS, MAX_FUNCS_PER_DLL, MAX_EXPORTS = 96, 256, 4096, 16384


@dataclass
class Section:
    name: str
    virtual_address: int
    virtual_size: int
    raw_offset: int
    raw_size: int
    characteristics: int
    entropy: float
    md5: str

    @property
    def executable(self) -> bool: return bool(self.characteristics & SCN_EXECUTE)

    @property
    def writable(self) -> bool: return bool(self.characteristics & SCN_WRITE)


@dataclass
class PEInfo:
    machine: str
    is_64: bool
    is_dll: bool
    subsystem: str
    timestamp: int
    compiled_at: str | None
    entry_point: int
    entry_section: str | None
    image_base: int
    sections: list[Section] = field(default_factory=list)
    imports: dict[str, list[str]] = field(default_factory=dict)
    exports: list[str] = field(default_factory=list)
    imphash: str | None = None
    signed: bool = False
    overlay_size: int = 0
    overlay_entropy: float = 0.0
    warnings: list[str] = field(default_factory=list)


def is_pe(data: bytes) -> bool:
    if len(data) < 0x40 or data[:2] != b"MZ":
        return False
    off = int.from_bytes(data[0x3C:0x40], "little")
    return 0 < off < len(data) - 4 and data[off:off + 4] == b"PE\x00\x00"


def parse_pe(data: bytes) -> PEInfo:
    r = Reader(data)
    if not is_pe(data):
        raise ParseError("not a PE file")
    pe = r.u32(0x3C)
    coff = pe + 4
    machine = r.u16(coff)
    nsections = r.u16(coff + 2)
    timestamp = r.u32(coff + 4)
    opt_size = r.u16(coff + 16)
    characteristics = r.u16(coff + 18)
    opt = coff + 20
    magic = r.u16(opt)
    if magic not in (0x10B, 0x20B):
        raise ParseError(f"unknown optional header magic {magic:#x}")
    is_64 = magic == 0x20B
    entry = r.u32(opt + 16)
    image_base = r.u64(opt + 24) if is_64 else r.u32(opt + 28)
    subsystem = r.u16(opt + 68)
    dirs_off = opt + (112 if is_64 else 96)
    ndirs = min(r.u32(dirs_off - 4), 16)
    dirs = [(r.u32(dirs_off + i * 8), r.u32(dirs_off + i * 8 + 4)) for i in range(ndirs)]

    info = PEInfo(
        machine=MACHINES.get(machine, f"unknown-{machine:#x}"), is_64=is_64, is_dll=bool(characteristics & 0x2000),
        subsystem=SUBSYSTEMS.get(subsystem, f"other-{subsystem}"), timestamp=timestamp,
        compiled_at=datetime.fromtimestamp(timestamp, UTC).isoformat() if 0 < timestamp < 4_102_444_800 else None,
        entry_point=entry, entry_section=None, image_base=image_base,
    )

    if nsections > MAX_SECTIONS:
        info.warnings.append(f"header claims {nsections} sections; reading the first {MAX_SECTIONS}")
    table = opt + opt_size
    end_of_data = 0
    for i in range(min(nsections, MAX_SECTIONS)):
        s = table + i * 40
        try:
            raw = r.bytes(s, 8).rstrip(b"\x00").decode("ascii", errors="replace")
            vsize, va, rsize, roff, chars = r.u32(s + 8), r.u32(s + 12), r.u32(s + 16), r.u32(s + 20), r.u32(s + 36)
        except ParseError as e:
            info.warnings.append(f"section table truncated: {e}")
            break
        body = data[roff:roff + rsize] if roff < len(data) else b""
        if rsize and len(body) < rsize:
            info.warnings.append(f"section {raw!r} extends past the end of the file")
        info.sections.append(Section(raw, va, vsize, roff, rsize, chars, round(entropy(body), 3), hashlib.md5(body).hexdigest()))
        end_of_data = max(end_of_data, roff + rsize)
        if va <= entry < va + max(vsize, rsize):
            info.entry_section = raw

    def rva_to_offset(rva: int) -> int:
        for sec in info.sections:
            if sec.virtual_address <= rva < sec.virtual_address + max(sec.virtual_size, sec.raw_size):
                return rva - sec.virtual_address + sec.raw_offset
        raise ParseError(f"RVA {rva:#x} is not inside any section")

    # import directory (index 1)
    if ndirs > 1 and dirs[1][0]:
        try:
            _parse_imports(r, info, rva_to_offset(dirs[1][0]), rva_to_offset, is_64)
        except ParseError as e:
            info.warnings.append(f"imports unreadable: {e}")
    if info.imports:
        # imphash (Mandiant): md5 of "dll.func" pairs, lowercase, extension dropped. Groups samples built from the same code.
        parts = [f"{dll.rsplit('.', 1)[0].lower()}.{fn.lower()}" for dll, fns in info.imports.items() for fn in fns]
        info.imphash = hashlib.md5(",".join(parts).encode()).hexdigest()

    # export directory (index 0)
    if ndirs > 0 and dirs[0][0]:
        try:
            ed = rva_to_offset(dirs[0][0])
            count = r.u32(ed + 24)
            names = rva_to_offset(r.u32(ed + 32)) if count else 0
            for i in range(min(count, MAX_EXPORTS)):
                info.exports.append(r.cstr(rva_to_offset(r.u32(names + i * 4)), 512))
        except ParseError as e:
            info.warnings.append(f"exports unreadable: {e}")

    # security directory (index 4) holds a file offset, not an RVA; it follows the image as overlay
    sec_off, sec_size = dirs[4] if ndirs > 4 else (0, 0)
    info.signed = bool(sec_off and sec_size and sec_off + sec_size <= len(data))
    overlay_start = max(end_of_data, 0)
    overlay = data[overlay_start:]
    if info.signed and sec_off >= overlay_start:
        overlay = data[overlay_start:sec_off] + data[sec_off + sec_size:]
    info.overlay_size = len(overlay)
    info.overlay_entropy = round(entropy(overlay), 3) if overlay else 0.0
    return info


def _parse_imports(r: Reader, info: PEInfo, desc: int, rva_to_offset, is_64: bool) -> None:
    ordinal_flag = 1 << 63 if is_64 else 1 << 31
    for i in range(MAX_DLLS):
        d = desc + i * 20
        lookup, name_rva, iat = r.u32(d), r.u32(d + 12), r.u32(d + 16)
        if not (lookup or name_rva or iat):
            return
        dll = r.cstr(rva_to_offset(name_rva), 256)
        funcs = info.imports.setdefault(dll, [])
        t = rva_to_offset(lookup or iat)
        for j in range(MAX_FUNCS_PER_DLL):
            entry = r.u64(t + j * 8) if is_64 else r.u32(t + j * 4)
            if entry == 0:
                break
            if entry & ordinal_flag:
                funcs.append(f"ord{entry & 0xFFFF}")
            else:
                funcs.append(r.cstr(rva_to_offset(entry & 0x7FFFFFFF) + 2, 256))
    info.warnings.append(f"more than {MAX_DLLS} imported DLLs; list truncated")
