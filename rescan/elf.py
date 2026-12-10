"""ELF (Linux / Android / embedded) parser: header, sections, dynamic dependencies and imported symbols."""
import hashlib
from dataclasses import dataclass, field

from .reader import ParseError, Reader, entropy

MACHINES = {3: "x86", 62: "x86-64", 40: "arm", 183: "aarch64", 243: "riscv", 8: "mips"}
TYPES = {1: "relocatable", 2: "executable", 3: "shared-object", 4: "core"}
SHF_WRITE, SHF_EXECINSTR = 0x1, 0x4
SHT_SYMTAB, SHT_STRTAB, SHT_DYNAMIC, SHT_DYNSYM = 2, 3, 6, 11
MAX_SECTIONS, MAX_SYMBOLS = 512, 32768


@dataclass
class ElfSection:
    name: str
    type: int
    flags: int
    offset: int
    size: int
    entropy: float
    md5: str

    @property
    def executable(self) -> bool: return bool(self.flags & SHF_EXECINSTR)

    @property
    def writable(self) -> bool: return bool(self.flags & SHF_WRITE)


@dataclass
class ElfInfo:
    machine: str
    is_64: bool
    type: str
    entry_point: int
    sections: list[ElfSection] = field(default_factory=list)
    needed: list[str] = field(default_factory=list)
    imports: list[str] = field(default_factory=list)
    exports: list[str] = field(default_factory=list)
    stripped: bool = True
    warnings: list[str] = field(default_factory=list)


def is_elf(data: bytes) -> bool:
    return data[:4] == b"\x7fELF" and len(data) >= 52


def parse_elf(data: bytes) -> ElfInfo:
    if not is_elf(data):
        raise ParseError("not an ELF file")
    cls, endian = data[4], data[5]
    if cls not in (1, 2) or endian not in (1, 2):
        raise ParseError("invalid ELF class or byte order")
    r = Reader(data, little_endian=endian == 1)
    is_64 = cls == 2
    etype, machine = r.u16(16), r.u16(18)
    if is_64:
        entry, shoff, shentsize, shnum, shstrndx = r.u64(24), r.u64(40), r.u16(58), r.u16(60), r.u16(62)
    else:
        entry, shoff, shentsize, shnum, shstrndx = r.u32(24), r.u32(32), r.u16(46), r.u16(48), r.u16(50)
    info = ElfInfo(machine=MACHINES.get(machine, f"unknown-{machine}"), is_64=is_64, type=TYPES.get(etype, f"other-{etype}"), entry_point=entry)
    if shnum > MAX_SECTIONS:
        info.warnings.append(f"header claims {shnum} sections; reading the first {MAX_SECTIONS}")
    if shentsize not in (40, 64) or not shoff:
        info.warnings.append("no usable section header table")
        return info

    raw = []
    for i in range(min(shnum, MAX_SECTIONS)):
        s = shoff + i * shentsize
        try:
            if is_64:
                raw.append((r.u32(s), r.u32(s + 4), r.u64(s + 8), r.u64(s + 24), r.u64(s + 32), r.u32(s + 40), r.u64(s + 56)))
            else:
                raw.append((r.u32(s), r.u32(s + 4), r.u32(s + 8), r.u32(s + 16), r.u32(s + 20), r.u32(s + 24), r.u32(s + 36)))
        except ParseError as e:
            info.warnings.append(f"section table truncated: {e}")
            break
    names_off = raw[shstrndx][3] if shstrndx < len(raw) else None
    for name_idx, stype, flags, off, size, _link, _entsize in raw:
        if stype == 0:  # SHT_NULL placeholder at index 0
            continue
        name = r.cstr(names_off + name_idx, 128) if names_off is not None and names_off + name_idx < len(data) else "?"
        body = data[off:off + size] if stype != 8 else b""  # SHT_NOBITS (.bss) has no file content
        info.sections.append(ElfSection(name, stype, flags, off, size, round(entropy(body), 3), hashlib.md5(body).hexdigest()))
        if stype == SHT_SYMTAB:
            info.stripped = False

    for idx, (_n, stype, _f, off, size, link, entsize) in enumerate(raw):
        try:
            if stype == SHT_DYNSYM and link < len(raw):
                _symbols(r, info, off, size, entsize or (24 if is_64 else 16), raw[link][3], is_64)
            elif stype == SHT_DYNAMIC and link < len(raw):
                step = 16 if is_64 else 8
                for k in range(min(size // step, 4096)):
                    tag = r.u64(off + k * step) if is_64 else r.u32(off + k * step)
                    val = r.u64(off + k * step + 8) if is_64 else r.u32(off + k * step + 4)
                    if tag == 0:
                        break
                    if tag == 1:  # DT_NEEDED
                        info.needed.append(r.cstr(raw[link][3] + val, 256))
        except ParseError as e:
            info.warnings.append(f"section {idx} unreadable: {e}")
    return info


def _symbols(r: Reader, info: ElfInfo, off: int, size: int, entsize: int, strtab: int, is_64: bool) -> None:
    for i in range(1, min(size // entsize, MAX_SYMBOLS)):
        s = off + i * entsize
        name_idx = r.u32(s)
        shndx = r.u16(s + 6) if is_64 else r.u16(s + 14)
        info_byte = r.u8(s + 4) if is_64 else r.u8(s + 12)
        if not name_idx or (info_byte >> 4) == 0:  # skip local symbols
            continue
        name = r.cstr(strtab + name_idx, 256)
        (info.imports if shndx == 0 else info.exports).append(name)
