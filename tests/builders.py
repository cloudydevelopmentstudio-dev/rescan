"""Builders for small but structurally valid PE and ELF files, so every parser path is tested
on bytes we control, on any OS, without shipping real malware samples."""
import struct

FILE_ALIGN, SECT_ALIGN = 0x200, 0x1000
EXEC, READ, WRITE, CODE = 0x20000000, 0x40000000, 0x80000000, 0x20


def _align(n: int, a: int) -> int:
    return (n + a - 1) // a * a


def build_pe(sections: list[tuple[str, bytes, int]] | None = None, imports: dict[str, list[str]] | None = None,
             exports: list[str] | None = None, entry: tuple[int, int] = (0, 0), timestamp: int = 1_700_000_000,
             dll: bool = False, overlay: bytes = b"", is_64: bool = True, signed_blob: bytes = b"") -> bytes:
    """sections: (name, data, characteristics). entry: (section index, offset inside it), or (-1, rva) for a raw RVA."""
    sections = list(sections if sections is not None else [(".text", b"\xc3" * 64, EXEC | READ | CODE)])
    rdata = bytearray()
    dirs = [(0, 0)] * 16
    # virtual addresses: each section starts on a page boundary after the previous one's full size
    vas, va = [], SECT_ALIGN
    for _name, data, _chars in sections:
        vas.append(va)
        va += max(SECT_ALIGN, _align(len(data), SECT_ALIGN))
    rdata_va = va

    if exports:
        names_blob = bytearray()
        name_rvas = []
        dll_name_off = 40 + 4 * len(exports) * 3
        names_blob += b"sample.dll\x00"
        for e in exports:
            name_rvas.append(rdata_va + dll_name_off + len(names_blob))
            names_blob += e.encode() + b"\x00"
        n = len(exports)
        funcs_off, names_off, ords_off = 40, 40 + 4 * n, 40 + 8 * n
        ed = struct.pack("<IIHHIIIIIII", 0, timestamp, 0, 0, rdata_va + dll_name_off, 1, n, n,
                         rdata_va + funcs_off, rdata_va + names_off, rdata_va + ords_off)
        block = bytearray(ed)
        block += b"".join(struct.pack("<I", 0x1000) for _ in range(n))
        block += b"".join(struct.pack("<I", r) for r in name_rvas)
        block += b"".join(struct.pack("<H", i) for i in range(n)).ljust(4 * n, b"\x00")
        block += names_blob
        dirs[0] = (rdata_va, len(block))
        rdata += block

    if imports:
        thunk = 8 if is_64 else 4
        base = len(rdata)
        desc_size = 20 * (len(imports) + 1)
        tail = bytearray()
        descs = bytearray()
        for dll_name, funcs in imports.items():
            ilt_off = base + desc_size + len(tail)
            ilt = bytearray()
            names = bytearray()
            names_start = ilt_off + thunk * (len(funcs) + 1)
            for fn in funcs:
                ilt += struct.pack("<Q" if is_64 else "<I", rdata_va + names_start + len(names))
                names += b"\x00\x00" + fn.encode() + b"\x00"
            ilt += b"\x00" * thunk
            dll_rva = rdata_va + names_start + len(names)
            names += dll_name.encode() + b"\x00"
            tail += ilt + names
            descs += struct.pack("<IIIII", rdata_va + ilt_off, 0, 0, dll_rva, rdata_va + ilt_off)
        descs += b"\x00" * 20
        dirs[1] = (rdata_va + base, desc_size)
        rdata += descs + tail

    if rdata:
        sections.append((".rdata", bytes(rdata), READ))

    nsec = len(sections)
    opt_size = 240 if is_64 else 224
    headers = 0x40 + 4 + 20 + opt_size + 40 * nsec
    raw_ptr = _align(headers, FILE_ALIGN)
    table, body = bytearray(), bytearray()
    for i, (name, data, chars) in enumerate(sections):
        size = _align(len(data), FILE_ALIGN)
        table += struct.pack("<8sIIIIIIHHI", name.encode()[:8], len(data), vas[i] if i < len(vas) else rdata_va, size, raw_ptr + len(body), 0, 0, 0, 0, chars)
        body += data.ljust(size, b"\x00")

    entry_rva = entry[1] if entry[0] == -1 else vas[entry[0]] + entry[1]
    image_size = rdata_va + (_align(len(rdata), SECT_ALIGN) if rdata else 0)
    file_end = raw_ptr + len(body) + len(overlay)
    if signed_blob:
        dirs[4] = (file_end, len(signed_blob))
    if is_64:
        opt = struct.pack("<HBBIIIIIQIIHHHHHHIIIIHHQQQQII", 0x20B, 14, 0, 0, 0, 0, entry_rva, 0x1000, 0x140000000,
                          SECT_ALIGN, FILE_ALIGN, 6, 0, 0, 0, 6, 0, 0, image_size, raw_ptr, 0, 3, 0,
                          0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    else:
        opt = struct.pack("<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII", 0x10B, 14, 0, 0, 0, 0, entry_rva, 0x1000, 0x2000, 0x400000,
                          SECT_ALIGN, FILE_ALIGN, 6, 0, 0, 0, 6, 0, 0, image_size, raw_ptr, 0, 3, 0,
                          0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    opt += b"".join(struct.pack("<II", *d) for d in dirs)
    assert len(opt) == opt_size, len(opt)
    coff = struct.pack("<HHIIIHH", 0x8664 if is_64 else 0x14C, nsec, timestamp, 0, 0, opt_size, 0x2022 if dll else 0x22)
    dos = bytearray(b"MZ".ljust(0x40, b"\x00"))
    dos[0x3C:0x40] = struct.pack("<I", 0x40)
    head = bytes(dos) + b"PE\x00\x00" + coff + opt + bytes(table)
    return head.ljust(raw_ptr, b"\x00") + bytes(body) + overlay + signed_blob


def build_elf(imports: list[str] = (), exports: list[str] = (), needed: list[str] = (), text: bytes = b"\xc3" * 64,
              symtab: bool = False, extra_sections: list[tuple[str, bytes, int]] = ()) -> bytes:
    """ELF64 little-endian shared object with .text, .dynstr, .dynsym, .dynamic and optional .symtab."""
    dynstr = bytearray(b"\x00")
    def s(name: str) -> int:
        off = len(dynstr); dynstr.extend(name.encode() + b"\x00"); return off
    syms = bytearray(b"\x00" * 24)
    for name in imports:
        syms += struct.pack("<IBBHQQ", s(name), 0x12, 0, 0, 0, 0)          # GLOBAL FUNC, undefined (shndx 0)
    for name in exports:
        syms += struct.pack("<IBBHQQ", s(name), 0x12, 0, 1, 0x1000, 16)   # defined in section 1 (.text)
    dyn = bytearray()
    for lib in needed:
        dyn += struct.pack("<QQ", 1, s(lib))
    dyn += struct.pack("<QQ", 0, 0)

    sections = [(".text", text, 1, 0x6, 0, 0), (".dynstr", bytes(dynstr), 3, 0x2, 0, 0),
                (".dynsym", bytes(syms), 11, 0x2, 2, 24), (".dynamic", bytes(dyn), 6, 0x3, 2, 16)]
    if symtab:
        sections.append((".symtab", b"\x00" * 24, 2, 0, 2, 24))
    for name, data, flags in extra_sections:
        sections.append((name, data, 1, flags, 0, 0))
    shstr = bytearray(b"\x00")
    name_offs = []
    for sec in sections:
        name_offs.append(len(shstr)); shstr += sec[0].encode() + b"\x00"
    shstr_name = len(shstr); shstr += b".shstrtab\x00"

    data, offsets = bytearray(), []
    base = 64
    for sec in sections:
        offsets.append(base + len(data)); data += sec[1]
    shstr_off = base + len(data); data += shstr
    shoff = _align(base + len(data), 8)
    data = data.ljust(shoff - base, b"\x00")
    sh = bytearray(b"\x00" * 64)
    for i, (name, body, stype, flags, link, entsize) in enumerate(sections):
        sh += struct.pack("<IIQQQQIIQQ", name_offs[i], stype, flags, 0, offsets[i], len(body), link, 0, 8, entsize)
    sh += struct.pack("<IIQQQQIIQQ", shstr_name, 3, 0, 0, shstr_off, len(shstr), 0, 0, 1, 0)
    shnum = len(sections) + 2
    header = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8 + struct.pack("<HHIQQQIHHHHHH", 3, 62, 1, 0x1000, 0, shoff, 0, 64, 0, 0, 64, shnum, shnum - 1)
    return header + bytes(data) + bytes(sh)
