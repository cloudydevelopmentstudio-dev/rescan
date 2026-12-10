"""Hostile input: truncated, mutated and absurd files must never crash or hang the analyzer."""
import os
import random
import struct
import time

from builders import build_elf, build_pe

from rescan.analyze import analyze
from rescan.elf import parse_elf
from rescan.pe import parse_pe
from rescan.reader import ParseError


def test_every_truncation_of_a_pe_is_handled():
    data = build_pe(imports={"KERNEL32.dll": ["Sleep", "ExitProcess"]}, exports=["A", "B"])
    for cut in range(0, len(data), 7):
        report = analyze(data[:cut])  # must not raise
        assert report["sha256"]


def test_every_truncation_of_an_elf_is_handled():
    data = build_elf(imports=["socket"], needed=["libc.so.6"])
    for cut in range(0, len(data), 5):
        assert analyze(data[:cut])["size"] == cut


def test_random_mutations_never_crash():
    rng = random.Random(1337)
    seeds = [build_pe(imports={"KERNEL32.dll": ["Sleep"]}, exports=["X"]), build_elf(imports=["read"], exports=["f"], needed=["libc.so.6"])]
    for i in range(600):
        data = bytearray(seeds[i % 2])
        for _ in range(rng.randint(1, 12)):
            data[rng.randrange(len(data))] = rng.randrange(256)
        analyze(bytes(data))


def test_absurd_counts_are_capped_and_fast():
    data = bytearray(build_pe(imports={"KERNEL32.dll": ["Sleep"]}))
    struct.pack_into("<H", data, 0x46, 0xFFFF)  # NumberOfSections = 65535
    start = time.monotonic()
    pe = parse_pe(bytes(data))
    assert time.monotonic() - start < 1.0
    assert any("sections" in w for w in pe.warnings)

    elf = bytearray(build_elf())
    struct.pack_into("<H", elf, 60, 0xFFFF)  # e_shnum = 65535
    parsed = parse_elf(bytes(elf))
    assert parsed.warnings


def test_import_table_pointing_outside_the_file():
    data = bytearray(build_pe(imports={"KERNEL32.dll": ["Sleep"]}))
    # import directory RVA -> somewhere no section maps
    opt = 0x40 + 4 + 20
    struct.pack_into("<I", data, opt + 112 + 8, 0x7FFF0000)
    pe = parse_pe(bytes(data))
    assert not pe.imports and any("imports unreadable" in w for w in pe.warnings)


def test_random_garbage_and_lookalike_magic():
    for blob in [b"", b"MZ", b"MZ" + b"\x00" * 100, b"\x7fELF", b"\x7fELF\x09\x09" + b"\x00" * 60, os.urandom(4096)]:
        report = analyze(blob)
        assert report["format"] in ("pe", "elf", "unknown")
    try:
        parse_pe(b"MZ" + b"\x00" * 100)
    except ParseError:
        pass
