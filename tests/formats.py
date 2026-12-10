"""Parsers: PE and ELF structures read back exactly as built, plus real system binaries when available."""
import os
import platform
from pathlib import Path

import pytest
from builders import CODE, EXEC, build_elf, build_pe

from rescan.elf import parse_elf
from rescan.pe import is_pe, parse_pe
from rescan.reader import entropy


def test_pe_headers_sections_imports_exports():
    data = build_pe(imports={"KERNEL32.dll": ["CreateFileW", "ReadFile"], "WS2_32.dll": ["connect"]},
                    exports=["DoThing", "Init"], dll=True)
    pe = parse_pe(data)
    assert (pe.machine, pe.is_64, pe.is_dll, pe.subsystem) == ("x64", True, True, "windows-console")
    assert [s.name for s in pe.sections] == [".text", ".rdata"]
    assert pe.sections[0].executable and not pe.sections[0].writable
    assert pe.imports == {"KERNEL32.dll": ["CreateFileW", "ReadFile"], "WS2_32.dll": ["connect"]}
    assert pe.exports == ["DoThing", "Init"]
    assert pe.entry_section == ".text"
    assert pe.compiled_at.startswith("2023-11-14")
    assert len(pe.imphash) == 32 and not pe.warnings


def test_pe32_is_supported():
    pe = parse_pe(build_pe(imports={"user32.dll": ["MessageBoxA"]}, is_64=False))
    assert (pe.machine, pe.is_64) == ("x86", False)
    assert pe.imports == {"user32.dll": ["MessageBoxA"]}


def test_imphash_matches_for_same_imports_and_differs_otherwise():
    a = parse_pe(build_pe(imports={"KERNEL32.dll": ["Sleep", "ExitProcess"]}, sections=[(".text", b"\x90" * 10, EXEC | CODE)]))
    b = parse_pe(build_pe(imports={"kernel32.DLL": ["sleep", "exitprocess"]}, sections=[(".text", b"\xcc" * 99, EXEC | CODE)]))
    c = parse_pe(build_pe(imports={"KERNEL32.dll": ["Sleep"]}))
    assert a.imphash == b.imphash != c.imphash


def test_overlay_and_signature_are_separated():
    overlay = os.urandom(8192)
    pe = parse_pe(build_pe(overlay=overlay, signed_blob=b"\x30\x82" + b"\x00" * 510))
    assert pe.signed
    assert pe.overlay_size == len(overlay)
    assert pe.overlay_entropy > 7.5


def test_elf_dependencies_imports_exports():
    elf = parse_elf(build_elf(imports=["socket", "connect", "ptrace"], exports=["plugin_init"], needed=["libc.so.6", "libssl.so.3"]))
    assert (elf.machine, elf.is_64, elf.type) == ("x86-64", True, "shared-object")
    assert elf.needed == ["libc.so.6", "libssl.so.3"]
    assert elf.imports == ["socket", "connect", "ptrace"] and elf.exports == ["plugin_init"]
    assert [s.name for s in elf.sections][:4] == [".text", ".dynstr", ".dynsym", ".dynamic"]
    assert elf.stripped and not parse_elf(build_elf(symtab=True)).stripped


def test_entropy_bounds():
    assert entropy(b"") == 0 and entropy(b"A" * 1000) == 0
    assert entropy(bytes(range(256)) * 16) == pytest.approx(8.0)


SYSTEM32 = Path(os.environ.get("SystemRoot", "C:/Windows")) / "System32"


@pytest.mark.skipif(platform.system() != "Windows", reason="needs real Windows binaries")
@pytest.mark.parametrize("name", ["notepad.exe", "kernel32.dll", "ntdll.dll", "cmd.exe"])
def test_real_windows_binaries_parse_cleanly(name):
    data = (SYSTEM32 / name).read_bytes()
    assert is_pe(data)
    pe = parse_pe(data)
    assert pe.machine in ("x64", "arm64") and pe.sections and not pe.warnings
    assert pe.imports or name == "ntdll.dll"
    if name.endswith(".dll"):
        assert len(pe.exports) > 100


@pytest.mark.skipif(not Path("/bin/ls").exists() or platform.system() != "Linux", reason="needs real Linux binaries")
def test_real_linux_binary_parses_cleanly():
    elf = parse_elf(Path("/bin/ls").read_bytes())
    assert elf.sections and "libc.so.6" in elf.needed and elf.imports
