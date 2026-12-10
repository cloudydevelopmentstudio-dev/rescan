"""Heuristics, indicators and rules: each finding fires on the pattern it describes and stays quiet on normal files."""
import os
import platform
from pathlib import Path

import pytest
from builders import CODE, EXEC, READ, WRITE, build_elf, build_pe

from rescan.analyze import analyze
from rescan.api import load_builtin_rules
from rescan.indicators import extract_indicators, extract_strings
from rescan.rules import RuleError, compile_rule, evaluate

RULES = [compile_rule(r) for r in load_builtin_rules()]
NORMAL_IMPORTS = {"KERNEL32.dll": ["CreateFileW", "ReadFile", "WriteFile", "CloseHandle", "GetLastError", "HeapAlloc", "HeapFree", "ExitProcess"],
                  "USER32.dll": ["MessageBoxW", "CreateWindowExW"]}


def ids(report):
    return {f["id"] for f in report["findings"]}


def test_plain_program_is_low_risk():
    r = analyze(build_pe(imports=NORMAL_IMPORTS), RULES)
    assert r["risk"] == "low" and r["score"] < 20
    assert ids(r) <= {"pe.unsigned"}


def test_packed_sample_is_flagged():
    packed = build_pe(sections=[("UPX0", b"", EXEC | WRITE | READ | CODE), ("UPX1", os.urandom(16384), EXEC | WRITE | READ | CODE)],
                      imports={"KERNEL32.dll": ["LoadLibraryA", "GetProcAddress", "VirtualProtect"]}, entry=(1, 0))
    r = analyze(packed + b"UPX!", RULES)
    assert {"pe.packer_section", "pe.high_entropy_code", "pe.wx_section", "pe.few_imports",
            "pe.api.dynamic_loading", "rule.upx_packer"} <= ids(r)
    assert r["risk"] == "high"


def test_injector_and_dropper_combinations():
    injector = build_pe(imports={"KERNEL32.dll": ["OpenProcess", "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "IsDebuggerPresent"]})
    assert {"pe.api.injection", "pe.combo.injector"} <= ids(analyze(injector))
    dropper = build_pe(imports={"urlmon.dll": ["URLDownloadToFileW"], "ADVAPI32.dll": ["RegSetValueExW", "RegCreateKeyExW"], "KERNEL32.dll": ["CreateProcessW"]})
    assert "pe.combo.dropper" in ids(analyze(dropper))


def test_library_importing_powerful_apis_is_not_a_threat():
    lib = build_pe(imports={"KERNEL32.dll": ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "IsDebuggerPresent"]},
                   exports=[f"Api{i}" for i in range(80)], dll=True)
    r = analyze(lib)
    assert "pe.combo.injector" not in ids(r)
    assert all(f["severity"] == "info" for f in r["findings"] if f["id"].startswith("pe.api."))


def test_entry_point_in_last_section():
    stub = build_pe(sections=[(".text", b"\x90" * 64, EXEC | READ | CODE), (".data", b"\x00" * 64, READ | WRITE), (".boot", b"\xc3" * 64, EXEC | READ | CODE)],
                    entry=(2, 0))
    assert "pe.entry_in_last_section" in ids(analyze(stub))


def test_header_anomalies():
    r = analyze(build_pe(imports=NORMAL_IMPORTS, entry=(-1, 0x99999), timestamp=0))
    assert {"pe.entry_outside_sections", "pe.timestamp"} <= ids(r)
    r = analyze(build_pe(imports=NORMAL_IMPORTS, overlay=os.urandom(64 * 1024)))
    assert "pe.encrypted_overlay" in ids(r)


def test_elf_heuristics():
    r = analyze(build_elf(imports=["ptrace", "execve", "socket", "connect", "dlopen"], needed=["libc.so.6"]))
    assert {"elf.api.anti_debug", "elf.api.exec", "elf.api.network", "elf.api.dynamic_loading", "elf.stripped"} <= ids(r)
    packed = analyze(build_elf(text=os.urandom(8192), extra_sections=[(".upx", b"UPX!" + os.urandom(64), 0x7)]))
    assert {"elf.upx", "elf.high_entropy_code", "elf.wx_section"} <= ids(packed)


def test_indicators_are_found_in_ascii_and_wide_strings_and_noise_is_dropped():
    blob = (b"GET http://evil-c2.xyz/gate.php?id=1 HTTP/1.1\x00" + "Connect to 185.220.101.4 port 443".encode("utf-16-le") + b"\x00\x00"
            b"version 10.0.19041.1 local 192.168.1.10\x00ops@evil-c2.xyz\x00"
            b"HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\updater\x00"
            b"pay 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa or bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq not 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb\x00"
            b"C:\\Users\\Public\\Libraries\\svch0st.exe\x00")
    found = extract_indicators(extract_strings(blob))
    assert found["urls"] == ["http://evil-c2.xyz/gate.php?id=1"]
    assert found["ips"] == ["185.220.101.4"]  # version number and private address dropped
    assert "evil-c2.xyz" in found["domains"]
    assert found["emails"] == ["ops@evil-c2.xyz"]
    assert found["registry"][0].endswith("CurrentVersion\\Run\\updater")
    assert found["wallets"] == ["1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"]  # bad checksum dropped
    assert found["paths"] == ["C:\\Users\\Public\\Libraries\\svch0st.exe"]


def test_builtin_rules():
    hit = lambda name, data: evaluate(next(r for r in RULES if r.name == name), data)  # noqa: E731
    assert hit("shadow_copy_deletion", b"cmd /c vssadmin.exe Delete Shadows /all /quiet")
    assert hit("powershell_download_cradle", "PowerShell -c IEX (New-Object Net.WebClient).DownloadString('x')".encode("utf-16-le") +
               b"iex downloadstring")
    assert hit("metasploit_reverse_shell", b"\x00" * 10 + bytes.fromhex("FC4883E4F0E8C0000000415141505251") + b"\x00")
    assert hit("anti_vm_checks", "VBoxService.exe".encode("utf-16-le") + b"vmtoolsd")
    assert not hit("shadow_copy_deletion", b"vssadmin list shadows")
    assert not hit("anti_vm_checks", b"VBoxService only")


def test_rule_validation_rejects_dangerous_or_broken_rules():
    good = {"name": "x_rule", "patterns": {"a": {"text": "abc"}}}
    compile_rule(good)
    for bad in [
        {**good, "name": "Bad Name"},
        {**good, "severity": "apocalyptic"},
        {**good, "patterns": {}},
        {**good, "patterns": {"a": {"hex": "4D 5A ZZ"}}},
        {**good, "patterns": {"a": {"regex": "(a)\\1"}}},          # backreference
        {**good, "patterns": {"a": {"regex": "(unclosed"}}},
        {**good, "patterns": {"a": {"text": "x", "hex": "00"}}},   # two kinds at once
        {**good, "patterns": {f"p{i}": {"text": "x"} for i in range(40)}},
        {**good, "condition": 5},
    ]:
        with pytest.raises(RuleError):
            compile_rule(bad)


def test_hex_wildcards_and_counted_conditions():
    rule = compile_rule({"name": "two_of", "condition": 2, "patterns": {"a": {"hex": "4D ?? 90"}, "b": {"text": "beta"}, "c": {"text": "gamma", "nocase": True}}})
    assert evaluate(rule, b"..M\x00\x90..GAMMA") == ["a", "c"]
    assert evaluate(rule, b"beta only") is None


@pytest.mark.skipif(platform.system() != "Windows", reason="needs real Windows binaries")
@pytest.mark.parametrize("name", ["notepad.exe", "cmd.exe", "kernel32.dll", "ntdll.dll", "user32.dll"])
def test_real_system_binaries_are_low_risk(name):
    r = analyze((Path(os.environ.get("SystemRoot", "C:/Windows")) / "System32" / name).read_bytes(), RULES)
    assert r["risk"] == "low", r["findings"]
