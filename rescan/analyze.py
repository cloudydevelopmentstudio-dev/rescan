"""Static triage: identify the file, parse it, run heuristics and rules, and explain the result.

Nothing is ever executed. Every finding says what was seen and why it matters, so an analyst can
check the reasoning instead of trusting a number.
"""
import hashlib
from dataclasses import asdict
from datetime import UTC, datetime

from .elf import is_elf, parse_elf
from .indicators import extract_indicators, extract_strings
from .pe import is_pe, parse_pe
from .reader import ParseError, entropy
from .rules import Rule, evaluate_detailed

WEIGHTS = {"info": 0, "low": 5, "medium": 15, "high": 30, "critical": 50}

PACKER_SECTIONS = {
    "upx0": "UPX", "upx1": "UPX", ".aspack": "ASPack", ".adata": "ASPack", ".mpress1": "MPRESS", ".mpress2": "MPRESS",
    ".themida": "Themida", ".winlice": "WinLicense", ".vmp0": "VMProtect", ".vmp1": "VMProtect", ".enigma1": "Enigma",
    ".petite": "Petite", ".nsp0": "NsPack", ".pec2": "PECompact", "pec2": "PECompact",
}

# Windows APIs grouped by the behaviour they enable. One of these alone is normal; combinations are the signal.
API_GROUPS: dict[str, tuple[str, str, set[str]]] = {
    "injection": ("high", "can write into and run code inside other processes",
                  {"virtualallocex", "writeprocessmemory", "createremotethread", "ntunmapviewofsection", "queueuserapc", "setthreadcontext", "rtlcreateuserthread"}),
    "keylogging": ("high", "can observe keystrokes", {"setwindowshookexa", "setwindowshookexw", "getasynckeystate", "getkeyboardstate"}),
    "credentials": ("high", "can read stored credentials", {"cryptunprotectdata", "lsaretrieveprivatedata", "credenumeratea", "credenumeratew"}),
    "anti_debug": ("low", "checks whether it is being debugged", {"isdebuggerpresent", "checkremotedebuggerpresent", "ntqueryinformationprocess", "outputdebugstringa"}),
    "persistence": ("low", "can make itself start again after reboot", {"regsetvalueexa", "regsetvalueexw", "createservicea", "createservicew", "regcreatekeyexa", "regcreatekeyexw"}),
    "download": ("medium", "can download files from the internet", {"urldownloadtofilea", "urldownloadtofilew", "internetopenurla", "internetopenurlw", "winhttpopen"}),
    "dynamic_loading": ("low", "resolves APIs at runtime, hiding what it really imports", {"loadlibrarya", "loadlibraryw", "getprocaddress", "ldrloaddll"}),
    "encryption": ("low", "uses the Windows crypto APIs", {"cryptencrypt", "bcryptencrypt", "cryptgenkey", "bcryptgeneratesymmetrickey"}),
    "process": ("info", "starts other programs", {"createprocessa", "createprocessw", "shellexecutea", "shellexecutew", "winexec"}),
}

ELF_GROUPS: dict[str, tuple[str, str, set[str]]] = {
    "anti_debug": ("medium", "uses ptrace, typical of anti-debugging and process injection", {"ptrace"}),
    "exec": ("low", "runs shell commands or other programs", {"system", "execve", "execl", "execvp", "popen"}),
    "network": ("info", "opens network connections", {"socket", "connect", "getaddrinfo"}),
    "dynamic_loading": ("low", "loads libraries at runtime", {"dlopen", "dlsym"}),
}


def _finding(out: list[dict], fid: str, severity: str, title: str, detail: str) -> None:
    if not any(x["id"] == fid and x["title"] == title for x in out):  # e.g. UPX0 and UPX1 both say "Packed with UPX"
        out.append({"id": fid, "severity": severity, "title": title, "detail": detail})


def _pe_findings(pe, f: list[dict]) -> None:
    for s in pe.sections:
        packer = PACKER_SECTIONS.get(s.name.lower())
        if packer:
            _finding(f, "pe.packer_section", "high", f"Packed with {packer}", f"section {s.name!r} is created by {packer}; the real code is compressed or encrypted")
        if s.executable and s.entropy > 7.2:
            _finding(f, "pe.high_entropy_code", "medium", f"Executable section {s.name!r} looks encrypted", f"entropy {s.entropy} bits/byte (normal code is 5-6.5)")
        if s.executable and s.writable:
            _finding(f, "pe.wx_section", "medium", f"Section {s.name!r} is writable and executable", "code that rewrites itself at runtime, typical of unpackers and shellcode")
    library = pe.is_dll and len(pe.exports) > 50
    if pe.is_dll and pe.entry_point == 0:
        pass  # resource-only or no DllMain: legitimate
    elif pe.sections and pe.entry_section is None:
        _finding(f, "pe.entry_outside_sections", "medium", "Entry point outside every section", f"entry RVA {pe.entry_point:#x} is not mapped by any section")
    elif pe.sections and pe.entry_section == pe.sections[-1].name and len(pe.sections) > 1:
        _finding(f, "pe.entry_in_last_section", "low", "Entry point in the last section", "common for packers and appended loaders")
    funcs = {fn.lower() for fns in pe.imports.values() for fn in fns}
    total = sum(len(v) for v in pe.imports.values())
    if pe.sections and total < 5 and not library:
        _finding(f, "pe.few_imports", "medium", f"Only {total} imported functions", "real programs import dozens; very few imports usually means a packer or runtime API resolution")
    # A DLL exporting a large API surface is a library: it imports powerful APIs in order to wrap them.
    for group, (sev, what, names) in API_GROUPS.items():
        hit = sorted(funcs & names)
        if hit and (group != "dynamic_loading" or total < 30):
            _finding(f, f"pe.api.{group}", "info" if library else sev, f"Imports suggest it {what}", ", ".join(hit))
    groups_hit = set() if library else {g for g, (_s, _w, names) in API_GROUPS.items() if funcs & names}
    if {"download", "persistence"} <= groups_hit and total < 150:
        _finding(f, "pe.combo.dropper", "high", "Downloads files and sets up persistence", "the classic shape of a dropper: fetch a payload, make it survive reboots")
    if {"injection", "anti_debug"} <= groups_hit:
        _finding(f, "pe.combo.injector", "high", "Injects into other processes and hides from debuggers", "typical of loaders and RATs")
    if pe.timestamp == 0 or pe.compiled_at is None or pe.compiled_at > datetime.now(UTC).isoformat():
        _finding(f, "pe.timestamp", "low", "Compile timestamp missing or in the future", "the header was zeroed or forged")
    if pe.overlay_size > 4096 and pe.overlay_entropy > 7.2:
        _finding(f, "pe.encrypted_overlay", "medium", f"{pe.overlay_size} bytes of high-entropy data after the image",
                 f"entropy {pe.overlay_entropy}; an appended encrypted payload or archive")
    if not pe.signed:
        _finding(f, "pe.unsigned", "info", "No Authenticode signature", "the file carries no code-signing certificate")
    for w in pe.warnings:
        _finding(f, "pe.malformed", "low", "Malformed or unusual headers", w)


def _elf_findings(elf, data: bytes, f: list[dict]) -> None:
    if b"UPX!" in data:
        _finding(f, "elf.upx", "high", "Packed with UPX", "UPX! marker present; the real code is compressed")
    for s in elf.sections:
        if s.executable and s.entropy > 7.2:
            _finding(f, "elf.high_entropy_code", "medium", f"Executable section {s.name!r} looks encrypted", f"entropy {s.entropy} bits/byte")
        if s.executable and s.writable:
            _finding(f, "elf.wx_section", "medium", f"Section {s.name!r} is writable and executable", "self-modifying code")
    if not elf.sections:
        _finding(f, "elf.no_sections", "medium", "No section headers", "stripped of section headers, a common anti-analysis trick")
    imports = {i.lower() for i in elf.imports}
    for group, (sev, what, names) in ELF_GROUPS.items():
        hit = sorted(imports & names)
        if hit:
            _finding(f, f"elf.api.{group}", sev, f"Imports suggest it {what.split(',')[0]}", ", ".join(hit))
    if elf.stripped and elf.sections:
        _finding(f, "elf.stripped", "info", "Symbols stripped", "no symbol table; normal for release builds, but slows analysis")
    for w in elf.warnings:
        _finding(f, "elf.malformed", "low", "Malformed or unusual headers", w)


def analyze(data: bytes, rules: list[Rule] = ()) -> dict:
    findings: list[dict] = []
    report: dict = {
        "size": len(data),
        "md5": hashlib.md5(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
        "entropy": round(entropy(data), 3),
        "analyzed_at": datetime.now(UTC).isoformat(),
    }
    if is_pe(data):
        report["format"] = "pe"
        try:
            pe = parse_pe(data)
            report["pe"] = {**{k: v for k, v in asdict(pe).items() if k != "sections"},
                            "sections": [{**asdict(s), "executable": s.executable, "writable": s.writable} for s in pe.sections]}
            _pe_findings(pe, findings)
        except ParseError as e:
            _finding(findings, "pe.unparseable", "medium", "PE headers can't be parsed", str(e))
    elif is_elf(data):
        report["format"] = "elf"
        try:
            elf = parse_elf(data)
            report["elf"] = {**{k: v for k, v in asdict(elf).items() if k != "sections"},
                             "sections": [{**asdict(s), "executable": s.executable, "writable": s.writable} for s in elf.sections]}
            _elf_findings(elf, data, findings)
        except ParseError as e:
            _finding(findings, "elf.unparseable", "medium", "ELF headers can't be parsed", str(e))
    else:
        report["format"] = "unknown"
        if report["entropy"] > 7.5 and len(data) > 1024:
            _finding(findings, "file.encrypted", "low", "Looks compressed or encrypted", f"overall entropy {report['entropy']}")

    strings = extract_strings(data)
    indicators = extract_indicators(strings)
    report["indicators"] = indicators
    report["strings_count"] = len(strings)
    if indicators.get("urls") or indicators.get("ips"):
        _finding(findings, "ioc.network", "low", "Contains network indicators",
                 f"{len(indicators.get('urls', []))} URLs, {len(indicators.get('ips', []))} public IP addresses")
    if indicators.get("wallets"):
        _finding(findings, "ioc.wallet", "medium", "Contains cryptocurrency wallet addresses", ", ".join(indicators["wallets"][:3]))

    matches = []
    for rule in rules:
        hits, timed_out = evaluate_detailed(rule, data)
        if timed_out:
            _finding(findings, f"rule.{rule.name}.timeout", "info", f"Rule {rule.name} was skipped", "its patterns ran past the time budget on this file")
        if hits is not None:
            matches.append({"rule": rule.name, "severity": rule.severity, "patterns": hits, "description": rule.description})
            _finding(findings, f"rule.{rule.name}", rule.severity, f"Rule {rule.name} matched", rule.description or ", ".join(hits))
    report["rule_matches"] = matches

    # Same finding id reported several times (e.g. two packer sections) counts once in the score.
    by_id: dict[str, str] = {}
    for x in findings:
        if WEIGHTS[x["severity"]] >= WEIGHTS.get(by_id.get(x["id"], "info"), 0):
            by_id[x["id"]] = x["severity"]
    score = min(100, sum(WEIGHTS[s] for s in by_id.values()))
    report["findings"] = sorted(findings, key=lambda x: -WEIGHTS[x["severity"]])
    report["score"] = score
    report["risk"] = "high" if score >= 50 else "medium" if score >= 20 else "low"
    return report
