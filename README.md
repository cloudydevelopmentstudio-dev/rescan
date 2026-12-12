# rescan

[![ci](https://github.com/cloudydevelopmentstudio-dev/rescan/actions/workflows/ci.yml/badge.svg)](https://github.com/cloudydevelopmentstudio-dev/rescan/actions/workflows/ci.yml)

rescan is a static triage service for executables. Give it a Windows (`.exe`, `.dll`, `.sys`) or Linux (ELF) binary and it tells you, in seconds and without running it, what the file is, what it can do, what it talks to, and how worried you should be, with every conclusion explained.

Python 3.12, standard library parsers (no `pefile`, no `lief`), FastAPI for the HTTP API. Usable as a library, a command-line tool and a service.

It's the first look a reverse engineer takes at a sample before opening a disassembler, turned into an API that a support desk, a mail gateway or a CI pipeline can call.

---

## Contents

1. [What it reports](#what-it-reports)
2. [Example](#example)
3. [Heuristics](#heuristics)
4. [Rules](#rules)
5. [HTTP API](#http-api)
6. [Command line and library](#command-line-and-library)
7. [Security of the service itself](#security-of-the-service-itself)
8. [Running it](#running-it)
9. [Tests](#tests)
10. [Design decisions](#design-decisions)
11. [Known limits and roadmap](#known-limits-and-roadmap)

---

## What it reports

- **Identity**: size, MD5, SHA-1, SHA-256, overall entropy, format.
- **PE**: machine (x86, x64, ARM64), 32/64-bit, DLL or program, subsystem, compile time, entry point and the section it lands in, image base, every section (name, addresses, sizes, permissions, entropy, MD5), imports per DLL (by name or ordinal), exports, **imphash**, Authenticode presence, overlay size and entropy.
- **ELF**: machine, class, type, entry point, sections, `DT_NEEDED` libraries, imported and exported dynamic symbols, stripped or not.
- **Indicators**: URLs, public IPv4 addresses, domains, emails, registry keys, Windows paths and cryptocurrency wallets, found in both ASCII and UTF-16 strings.
- **Findings**: each with an id, a severity (info, low, medium, high, critical), a title and the evidence.
- **Rule matches**: which rules fired and on which patterns.
- **Score** (0-100) and **risk** (low, medium, high), computed from the findings so it can always be explained.

---

## Example

```bash
$ curl -s -H "x-api-key: $KEY" -F file=@sample.exe https://rescan.example.com/v1/scans | jq '{risk, score, findings: [.findings[] | .title]}'
{
  "risk": "high",
  "score": 100,
  "findings": [
    "Packed with UPX",
    "Imports suggest it can write into and run code inside other processes",
    "Injects into other processes and hides from debuggers",
    "Section 'UPX0' is writable and executable",
    "Executable section 'UPX1' looks encrypted",
    "Section 'UPX1' is writable and executable",
    "Only 4 imported functions",
    "Rule upx_packer matched",
    "Imports suggest it checks whether it is being debugged",
    "Contains network indicators",
    "No Authenticode signature"
  ]
}
```

The sample above is one of the test fixtures: a UPX-packed injector with a C2 URL. On Windows' own `notepad.exe`, `kernel32.dll`, `ntdll.dll`, `user32.dll` and `cmd.exe` the result is **low** risk; that's a test.

---

## Heuristics

| Id | Severity | Fires when |
|---|---|---|
| `pe.packer_section` | high | A section name created by a known packer (UPX, ASPack, MPRESS, Themida, VMProtect, Enigma, PECompact…) |
| `pe.high_entropy_code` | medium | An executable section above 7.2 bits/byte (normal code is 5-6.5) |
| `pe.wx_section` | medium | A section both writable and executable (self-modifying code) |
| `pe.entry_outside_sections` / `pe.entry_in_last_section` | medium / low | Entry point not mapped, or placed where packers put their stub |
| `pe.few_imports` | medium | Fewer than 5 imported functions in a program |
| `pe.api.*` | info-high | "Imports suggest it…": imports grouped by capability: injection, keylogging, credential access, anti-debugging, persistence, download, runtime API resolution, encryption, process creation |
| `pe.combo.injector` | high | Injection APIs together with anti-debugging |
| `pe.combo.dropper` | high | Download APIs together with persistence |
| `pe.timestamp` | low | Compile time zero or in the future |
| `pe.encrypted_overlay` | medium | More than 4 KB of high-entropy data after the image |
| `pe.unsigned` | info | No Authenticode signature |
| `pe.malformed` | low | Any structure the parser had to skip |
| `elf.upx`, `elf.high_entropy_code`, `elf.wx_section`, `elf.no_sections` | high / medium | Same ideas for ELF |
| `elf.api.*` | info-medium | `ptrace` (anti-debug), `system`/`exec*`, sockets, `dlopen` |
| `ioc.network`, `ioc.wallet` | low / medium | Network indicators, valid wallet addresses |

**Keeping false positives down** is most of the work:
- a DLL that exports a large API surface is treated as a library: it imports powerful APIs because it wraps them, so its capability findings drop to info and combinations don't fire;
- capability groups that every program uses (anti-debugging checks in the C runtime, registry access) are low on their own and only matter in combination;
- "IP addresses" inside dotted version numbers, private and reserved ranges are dropped;
- Bitcoin addresses must pass their **Base58Check** or **bech32/bech32m** checksum, so random strings in base58 alphabet don't show up as wallets;
- a DLL with entry point 0 (no `DllMain`) is normal.

---

## Rules

A small, safe rule language in the spirit of YARA, in JSON:

```json
{
  "name": "shadow_copy_deletion",
  "severity": "critical",
  "description": "Deletes Windows shadow copies, the classic first step of ransomware",
  "patterns": {
    "vss":  { "regex": "(?i)vssadmin(\\.exe)?\\s+delete\\s+shadows" },
    "wmic": { "regex": "(?i)wmic(\\.exe)?\\s+shadowcopy\\s+delete" }
  },
  "condition": "any"
}
```

Patterns: `text` (with `nocase`, `wide` for UTF-16), `hex` with `??` wildcards, `regex`. Condition: `any`, `all`, or a number of patterns. Built-in rules (in `rescan/rules/default.json`): UPX, PowerShell download cradles, shadow-copy deletion, Metasploit shellcode stubs, browser credential theft, anti-VM checks. Admins add their own through the API.

Rules are untrusted input as well: names, sizes and pattern counts are validated, regexes that don't compile or use backreferences are rejected, and matching runs with a time budget.

---

## HTTP API

Authenticate with `x-api-key: <key>` (or `Authorization: Bearer <key>`). User keys scan and read; admin keys also manage rules.

| Method | Path | |
|---|---|---|
| POST | `/v1/scans` | Multipart `file`. 201 with the report; 200 with `"cached": true` if this SHA-256 was already analysed; `?rescan=true` forces a fresh analysis |
| GET | `/v1/scans/{sha256}` | Stored report |
| GET | `/v1/scans?limit=` | Recent scans (hash, risk, score, time) |
| GET | `/v1/rules` | Built-in and custom rules |
| POST | `/v1/rules` | Add a custom rule (admin) |
| DELETE | `/v1/rules/{name}` | Remove a custom rule (admin) |
| GET | `/healthz` | No auth |

---

## Command line and library

```bash
pip install -e .
rescan suspicious.exe other.so        # JSON report per file
```

```python
from rescan import analyze, compile_rule
report = analyze(open("sample.exe", "rb").read(), rules=[compile_rule(my_rule)])
print(report["risk"], [f["title"] for f in report["findings"]])
```

---

## Security of the service itself

A service that accepts malware has to assume the uploads are hostile, to the parser as much as to the analyst.

| Risk | Defence | Test |
|---|---|---|
| Executing the sample | Nothing is executed or loaded; parsing reads bytes only | by design |
| Samples left on disk | Files are analysed in memory and never written; only the report is stored | by design |
| Crafted headers crashing the parser | Every read is bounds-checked (`Reader`); failures become warnings, not exceptions | `every truncation of a PE/ELF is handled`, `random mutations never crash` (600 mutated files) |
| Crafted counts hanging the parser | Sections, DLLs, functions, exports and symbols are capped | `absurd counts are capped and fast` |
| Pointers outside the file | RVA translation refuses unmapped addresses | `import table pointing outside the file` |
| Huge uploads | Rejected by `Content-Length` before reading, and reading stops at the limit + 1 byte | `limits and validation` |
| Catastrophic regex in a custom rule | Backreferences refused, time budget per rule | `rule validation rejects dangerous or broken rules` |
| Abuse of the API | Keys required, SHA-256 compared in constant time, per-key rate limit | `requires a valid key`, `rate limit` |
| Users changing rules | Separate admin keys | `custom rules are admin-only and validated` |
| Container escape impact | Non-root user, read-only filesystem, all capabilities dropped, no-new-privileges (compose file) | configuration |

---

## Running it

```bash
cp .env.example .env
docker compose up --build
```

or locally:

```bash
pip install -e ".[dev]"
RESCAN_API_KEYS=dev-key-0123456789abcdefghij uvicorn rescan.server:app
```

| Variable | Default | |
|---|---|---|
| `RESCAN_API_KEYS` | | User keys, comma-separated, 24+ characters |
| `RESCAN_ADMIN_KEYS` | | Admin keys |
| `RESCAN_DATABASE` | `rescan.db` | SQLite file for reports and custom rules |
| `RESCAN_MAX_BYTES` | 32 MB | Upload limit |
| `RESCAN_RATE_PER_MINUTE` | 30 | Per key |

---

## Tests

```bash
pytest -q
ruff check .
```

38 tests (plus one that runs only on Linux, on the real `/bin/ls`). The test suite builds its own PE and ELF files byte by byte (`tests/builders.py`), so every parser path is exercised on any OS without shipping malware.

- **`formats.py`**: PE32 and PE32+ headers, sections, imports, exports, imphash stability, overlay and signature separation, ELF dependencies and symbols, entropy bounds, and real `notepad.exe`, `kernel32.dll`, `ntdll.dll`, `cmd.exe` parsing without warnings.
- **`verdicts.py`**: a plain program stays low; a packed sample, an injector, a dropper, header anomalies and ELF tricks are each flagged by the right finding; a library importing powerful APIs is not; indicators in ASCII and UTF-16 with noise and invalid wallets dropped; built-in rules hit and miss correctly; unsafe rules are rejected; real Windows system binaries come out low risk.
- **`robustness.py`**: every truncation of a PE and an ELF, 600 random mutations, absurd counts, out-of-file pointers, garbage and look-alike magic numbers.
- **`service.py`**: auth, caching by hash, forced rescans, size and input validation, admin-only rules, rate limiting, security headers.

---

## Design decisions

**Why write the parsers instead of using `pefile` or `lief`?** Control over failure. A triage service sees broken and deliberately malformed files every day; owning the parser means every read is bounds-checked the same way, every loop is capped, and a damaged structure turns into a warning in the report instead of an exception that loses the rest of the analysis.

**Why explain instead of classify?** A single "malicious: 87%" is impossible to verify and easy to ignore. A list of concrete observations ("imports `CreateRemoteThread`", "section `UPX1` has entropy 7.9") is something an analyst can check in a disassembler in a minute, and the score is just their sum.

**Why imphash?** Malware families rebuild their payloads constantly, so file hashes change every time; the import table changes much less. Equal imphash is a cheap, well-known way to group related samples.

**Why not store the samples?** Keeping malware creates a liability (it can leak, it can be subpoenaed, it has to be secured). The report and the hashes are enough to answer "have we seen this before?".

---

## Known limits and roadmap

- No unpacking: a packed file is reported as packed, and its real imports stay hidden.
- No Mach-O, .NET metadata or resource parsing yet (version info, embedded files, manifests).
- Authenticode is detected, not verified; certificate chain validation is next.
- Rules don't support offsets or file-size conditions.
- Optional sandbox hand-off for files that static analysis can't decide.

## Fuzzing

`tests/fuzzing.py` uses Hypothesis on everything an uploaded file or an API call reaches: the PE and ELF parsers through `analyze()` (random bytes, byte-mutated valid executables, and header fields such as counts, offsets and sizes set to 0, 0xFFFF and 0xFFFFFFFF), the rule compiler and matcher (rules built from a grammar that includes nested and adjacent repetitions, hostile data such as a long run of `a`), indicator extraction, and the HTTP API. The invariants: nothing raises, nothing takes more than a second or two, no 500.

Measured run, `FUZZ_EXAMPLES=15000 pytest tests/fuzzing.py`: **105,000 generated inputs in 2 minutes 24 seconds, no failures.** It found five real bugs on the way, all fixed and pinned by regression tests:

- regexes with a repetition inside a repetition, such as `(a+)+$`, or alternatives inside a repetition, were accepted and could take exponential time; they are refused when the rule is created;
- **`(a)*([ab]){1,20}!` took 5.8 seconds on 5 KB.** Refusing dangerous shapes is a losing game, because with plain `re.search` any unbounded repetition is quadratic on a long input. Every search now runs under a timeout (the `regex` module takes one, `re` does not); a rule that runs out of budget is skipped and shows up in the report as `rule.<name>.timeout` instead of freezing the scan;
- a lone surrogate in a rule (`"\ud800"` is valid JSON) raised `UnicodeEncodeError` instead of `RuleError`;
- `compile_rule(None)` raised `AttributeError`;
- a body containing `-Infinity` made FastAPI's default validation handler answer 500 while it tried to echo the input back; validation errors no longer contain the client's input.

The normal `pytest` run uses a small size.

## License

MIT, see [LICENSE](LICENSE).
