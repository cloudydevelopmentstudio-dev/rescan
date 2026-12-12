"""Property-based fuzzing of every parser an uploaded file or an API call reaches: the PE and ELF
parsers through analyze(), the rule compiler and matcher, indicator extraction, and the HTTP API.
Invariants: nothing raises, nothing hangs, nothing returns a 500. FUZZ_EXAMPLES scales the run."""

import os
import struct
import time

from builders import build_elf, build_pe
from fastapi.testclient import TestClient
from hypothesis import HealthCheck, Phase, given, settings
from hypothesis import strategies as st

from rescan.analyze import analyze
from rescan.api import create_app
from rescan.indicators import extract_indicators, extract_strings
from rescan.rules import RuleError, compile_rule, evaluate

N = int(os.environ.get("FUZZ_EXAMPLES", "300"))
# no shrinking phase: a slow input (the thing we hunt for) would make every shrink step slow too
FUZZ = settings(max_examples=N, deadline=None, database=None, suppress_health_check=list(HealthCheck), phases=[Phase.explicit, Phase.generate])
COUNT: dict[str, int] = {}


def count(name: str) -> None:
    COUNT[name] = COUNT.get(name, 0) + 1


SEEDS = [
    build_pe(imports={"KERNEL32.dll": ["Sleep", "VirtualAlloc"], "WS2_32.dll": ["connect"]}, exports=["Run"]),
    build_elf(imports=["socket", "execve"], exports=["main"], needed=["libc.so.6"]),
]
EXTREMES = [0, 1, 0x7F, 0x80, 0xFF, 0x7FFF, 0xFFFF, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF]


def check(report: dict, data: bytes) -> None:
    assert report["size"] == len(data) and len(report["sha256"]) == 64


@FUZZ
@given(data=st.binary(max_size=4096))
def test_random_bytes(data):
    count("analyze: random bytes")
    check(analyze(data), data)


@FUZZ
@given(seed=st.sampled_from(SEEDS), edits=st.lists(st.tuples(st.integers(min_value=0), st.integers(0, 255)), max_size=16))
def test_mutated_executables(seed, edits):
    count("analyze: mutated PE/ELF")
    data = bytearray(seed)
    for pos, val in edits:
        data[pos % len(data)] = val
    check(analyze(bytes(data)), data)


@FUZZ
@given(seed=st.sampled_from(SEEDS), offset=st.integers(min_value=0, max_value=1024), value=st.sampled_from(EXTREMES), wide=st.booleans())
def test_header_fields_set_to_extreme_values(seed, offset, value, wide):
    # counts, offsets and sizes in the headers set to 0, -1 and friends: the classic parser killers
    count("analyze: extreme header fields")
    data = bytearray(seed)
    fmt = "<I" if wide or value > 0xFFFF else "<H"
    end = min(offset, len(data) - struct.calcsize(fmt))
    struct.pack_into(fmt, data, end, value & (0xFFFFFFFF if fmt == "<I" else 0xFFFF))
    start = time.perf_counter()
    check(analyze(bytes(data)), data)
    assert time.perf_counter() - start < 2, "analysis took too long (algorithmic blow-up)"


rule_values = st.recursive(st.none() | st.booleans() | st.integers() | st.text(max_size=30),
                           lambda c: st.lists(c, max_size=4) | st.dictionaries(st.text(max_size=8), c, max_size=4), max_leaves=12)


# regexes built from a small grammar that includes nested quantifiers, the shape behind ReDoS
atoms = st.sampled_from(["a", "b", ".", "\\w", "\\d", "[ab]", "x?", "(a|aa)", "(a|a)"])
regexes = st.recursive(atoms, lambda r: st.one_of(
    st.builds(lambda x: f"({x})+", r), st.builds(lambda x: f"({x})*", r), st.builds(lambda x: f"({x}){{1,20}}", r),
    st.builds(lambda x, y: x + y, r, r), st.builds(lambda x, y: f"({x}|{y})", r, r)), max_leaves=6)
pattern_specs = st.one_of(
    st.builds(lambda t, w, n: {"text": t, "wide": w, "nocase": n}, st.text(max_size=40), st.booleans(), st.booleans()),
    st.builds(lambda h: {"hex": h}, st.text(alphabet="0123456789abcdefABCDEF? ", max_size=40)),
    st.builds(lambda r, end: {"regex": r + end}, regexes, st.sampled_from(["", "$", "!", "b$"])),
    rule_values)
rules = st.builds(lambda n, sev, pats, cond: {"name": n, "severity": sev, "patterns": pats, "condition": cond},
                  st.from_regex(r"[a-z0-9_]{2,10}", fullmatch=True), st.sampled_from(["low", "medium", "high", "critical", "x"]),
                  st.dictionaries(st.text(max_size=6), pattern_specs, min_size=1, max_size=4), st.sampled_from(["any", "all", 1, 2, 0, "x"]))
hostile_data = st.one_of(st.binary(max_size=512), st.builds(lambda n, tail: b"a" * n + tail, st.integers(0, 5000), st.sampled_from([b"", b"!", b"b"])))


@FUZZ
@given(raw=st.one_of(rule_values, rules), data=hostile_data)
def test_rule_compiler_and_matcher(raw, data):
    count("rules: compile and match")
    try:
        rule = compile_rule(raw)
    except RuleError:
        return
    start = time.perf_counter()
    evaluate(rule, data)
    assert time.perf_counter() - start < 1, f"rule evaluation took {time.perf_counter() - start:.1f}s (regex blow-up): {raw}"


@FUZZ
@given(text=st.text(alphabet=st.characters(categories=["Cs", "Ll", "Nd"]), min_size=1, max_size=10), field=st.sampled_from(["text", "regex", "hex"]))
def test_rules_with_lone_surrogates(text, field):
    # JSON can carry "\ud800", which Python can't encode to UTF-8
    count("rules: compile and match")
    try:
        compile_rule({"name": "sur", "patterns": {"p": {field: text}}})
    except RuleError:
        pass


@FUZZ
@given(blob=st.binary(max_size=2048), strings=st.lists(st.text(max_size=80), max_size=20))
def test_indicator_extraction(blob, strings):
    count("indicators")
    extract_indicators(extract_strings(blob))
    extract_indicators(strings)


USER = "user-key-0123456789abcdefghij"
ADMIN = "admin-key-0123456789abcdefghi"
_client: TestClient | None = None


def client() -> TestClient:
    global _client
    if _client is None:
        _client = TestClient(create_app(":memory:", api_keys=[USER], admin_keys=[ADMIN], max_bytes=64 * 1024, rate_per_minute=10**9),
                             raise_server_exceptions=False).__enter__()  # one portal thread, not one per request
    return _client


@FUZZ
@given(kind=st.sampled_from(["scan", "rule", "get", "list", "delete"]), body=rule_values, blob=st.binary(max_size=2048),
       path=st.text(max_size=70), key=st.sampled_from([USER, ADMIN, "", "x" * 30]), params=st.dictionaries(st.text(max_size=8), st.text(max_size=8), max_size=3))
def test_http_api_never_crashes(kind, body, blob, path, key, params):
    count("HTTP endpoints")
    c = client()
    h = {"x-api-key": key} if key else {}
    from urllib.parse import quote
    seg = quote(path, safe="") or "x"
    if kind == "scan":
        r = c.post("/v1/scans", files={"file": ("f.bin", blob)}, headers=h, params=params)
    elif kind == "rule":
        r = c.post("/v1/rules", json=body, headers=h)
    elif kind == "get":
        r = c.get(f"/v1/scans/{seg}", headers=h)
    elif kind == "list":
        r = c.get("/v1/scans", headers=h, params=params)
    else:
        r = c.delete(f"/v1/rules/{seg}", headers=h)
    assert r.status_code < 500, f"{kind} -> {r.status_code} {r.text[:300]}"


def test_regression_redos_shapes_are_refused_and_normal_patterns_kept():
    """Bugs found by this fuzzer: catastrophic-backtracking regexes were accepted, lone surrogates crashed the compiler."""
    import pytest
    for bad in ["(a+)+$", "(a|aa)+$", "(\\w*)*", "(a{1,20})+"]:
        with pytest.raises(RuleError, match="exponential"):
            compile_rule({"name": "redos", "patterns": {"p": {"regex": bad}}})
    for good in ["ab+c", "[ab]+$", "MZ.{0,64}PE", "(foo|bar)baz", "(?:ab)+"]:
        compile_rule({"name": "fine", "patterns": {"p": {"regex": good}}})
    with pytest.raises(RuleError):
        compile_rule({"name": "sur", "patterns": {"p": {"text": "\ud800"}}})
    with pytest.raises(RuleError):
        compile_rule(None)


def test_regression_slow_regexes_are_cut_off_by_a_timeout():
    """The fuzzer found (a)*([ab]){1,20}! taking 5.8 s on 5 KB with re.search. Searches now run under a timeout,
    and a rule that runs out of budget is skipped and reported, not allowed to freeze the scan."""
    import rescan.rules as rules_module

    slow = compile_rule({"name": "slowrule", "patterns": {"p": {"regex": "(a)*([ab]){1,20}!"}}})
    start = time.perf_counter()
    evaluate(slow, b"a" * 5000)
    assert time.perf_counter() - start < 1
    tiny = compile_rule({"name": "tinybudget", "patterns": {"p": {"regex": "a*b"}, "q": {"regex": "zz"}}})
    saved, rules_module.REGEX_BUDGET_S = rules_module.REGEX_BUDGET_S, 1e-9
    try:
        hits, timed_out = rules_module.evaluate_detailed(tiny, b"a" * 5_000_000)
        report = analyze(b"MZ" + b"a" * 1000, [tiny])
    finally:
        rules_module.REGEX_BUDGET_S = saved
    assert hits is None and timed_out
    assert any(f["id"] == "rule.tinybudget.timeout" for f in report["findings"])


def test_regression_infinity_in_a_body_is_a_422_not_a_500():
    """-Infinity in a JSON body crashed the default validation error handler (found by fuzzing); errors no longer echo input."""
    r = client().post("/v1/rules", content=b'[{"a": -Infinity}]', headers={"x-api-key": ADMIN, "content-type": "application/json"})
    assert r.status_code in (400, 422) and "Infinity" not in r.text
