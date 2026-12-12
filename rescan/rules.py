"""A small, safe rule engine in the spirit of YARA.

A rule names some patterns and a condition over them:

    {"name": "upx_packed", "severity": "medium", "description": "...",
     "patterns": {"s1": {"text": "UPX0"}, "s2": {"hex": "60 BE ?? ?? ?? ?? 8D BE"}, "s3": {"regex": "This program cannot.{1,40}mode"}},
     "condition": "any"}            # "all", "any", or a number: at least N patterns must match

Patterns:
  text   literal bytes (UTF-8), optionally {"nocase": true} and {"wide": true} to also match UTF-16LE
  hex    bytes with ?? wildcards
  regex  Python regex over the raw bytes; compiled with a size limit and run with a time budget

Rules come from files or the API, so they are untrusted input too: pattern count and size are capped,
and regexes are rejected if they don't compile or use backreferences (the usual catastrophic-backtracking vector).
"""
import re
import time
from dataclasses import dataclass

import regex  # the re module cannot interrupt a running search; regex takes a timeout

SEVERITIES = ("info", "low", "medium", "high", "critical")
MAX_PATTERNS, MAX_PATTERN_LEN, REGEX_BUDGET_S = 32, 512, 0.25


class RuleError(ValueError):
    pass


@dataclass(frozen=True)
class Rule:
    name: str
    severity: str
    description: str
    patterns: dict[str, re.Pattern[bytes]]
    condition: str | int


try:  # the regex parser moved in Python 3.11
    import re._constants as _sre
    import re._parser as _sre_parse
except ImportError:  # pragma: no cover
    import sre_constants as _sre  # type: ignore[no-redef]
    import sre_parse as _sre_parse  # type: ignore[no-redef]

_REPEATS = {_sre.MAX_REPEAT, _sre.MIN_REPEAT} | ({_sre.POSSESSIVE_REPEAT} if hasattr(_sre, "POSSESSIVE_REPEAT") else set())


def _backtracks(items, inside_repeat: bool = False) -> bool:
    """True for the shapes that make a regex take exponential time on a crafted input: a repeat inside
    a repeat, as in (a+)+, or alternatives inside a repeat, as in (a|aa)+. Found by fuzzing."""
    for op, av in items:
        if op in _REPEATS:
            _, hi, sub = av
            repeats = hi == _sre.MAXREPEAT or hi > 1
            if inside_repeat and repeats:
                return True
            if _backtracks(sub, inside_repeat or repeats):
                return True
        elif op == _sre.BRANCH:
            if inside_repeat:
                return True
            if any(_backtracks(branch, inside_repeat) for branch in av[1]):
                return True
        elif op == _sre.SUBPATTERN:
            if _backtracks(av[-1], inside_repeat):
                return True
        elif op in (_sre.ASSERT, _sre.ASSERT_NOT):
            if _backtracks(av[1], inside_repeat):
                return True
    return False


def _encode(key: str, text: str) -> bytes:
    try:
        return text.encode()
    except UnicodeEncodeError:  # lone surrogates arrive through JSON ("\ud800"); found by fuzzing
        raise RuleError(f"pattern {key}: text is not valid Unicode") from None


def _compile_pattern(key: str, spec: dict) -> re.Pattern[bytes]:
    if not isinstance(spec, dict) or len(spec.keys() & {"text", "hex", "regex"}) != 1:
        raise RuleError(f"pattern {key}: exactly one of text, hex, regex")
    flags = re.DOTALL | (re.IGNORECASE if spec.get("nocase") else 0)
    if "text" in spec:
        text = str(spec["text"])
        if not 1 <= len(text) <= MAX_PATTERN_LEN:
            raise RuleError(f"pattern {key}: text length 1-{MAX_PATTERN_LEN}")
        alts = [re.escape(_encode(key, text))]
        if spec.get("wide"):
            alts.append(re.escape(_encode(key, text).decode().encode("utf-16-le")))
        return regex.compile(b"|".join(alts), flags)
    if "hex" in spec:
        tokens = str(spec["hex"]).split()
        if not 1 <= len(tokens) <= MAX_PATTERN_LEN:
            raise RuleError(f"pattern {key}: 1-{MAX_PATTERN_LEN} hex bytes")
        parts = []
        for t in tokens:
            if t == "??":
                parts.append(b".")
            elif re.fullmatch(r"[0-9A-Fa-f]{2}", t):
                parts.append(re.escape(bytes([int(t, 16)])))
            else:
                raise RuleError(f"pattern {key}: bad hex token {t!r}")
        return regex.compile(b"".join(parts), re.DOTALL)
    source = str(spec["regex"])
    if not 1 <= len(source) <= MAX_PATTERN_LEN:
        raise RuleError(f"pattern {key}: regex length 1-{MAX_PATTERN_LEN}")
    if re.search(r"\\[1-9]|\(\?P=", source):
        raise RuleError(f"pattern {key}: backreferences are not allowed")
    raw = _encode(key, source)
    try:
        parsed = _sre_parse.parse(raw, flags)
        compiled = regex.compile(raw, flags)
    except (re.error, regex.error, OverflowError, RecursionError) as e:
        raise RuleError(f"pattern {key}: {e}") from None
    if _backtracks(parsed.data if hasattr(parsed, "data") else parsed):
        raise RuleError(f"pattern {key}: nested repetition or alternation inside a repetition can take exponential time; rewrite it")
    return compiled


def compile_rule(raw: dict) -> Rule:
    if not isinstance(raw, dict):
        raise RuleError("a rule is a JSON object")
    name = raw.get("name")
    if not isinstance(name, str) or not re.fullmatch(r"[a-z0-9_]{2,64}", name):
        raise RuleError("name: 2-64 of a-z, 0-9, _")
    severity = raw.get("severity", "medium")
    if severity not in SEVERITIES:
        raise RuleError(f"severity must be one of {', '.join(SEVERITIES)}")
    patterns = raw.get("patterns")
    if not isinstance(patterns, dict) or not 1 <= len(patterns) <= MAX_PATTERNS:
        raise RuleError(f"patterns: 1-{MAX_PATTERNS} entries")
    compiled = {k: _compile_pattern(k, v) for k, v in patterns.items()}
    cond = raw.get("condition", "any")
    if cond not in ("any", "all") and not (isinstance(cond, int) and 1 <= cond <= len(compiled)):
        raise RuleError("condition: any, all, or a number of patterns")
    return Rule(name, severity, str(raw.get("description", ""))[:300], compiled, cond)


def evaluate_detailed(rule: Rule, data: bytes) -> tuple[list[str] | None, bool]:
    """(names of the patterns that matched if the condition holds, whether the time budget ran out).

    Every search runs under a timeout. Refusing dangerous-looking regexes at compile time is not enough:
    with plain re.search any unbounded repetition is quadratic on a long input (a+! over a million a),
    and shapes like (a)*([ab]){1,20}! cost seconds on 5 KB; the fuzzer found that one. A search that
    runs over its share of the budget is abandoned, the rule is reported as skipped, and the scan goes on.
    """
    deadline = time.monotonic() + REGEX_BUDGET_S * len(rule.patterns)
    hits, timed_out = [], False
    for key, rx in rule.patterns.items():
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            timed_out = True
            break
        try:
            if rx.search(data, timeout=remaining):
                hits.append(key)
        except TimeoutError:
            timed_out = True
            break
    need = len(rule.patterns) if rule.condition == "all" else 1 if rule.condition == "any" else int(rule.condition)
    return (hits if len(hits) >= need else None), timed_out


def evaluate(rule: Rule, data: bytes) -> list[str] | None:
    """Names of the patterns that matched if the condition holds, else None."""
    return evaluate_detailed(rule, data)[0]
