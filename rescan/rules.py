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


def _compile_pattern(key: str, spec: dict) -> re.Pattern[bytes]:
    if not isinstance(spec, dict) or len(spec.keys() & {"text", "hex", "regex"}) != 1:
        raise RuleError(f"pattern {key}: exactly one of text, hex, regex")
    flags = re.DOTALL | (re.IGNORECASE if spec.get("nocase") else 0)
    if "text" in spec:
        text = str(spec["text"])
        if not 1 <= len(text) <= MAX_PATTERN_LEN:
            raise RuleError(f"pattern {key}: text length 1-{MAX_PATTERN_LEN}")
        alts = [re.escape(text.encode())]
        if spec.get("wide"):
            alts.append(re.escape(text.encode("utf-16-le")))
        return re.compile(b"|".join(alts), flags)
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
        return re.compile(b"".join(parts), re.DOTALL)
    source = str(spec["regex"])
    if not 1 <= len(source) <= MAX_PATTERN_LEN:
        raise RuleError(f"pattern {key}: regex length 1-{MAX_PATTERN_LEN}")
    if re.search(r"\\[1-9]|\(\?P=", source):
        raise RuleError(f"pattern {key}: backreferences are not allowed")
    try:
        return re.compile(source.encode(), flags)
    except re.error as e:
        raise RuleError(f"pattern {key}: {e}") from None


def compile_rule(raw: dict) -> Rule:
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


def evaluate(rule: Rule, data: bytes) -> list[str] | None:
    """Names of the patterns that matched if the condition holds, else None."""
    deadline = time.monotonic() + REGEX_BUDGET_S * len(rule.patterns)
    hits = []
    for key, rx in rule.patterns.items():
        if time.monotonic() > deadline:
            break
        if rx.search(data):
            hits.append(key)
    need = len(rule.patterns) if rule.condition == "all" else 1 if rule.condition == "any" else int(rule.condition)
    return hits if len(hits) >= need else None
