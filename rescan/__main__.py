"""Command line: python -m rescan FILE [FILE ...] prints a JSON report per file."""
import json
import sys
from pathlib import Path

from .analyze import analyze
from .api import load_builtin_rules
from .rules import compile_rule


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__, file=sys.stderr)
        return 2
    rules = [compile_rule(r) for r in load_builtin_rules()]
    for path in sys.argv[1:]:
        report = analyze(Path(path).read_bytes(), rules)
        print(json.dumps({"file": path, **report}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
