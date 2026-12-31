#!/usr/bin/env python3
"""Real PowerShell-grammar parse check via tree-sitter-powershell.

Parses the built deliverable and every src/ps/*.ps1 module. Exit 1 if any
ERROR/missing node is found. If the tree-sitter bindings are unavailable
(clean sandbox without /tmp/tslibs on PYTHONPATH), prints SKIP and exits 0 —
the static contract tests in tests/test_reach13.py still enforce balance,
ASCII, and PS7-syntax bans in that case. Grammar parse validates syntax,
not execution on Windows (no pwsh exists in the sandbox; Audit-first runbook
covers first-run safety on the real PC).
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def collect_errors(node, src, out):
    if node.type == "ERROR" or node.is_missing:
        line = node.start_point[0] + 1
        snippet = src[node.start_byte:node.end_byte].decode("utf-8", errors="ignore")[:60]
        out.append("line %d: %r" % (line, snippet))
    for child in node.children:
        collect_errors(child, src, out)


def main():
    try:
        import tree_sitter_powershell as tsp
        from tree_sitter import Language, Parser
    except ImportError:
        print("PARSE_SKIP tree-sitter bindings unavailable (pip install tree-sitter tree-sitter-powershell to enable)")
        return 0
    parser = Parser(Language(tsp.language()))
    targets = [ROOT / "NetForge-Reach13.ps1"] + sorted((ROOT / "src" / "ps").glob("*.ps1"))
    total_errors = 0
    for path in targets:
        src = path.read_bytes()
        tree = parser.parse(src)
        errs = []
        collect_errors(tree.root_node, src, errs)
        total_errors += len(errs)
        print("%s: %d error node(s), has_error=%s" % (path.name, len(errs), tree.root_node.has_error))
        for e in errs[:10]:
            print("  " + e)
    if total_errors:
        print("PARSE_FAIL %d error node(s) across %d files" % (total_errors, len(targets)))
        return 1
    print("PARSE_OK %d PowerShell files, 0 error nodes (tree-sitter-powershell grammar)" % len(targets))
    return 0


if __name__ == "__main__":
    sys.exit(main())
