#!/usr/bin/env python3
"""
ARENA AGENT MODE — PLATINUM PRODUCTION GATEKEEPER (/home/user/ops/gatekeeper.py)
Enforces 8 non-negotiable production invariants before allowing task completion:
  1. Arena Snapshot Hygiene (<110 MB, <9,000 persisted files, zero state in excluded dotdirs)
  2. Secret / Credential Leak Prevention
  3. Late-2026 stack.lock.json Verification & Manifest Alignment
  4. Anti-Legacy / Anti-2022-Toy Scanner (CRA, Tailwind v3 relics, deprecated LLM SDKs, single-file inline HTML dumps)
  5. Deep Python AST + Multi-Language Regex Anti-Stub Scanner (zero pass/.../TODO/mockData/empty handlers)
  6. Topological Task DAG Closure (100% verified with SHA-256 evidence)
  7. Lossless SOURCE_DIARY Provenance Check
  8. Real Build / Typecheck / Lint / Test / Live HTTP Smoke Verification
Zero external dependencies (Python 3 stdlib only).
"""
import ast, json, os, re, subprocess, sys
from pathlib import Path

ROOT = Path(os.environ.get("ARENA_ROOT", "/home/user"))
OPS = ROOT / "ops"

# Exact Arena.ai snapshot exclusion list from Arena.AI Agent System Prompt
ARENA_EXCLUDED_DIRS = {
    ".arena", ".cache", ".mypy_cache", ".next", ".nox", ".npm", ".nuxt",
    ".output", ".parcel-cache", ".pytest_cache", ".ruff_cache", ".svelte-kit",
    ".tox", ".turbo", ".venv", ".vite", "__pycache__", "build", "coverage",
    "dist", "node_modules", "out", "target", ".git"
}
CODE_EXTS = {".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py", ".go", ".rs", ".sql", ".css", ".scss"}
TEST_MARKERS = ("test_", "_test.", ".test.", ".spec.", "/tests/", "/__tests__/", "/e2e/")

STUB_REGEXES = [
    (re.compile(r"\b(TODO|FIXME|XXX|HACK|PLACEHOLDER)\b"), "stub marker"),
    (re.compile(r"\bNotImplementedError\b"), "NotImplementedError"),
    (re.compile(r"throw\s+new\s+Error\s*\(\s*['\"].*not\s+implemented", re.IGNORECASE), "JS not-implemented error"),
    (re.compile(r"lorem\s+ipsum", re.IGNORECASE), "lorem ipsum filler"),
    (re.compile(r"\b(mockData|dummyData|fakeResponse|stubData|SAMPLE_MOCK)\b"), "hardcoded mock data"),
    (re.compile(r"(//|#)\s*\.\.\.\s*(rest|remaining|implement|add\s+more|existing)", re.IGNORECASE), "truncated code ellipsis"),
    (re.compile(r"onClick\s*=\s*\{\s*\(\s*\)\s*=>\s*\{\s*\}\s*\}"), "empty React onClick handler"),
    (re.compile(r"onSubmit\s*=\s*\{\s*\(\s*\)\s*=>\s*\{\s*\}\s*\}"), "empty React onSubmit handler"),
]

LEGACY_REGEXES = [
    ("react_scripts_cra", re.compile(r'"react-scripts"\s*:'), "Deprecated Create React App (react-scripts)"),
    ("react18_render", re.compile(r"\bReactDOM\.render\s*\("), "Legacy ReactDOM.render (pre-React 18/19)"),
    ("openai_v0_chat", re.compile(r"\bopenai\.ChatCompletion\.create\b"), "Deprecated OpenAI v0 SDK syntax"),
    ("openai_legacy_models", re.compile(r"\b(text-davinci-003|gpt-3\.5-turbo|claude-2\.1|claude-3-opus-20240229)\b"), "Deprecated pre-2026 model ID"),
    ("langchain_v0_chain", re.compile(r"\bfrom\s+langchain\.chains\s+import\s+LLMChain\b"), "Deprecated LangChain v0 LLMChain"),
    ("pydantic_v1_dict", re.compile(r"\.(parse_obj|from_orm)\s*\("), "Deprecated Pydantic v1 API"),
    ("unpinned_latest", re.compile(r'":\s*"(\*|latest)"'), "Unpinned wildcard/latest dependency"),
]

SECRET_REGEXES = [
    (re.compile(r"\bsk-[A-Za-z0-9]{24,}\b"), "OpenAI-style API key"),
    (re.compile(r"\bsk-ant-[A-Za-z0-9_-]{24,}\b"), "Anthropic API key"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AWS Access Key ID"),
    (re.compile(r"\bghp_[A-Za-z0-9]{30,}\b"), "GitHub Personal Access Token"),
    (re.compile(r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----"), "Private key material"),
]

FAILURES = []

def record_fail(section: str, msg: str):
    FAILURES.append(f"[{section}] {msg}")

def iter_project_files(include_ops=False):
    for p in ROOT.rglob("*"):
        if not p.is_file():
            continue
        rel = p.relative_to(ROOT)
        parts = set(rel.parts)
        if parts & ARENA_EXCLUDED_DIRS:
            continue
        if not include_ops and rel.parts and rel.parts[0] == "ops":
            continue
        yield p, rel

def is_test_file(rel: Path) -> bool:
    s = "/" + rel.as_posix().lower()
    return any(m in s for m in TEST_MARKERS)

def check_1_snapshot_hygiene():
    total_bytes, total_files = 0, 0
    for p, _ in iter_project_files(include_ops=True):
        total_files += 1
        total_bytes += p.stat().st_size
    mb = total_bytes / (1024 * 1024)
    if mb > 110.0 or total_files > 9000:
        record_fail("SNAPSHOT", f"Approaching Arena 128MB/10k-file cap: {mb:.2f} MB, {total_files} files.")
    else:
        print(f"[OK 1/8] Snapshot footprint safe: {mb:.2f} MB across {total_files} persisted files.")

def check_2_secrets():
    leaks = []
    for p, rel in iter_project_files(include_ops=False):
        if p.name in (".env", ".netrc", ".git-credentials") and not p.name.endswith(".example"):
            leaks.append(f"{rel}: live credential file present in workspace")
            continue
        if p.stat().st_size > 2_000_000:
            continue
        text = p.read_text(encoding="utf-8", errors="ignore")
        for pat, label in SECRET_REGEXES:
            if pat.search(text):
                leaks.append(f"{rel}: matched {label}")
    if leaks:
        record_fail("SECRETS", "; ".join(leaks[:10]))
    else:
        print("[OK 2/8] Secret & credential hygiene clean.")

def check_3_stack_lock():
    lock_path = OPS / "stack.lock.json"
    if not lock_path.exists():
        record_fail("STACK_LOCK", f"Missing {lock_path}")
        return set()
    data = json.loads(lock_path.read_text(encoding="utf-8"))
    if data.get("status") != "LOCKED":
        record_fail("STACK_LOCK", "ops/stack.lock.json status is not LOCKED.")
    vdate = str(data.get("verified_date_utc", ""))
    if not re.match(r"^(2026-(10|11|12)|2027-\d{2})-\d{2}$", vdate):
        record_fail("STACK_LOCK", f"verified_date_utc='{vdate}' must be late-2026 or 2027 (YYYY-MM-DD).")
    pkgs = data.get("packages", {})
    if not isinstance(pkgs, dict) or len(pkgs) < 2:
        record_fail("STACK_LOCK", "stack.lock.json must pin >=2 verified core packages with version + source_uri.")
    else:
        for name, info in pkgs.items():
            if not isinstance(info, dict) or not info.get("version") or not info.get("source_uri"):
                record_fail("STACK_LOCK", f"Package '{name}' missing version or source_uri.")
    if not any(f.startswith("[STACK_LOCK]") for f in FAILURES):
        print(f"[OK 3/8] stack.lock.json LOCKED on {vdate} with {len(pkgs)} verified packages.")
    return set(data.get("whitelisted_legacy_exceptions", []))

def check_4_anti_legacy_and_anti_toy(whitelist: set):
    hits = []
    source_count = 0
    for p, rel in iter_project_files(include_ops=False):
        if p.suffix in CODE_EXTS:
            source_count += 1
        # Detect single-file inline HTML toy masquerading as a full app
        if p.suffix == ".html" and not is_test_file(rel):
            text = p.read_text(encoding="utf-8", errors="ignore")
            lines = text.splitlines()
            if len(lines) > 250 and "<script>" in text and "<style>" in text and "inline_html_app" not in whitelist:
                hits.append(f"{rel}: {len(lines)}-line single-file inline HTML/CSS/JS toy detected")
        if p.suffix in CODE_EXTS or p.name in ("package.json", "pyproject.toml", "requirements.txt"):
            text = p.read_text(encoding="utf-8", errors="ignore")
            for rule_id, pat, desc in LEGACY_REGEXES:
                if rule_id in whitelist:
                    continue
                if pat.search(text):
                    hits.append(f"{rel}: {desc} ({rule_id})")
    if source_count < 2:
        record_fail("ANTI_TOY", f"Only {source_count} source files found outside ops/. A production codebase requires modular files.")
    if hits:
        record_fail("ANTI_LEGACY", " | ".join(hits[:15]))
    elif source_count >= 2:
        print(f"[OK 4/8] Anti-legacy & anti-toy scan clean across {source_count} source files.")

def _ast_python_stub_check(p: Path, rel: Path) -> list:
    issues = []
    try:
        tree = ast.parse(p.read_text(encoding="utf-8", errors="ignore"), filename=str(rel))
    except SyntaxError as e:
        return [f"{rel}:{e.lineno}: Python SyntaxError: {e.msg}"]
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            body = node.body
            # Strip docstring if present
            if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant) and isinstance(body[0].value.value, str):
                body = body[1:]
            if not body:
                issues.append(f"{rel}:{node.lineno}: empty function '{node.name}'")
            elif len(body) == 1:
                stmt = body[0]
                if isinstance(stmt, ast.Pass):
                    issues.append(f"{rel}:{node.lineno}: pass-only stub function '{node.name}'")
                elif isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and stmt.value.value is Ellipsis:
                    issues.append(f"{rel}:{node.lineno}: ellipsis-only stub function '{node.name}'")
    return issues

def check_5_anti_stubs():
    hits = []
    scanned = 0
    for p, rel in iter_project_files(include_ops=False):
        if p.suffix not in CODE_EXTS or is_test_file(rel):
            continue
        scanned += 1
        if p.suffix == ".py":
            hits.extend(_ast_python_stub_check(p, rel))
        text = p.read_text(encoding="utf-8", errors="ignore")
        for idx, line in enumerate(text.splitlines(), 1):
            for pat, label in STUB_REGEXES:
                if pat.search(line):
                    hits.append(f"{rel}:{idx}: {label} -> {line.strip()[:80]}")
    if hits:
        record_fail("ANTI_STUB", " | ".join(hits[:15]))
    else:
        print(f"[OK 5/8] AST + Regex anti-stub scan clean across {scanned} non-test source files.")

def check_6_dag_closure():
    dag_path = OPS / "dag.json"
    if not dag_path.exists():
        record_fail("DAG", f"Missing {dag_path}")
        return
    dag = json.loads(dag_path.read_text(encoding="utf-8"))
    tasks = dag.get("tasks", [])
    if not tasks:
        record_fail("DAG", "dag.json has zero tasks.")
        return
    # Allow T7_GATEKEEPER_CLOSURE itself to be in_progress during gatekeeper execution; all T0..T6 MUST be verified
    open_tasks = []
    missing_ev = []
    for t in tasks:
        if t["id"] == "T7_GATEKEEPER_CLOSURE":
            continue
        if t.get("status") != "verified":
            open_tasks.append(f"{t['id']}({t.get('status')})")
        elif len(str(t.get("evidence", "")).strip()) < 12:
            missing_ev.append(t["id"])
    if open_tasks:
        record_fail("DAG", f"Unverified tasks: {', '.join(open_tasks)}")
    if missing_ev:
        record_fail("DAG", f"Tasks verified without evidence: {', '.join(missing_ev)}")
    if not open_tasks and not missing_ev:
        print(f"[OK 6/8] DAG pre-closure verified ({len(tasks)-1}/{len(tasks)-1} build/test tasks verified with evidence).")

def check_7_source_diary():
    diary = OPS / "state" / "source_diary.jsonl"
    if not diary.exists():
        record_fail("DIARY", f"Missing {diary} (record verified stack/doc lookups via state_register.py).")
        return
    lines = [l for l in diary.read_text(encoding="utf-8").splitlines() if l.strip()]
    if len(lines) < 2:
        record_fail("DIARY", f"Only {len(lines)} SOURCE_DIARY entries found; require >=2 primary verified records.")
        return
    for i, line in enumerate(lines, 1):
        try:
            obj = json.loads(line)
            for req in ("id", "sha256", "uri", "confidence_VIU"):
                if req not in obj:
                    record_fail("DIARY", f"Line {i} missing key '{req}'")
                    return
        except json.JSONDecodeError as e:
            record_fail("DIARY", f"Corrupt JSONL on line {i}: {e}")
            return
    print(f"[OK 7/8] SOURCE_DIARY valid ({len(lines)} SHA-256 hashed provenance entries).")

def check_8_verify_cmds():
    cfg_path = OPS / "verify_cmds.json"
    if not cfg_path.exists():
        record_fail("VERIFY_CMDS", f"Missing {cfg_path}")
        return
    cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    if not cfg.get("configured", False):
        record_fail("VERIFY_CMDS", "ops/verify_cmds.json configured=false; populate real build/lint/test/smoke commands.")
        return
    cmds = cfg.get("commands", [])
    if not cmds:
        record_fail("VERIFY_CMDS", "ops/verify_cmds.json has zero commands.")
        return
    timeout = int(cfg.get("timeout_seconds_per_cmd", 180))
    for cmd in cmds:
        print(f"  [RUN] {cmd}")
        try:
            res = subprocess.run(cmd, shell=True, cwd=ROOT, timeout=timeout)
        except subprocess.TimeoutExpired:
            record_fail("VERIFY_CMDS", f"Command timed out ({timeout}s): {cmd}")
            return
        if res.returncode != 0:
            record_fail("VERIFY_CMDS", f"Command exited {res.returncode}: {cmd}")
            return
    print(f"[OK 8/8] All {len(cmds)} verification commands exited 0.")

def main():
    print(f"=== ARENA PLATINUM GATEKEEPER ({ROOT}) ===")
    check_1_snapshot_hygiene()
    check_2_secrets()
    wl = check_3_stack_lock()
    check_4_anti_legacy_and_anti_toy(wl)
    check_5_anti_stubs()
    check_6_dag_closure()
    check_7_source_diary()
    check_8_verify_cmds()
    if FAILURES:
        print("\n[GATE_FAIL] Production readiness blocked. Resolve EVERY violation below:", file=sys.stderr)
        for f in FAILURES:
            print(f"  * {f}", file=sys.stderr)
        sys.exit(1)
    print("\n[GATE_PASS] All 8 platinum production invariants verified cleanly. Safe to close T7_GATEKEEPER_CLOSURE.")

if __name__ == "__main__":
    main()
