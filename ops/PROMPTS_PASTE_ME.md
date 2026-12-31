# Exact Copy-Paste Execution Directives for Arena.ai Agent Mode

## A. Turn 1 Launch Directive — Path A (GitHub Connector Attached)
Replace `<YOUR_PROJECT_SPEC_HERE>` with your actual project requirements and paste verbatim:

```text
Execute unattended under /home/user/ops/CONTROL_SPEC.md. Do NOT call ask_user unless an action is genuinely irreversible and destructive.

PROJECT REQUIREMENT:
<YOUR_PROJECT_SPEC_HERE>

MANDATORY STEP-ZERO SEQUENCE (EXECUTE IMMEDIATELY IN THIS TURN):
1. Read /home/user/ops/CONTROL_SPEC.md and /home/user/ops/dag.json.
2. Run `bash /home/user/ops/bootstrap.sh` and `python3 /home/user/ops/dag_cli.py set-project "<PROJECT_SLUG>"`. Verify T0_ENV_PROBE via `dag_cli.py verify`.
3. Batch 4-8 parallel `web_search` / `fetch_page` + `bash` registry queries (`npm view` / `pip index versions`) to verify the exact late-December-2026 stable versions and APIs for the target stack. Record every verified source via `python3 /home/user/ops/state_register.py record ...`, lock `/home/user/ops/stack.lock.json` (`"status":"LOCKED"`), configure `/home/user/ops/verify_cmds.json` (`"configured":true`), and verify T1_STACK_LOCK.
4. Immediately proceed into T2_ARCH_CONTRACT and T3_CORE_BACKEND without pausing for confirmation.
5. Zero single-file HTML toys, zero 2022/2025 deprecated APIs, zero stubs/TODOs/mocks. Do NOT conclude until `python3 /home/user/ops/gatekeeper.py` exits 0 and prints `[GATE_PASS]`.
```

## B. Turn 1 Launch Directive — Path B (Direct `+` Chat File Upload)
Upload all 10 files from `path_b_direct_upload/` via the `+` button, replace `<YOUR_PROJECT_SPEC_HERE>`, and paste verbatim:

```text
Unpack and execute unattended under the uploaded Platinum Ops Harness. Do NOT call ask_user unless an action is genuinely irreversible and destructive.

PROJECT REQUIREMENT:
<YOUR_PROJECT_SPEC_HERE>

MANDATORY STEP-ZERO SEQUENCE (EXECUTE IMMEDIATELY IN THIS TURN):
1. Run `bash unpack_ops_sh.txt` (or `bash uploads/unpack_ops_sh.txt` depending on upload path) to install `/home/user/ops/` and run `bootstrap.sh`.
2. Read `/home/user/ops/CONTROL_SPEC.md` and `/home/user/ops/dag.json`, set project slug, and verify `T0_ENV_PROBE` via `python3 /home/user/ops/dag_cli.py verify`.
3. Batch 4-8 parallel `web_search` / `fetch_page` + `bash` registry queries to pin exact late-December-2026 package versions into `/home/user/ops/stack.lock.json` (`"status":"LOCKED"`), log provenance with `state_register.py record`, configure `/home/user/ops/verify_cmds.json` (`"configured":true`), and verify `T1_STACK_LOCK`.
4. Immediately continue through `T2_ARCH_CONTRACT` -> `T7_GATEKEEPER_CLOSURE` with zero stubs, zero legacy 2022/2025 APIs, and zero single-file HTML toys.
5. Do NOT conclude until `python3 /home/user/ops/gatekeeper.py` exits 0 and prints `[GATE_PASS]`.
```

## C. Turn 2+ "Keep Working" Continuation Directive
When Arena stops between turns while tasks remain unverified, click **"Keep working"** and paste:

```text
Run `bash /home/user/ops/bootstrap.sh` to restore any wiped dependencies, read `/home/user/ops/dag.json` and `/home/user/ops/state/source_diary.jsonl` (do NOT trust prose compaction summaries), complete all remaining unverified DAG tasks in full with zero stubs/mocks, run live smoke tests via `ops/browser_probe.py`, and execute `python3 /home/user/ops/gatekeeper.py`. Do not conclude until it exits 0 and prints `[GATE_PASS]`.
```

## D. Blind-Router Rejection Checklist (Kill & Re-Roll Session Immediately If Any Occur on Turn 1)
1. Routed model calls `ask_user` to ask basic clarification questions instead of running `bootstrap.sh`.
2. Routed model skips `web_search`/registry checks and guesses old versions (React 18, Tailwind v3, Pydantic v1, `openai.ChatCompletion`).
3. Routed model creates a single `index.html` inline demo instead of a modular repository.
4. Routed model ignores `/home/user/ops/dag_cli.py` and prints a prose checklist instead.
5. Routed model claims "done" without executing `python3 /home/user/ops/gatekeeper.py`.
