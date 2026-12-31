#!/usr/bin/env python3
"""
Deterministic Task DAG Enforcer (/home/user/ops/dag_cli.py)
Blocks out-of-order execution and forces objective verification evidence per node.
Zero external dependencies (Python 3 stdlib only).
"""
import argparse, datetime, hashlib, json, os, sys
from pathlib import Path

ROOT = Path(os.environ.get("ARENA_ROOT", "/home/user"))
DAG_PATH = ROOT / "ops" / "dag.json"

def utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

def load_dag() -> dict:
    if not DAG_PATH.exists():
        sys.exit(f"[DAG_ERR] Missing {DAG_PATH}")
    return json.loads(DAG_PATH.read_text(encoding="utf-8"))

def save_dag(dag: dict) -> None:
    DAG_PATH.write_text(json.dumps(dag, indent=2) + "\n", encoding="utf-8")

def find_task(dag: dict, tid: str) -> dict:
    for t in dag.get("tasks", []):
        if t["id"] == tid:
            return t
    sys.exit(f"[DAG_ERR] Unknown task id: {tid}")

def unmet_blockers(dag: dict, task: dict) -> list:
    by_id = {t["id"]: t for t in dag.get("tasks", [])}
    return [b for b in task.get("blockedBy", []) if by_id.get(b, {}).get("status") != "verified"]

def cmd_status(_args):
    dag = load_dag()
    tasks = dag.get("tasks", [])
    done = sum(1 for t in tasks if t["status"] == "verified")
    print(f"[DAG] Project: {dag.get('project_name')} | Progress: {done}/{len(tasks)} verified")
    for t in tasks:
        blockers = unmet_blockers(dag, t)
        b_str = f" (blockedBy: {','.join(blockers)})" if blockers and t["status"] != "verified" else ""
        print(f"  - [{t['status']:11s}] {t['id']}: {t['title']}{b_str}")

def cmd_next(_args):
    dag = load_dag()
    for t in dag.get("tasks", []):
        if t["status"] in ("pending", "in_progress") and not unmet_blockers(dag, t):
            print(json.dumps(t, indent=2))
            return
    print("[DAG] All tasks verified (or deadlocked).")

def cmd_start(args):
    dag = load_dag()
    t = find_task(dag, args.task_id)
    blockers = unmet_blockers(dag, t)
    if blockers:
        sys.exit(f"[DAG_BLOCK] Cannot start {t['id']}; unmet blockers: {blockers}")
    t["status"] = "in_progress"
    t["updated_utc"] = utc_now()
    save_dag(dag)
    print(f"[DAG_OK] Started {t['id']} at {t['updated_utc']}")

def cmd_verify(args):
    dag = load_dag()
    t = find_task(dag, args.task_id)
    blockers = unmet_blockers(dag, t)
    if blockers:
        sys.exit(f"[DAG_BLOCK] Cannot verify {t['id']}; unmet blockers: {blockers}")
    ev = (args.evidence or "").strip()
    if len(ev) < 12:
        sys.exit("[DAG_BLOCK] --evidence must be a concrete command/result summary (>=12 chars).")
    t["status"] = "verified"
    t["evidence"] = ev
    t["evidence_sha256"] = hashlib.sha256(ev.encode("utf-8")).hexdigest()[:12]
    t["updated_utc"] = utc_now()
    save_dag(dag)
    print(f"[DAG_OK] Verified {t['id']} (sha={t['evidence_sha256']})")

def cmd_add(args):
    dag = load_dag()
    if any(t["id"] == args.task_id for t in dag["tasks"]):
        sys.exit(f"[DAG_ERR] Task {args.task_id} already exists.")
    blockers = [b.strip() for b in args.blocked_by.split(",") if b.strip()] if args.blocked_by else []
    known = {t["id"] for t in dag["tasks"]}
    unknown = [b for b in blockers if b not in known]
    if unknown:
        sys.exit(f"[DAG_ERR] Unknown blocker IDs: {unknown}")
    dag["tasks"].append({
        "id": args.task_id,
        "title": args.title,
        "status": "pending",
        "blockedBy": blockers,
        "exit_criteria": args.criteria or "Objective command exit 0",
        "evidence": "",
        "updated_utc": utc_now()
    })
    save_dag(dag)
    print(f"[DAG_OK] Added task {args.task_id}")

def cmd_set_project(args):
    dag = load_dag()
    dag["project_name"] = args.name
    save_dag(dag)
    print(f"[DAG_OK] Project name set to {args.name}")

def main():
    p = argparse.ArgumentParser(description="Arena Agent Mode DAG Controller")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status").set_defaults(func=cmd_status)
    sub.add_parser("next").set_defaults(func=cmd_next)
    sp = sub.add_parser("start")
    sp.add_argument("task_id")
    sp.set_defaults(func=cmd_start)
    vp = sub.add_parser("verify")
    vp.add_argument("task_id")
    vp.add_argument("--evidence", required=True)
    vp.set_defaults(func=cmd_verify)
    ap = sub.add_parser("add")
    ap.add_argument("task_id")
    ap.add_argument("--title", required=True)
    ap.add_argument("--blocked-by", default="")
    ap.add_argument("--criteria", default="")
    ap.set_defaults(func=cmd_add)
    np = sub.add_parser("set-project")
    np.add_argument("name")
    np.set_defaults(func=cmd_set_project)
    args = p.parse_args()
    args.func(args)

if __name__ == "__main__":
    main()
