#!/usr/bin/env python3
"""
Lossless Canonical State Register & Append-Only SOURCE_DIARY
(/home/user/ops/state_register.py)
- Bloom bit-array bounded by m >= n * log2(1/delta) / ln(2) (arXiv:2608.01326)
- Append-only SHA-256 JSONL diary immune to <arena-system-message> prose compaction
- KV-Cache GC break-even calculator R* = (K * c_w) / (S * c_r) (arXiv:2611.12122)
- Fixed-key pruned-PDA / GaaD Turn Header generator
Zero external dependencies (Python 3 stdlib only).
"""
import argparse, datetime, hashlib, json, math, os, sys
from pathlib import Path

ROOT = Path(os.environ.get("ARENA_ROOT", "/home/user"))
STATE_DIR = ROOT / "ops" / "state"
DIARY_PATH = STATE_DIR / "source_diary.jsonl"
BLOOM_PATH = STATE_DIR / "register.bin"
META_PATH = STATE_DIR / "register_meta.json"
DAG_PATH = ROOT / "ops" / "dag.json"

DEFAULT_N = 500
DEFAULT_DELTA = 0.01

def utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

def bloom_params(n=DEFAULT_N, delta=DEFAULT_DELTA):
    m_bits = math.ceil((n * math.log2(1.0 / delta)) / math.log(2.0))
    m_bytes = math.ceil(m_bits / 8)
    k_hashes = max(1, round(math.log2(1.0 / delta)))
    return m_bits, m_bytes, k_hashes

def _bit_indices(key: str, m_bits: int, k_hashes: int):
    h1 = int(hashlib.sha256(key.encode("utf-8")).hexdigest()[:16], 16)
    h2 = int(hashlib.blake2b(key.encode("utf-8"), digest_size=8).hexdigest(), 16)
    return [(h1 + i * h2) % m_bits for i in range(k_hashes)]

def load_bloom():
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    m_bits, m_bytes, k_hashes = bloom_params()
    if BLOOM_PATH.exists():
        buf = bytearray(BLOOM_PATH.read_bytes())
        if len(buf) != m_bytes:
            buf = bytearray(m_bytes)
    else:
        buf = bytearray(m_bytes)
    return buf, m_bits, k_hashes

def save_bloom(buf: bytearray):
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    BLOOM_PATH.write_bytes(bytes(buf))

def load_meta() -> dict:
    if META_PATH.exists():
        return json.loads(META_PATH.read_text(encoding="utf-8"))
    return {"rev": 0, "reg_n": 0, "last_stage": "PROBE", "last_state": "S0"}

def save_meta(meta: dict):
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    META_PATH.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")

def cmd_record(args):
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    uri = args.uri.strip()
    sha = hashlib.sha256(uri.encode("utf-8")).hexdigest()[:10]
    buf, m_bits, k_hashes = load_bloom()
    for idx in _bit_indices(uri, m_bits, k_hashes):
        buf[idx // 8] |= (1 << (idx % 8))
    save_bloom(buf)

    meta = load_meta()
    meta["rev"] += 1
    meta["reg_n"] += 1
    meta["last_stage"] = args.stage
    entry_id = f"SD-{meta['reg_n']:03d}"
    entry = {
        "id": entry_id,
        "sha256": sha,
        "timestamp_utc": utc_now(),
        "stage": args.stage,
        "uri": uri,
        "fact": args.fact.strip(),
        "confidence_VIU": args.conf,
    }
    with DIARY_PATH.open("a", encoding="utf-8") as f:
        f.write(json.dumps(entry, separators=(",", ":")) + "\n")
    save_meta(meta)
    print(f"[REG_OK] {entry_id} sha={sha} conf={args.conf} uri={uri}")

def cmd_check(args):
    buf, m_bits, k_hashes = load_bloom()
    present_bloom = all(bool(buf[idx // 8] & (1 << (idx % 8))) for idx in _bit_indices(args.uri.strip(), m_bits, k_hashes))
    exact = False
    if DIARY_PATH.exists():
        for line in DIARY_PATH.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            if json.loads(line).get("uri") == args.uri.strip():
                exact = True
                break
    print(json.dumps({"uri": args.uri.strip(), "bloom_hit": present_bloom, "diary_exact": exact}))

def cmd_kv_gc(args):
    r_star_cons = (args.suffix_k * args.ratio) / max(args.stale_s, 1)
    r_star_exact = (args.suffix_k * (args.ratio - 1.0)) / max(args.stale_s, 1)
    should_gc = args.remaining_turns > r_star_cons
    print(json.dumps({
        "stale_S": args.stale_s,
        "suffix_K": args.suffix_k,
        "c_w_over_c_r": args.ratio,
        "remaining_turns": args.remaining_turns,
        "R_star_conservative": round(r_star_cons, 4),
        "R_star_exact": round(r_star_exact, 4),
        "action": "FLUSH_DIARY_AND_EVICT_STALE_PROSE" if should_gc else "KEEP_PREFIX_CACHE"
    }, indent=2))

def cmd_header(args):
    meta = load_meta()
    active_task = "T0_ENV_PROBE"
    state = args.state or "S1"
    if DAG_PATH.exists():
        dag = json.loads(DAG_PATH.read_text(encoding="utf-8"))
        tasks = dag.get("tasks", [])
        in_prog = [t["id"] for t in tasks if t["status"] == "in_progress"]
        pending = [t["id"] for t in tasks if t["status"] == "pending"]
        if in_prog:
            active_task = in_prog[0]
        elif pending:
            active_task = pending[0]
        else:
            active_task = "T7_GATEKEEPER_CLOSURE"
            state = "S6"
    stage = args.stage or meta.get("last_stage", "BUILD")
    rev = meta["rev"] + 1
    meta["rev"] = rev
    meta["last_stage"] = stage
    meta["last_state"] = state
    save_meta(meta)
    crc_src = f"{state}|{rev}|{stage}|{active_task}|{meta['reg_n']}|{DIARY_PATH.stat().st_size if DIARY_PATH.exists() else 0}"
    hdr = {
        "state": state,
        "rev": rev,
        "stage": stage,
        "task": active_task,
        "batch": args.batch,
        "reg_n": meta["reg_n"],
        "crc": hashlib.sha256(crc_src.encode("utf-8")).hexdigest()[:8],
    }
    print(json.dumps(hdr, separators=(",", ":")))

def main():
    p = argparse.ArgumentParser(description="Arena Lossless State Register & SOURCE_DIARY")
    sub = p.add_subparsers(dest="cmd", required=True)
    rp = sub.add_parser("record")
    rp.add_argument("--stage", required=True, choices=["PROBE", "LOCK", "ARCH", "BUILD", "TEST", "AUDIT", "DONE"])
    rp.add_argument("--uri", required=True)
    rp.add_argument("--fact", required=True)
    rp.add_argument("--conf", required=True, choices=["V", "I", "U"])
    rp.set_defaults(func=cmd_record)

    cp = sub.add_parser("check")
    cp.add_argument("uri")
    cp.set_defaults(func=cmd_check)

    gp = sub.add_parser("kv-gc")
    gp.add_argument("--stale-s", type=int, required=True)
    gp.add_argument("--suffix-k", type=int, required=True)
    gp.add_argument("--remaining-turns", type=float, required=True)
    gp.add_argument("--ratio", type=float, default=12.5)
    gp.set_defaults(func=cmd_kv_gc)

    hp = sub.add_parser("header")
    hp.add_argument("--state", default="")
    hp.add_argument("--stage", default="")
    hp.add_argument("--batch", type=int, default=4)
    hp.set_defaults(func=cmd_header)

    args = p.parse_args()
    args.func(args)

if __name__ == "__main__":
    main()
