"""Baseline benchmark for SentinelPay's LLM path on a local GPU.

Runs the sanitizer prompt (and the risk prompt, if that model is installed)
against Ollama for N synthetic transactions and reports latency, throughput,
token speed, JSON parse success and GPU memory.

Usage:
    python benchmarks/bench_llm.py --n 50
    python benchmarks/bench_llm.py --n 50 --concurrency 4   # needs OLLAMA_NUM_PARALLEL>=4
    python benchmarks/bench_llm.py --n 50 --structured      # schema-constrained, compact output
    python benchmarks/bench_llm.py --n 50 --hybrid          # regex masks, LLM returns violations only
"""
import argparse
import json
import os
import platform
import statistics
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import ollama  # noqa: E402
from utils.ollama_client import OllamaClient  # noqa: E402
from data.generate_synthetic_data import generate_transactions  # noqa: E402


def gpu_info():
    try:
        out = subprocess.run(
            ["nvidia-smi", "--query-gpu=name,memory.used,memory.total,driver_version",
             "--format=csv,noheader,nounits"],
            capture_output=True, text=True, timeout=10).stdout.strip()
        name, used, total, driver = [x.strip() for x in out.splitlines()[0].split(",")]
        return {"gpu": name, "vram_used_mib": int(used), "vram_total_mib": int(total), "driver": driver}
    except Exception as e:  # no NVIDIA GPU or nvidia-smi missing
        return {"gpu": None, "error": str(e)}


def installed_models():
    try:
        resp = ollama.list()
        models = resp.get("models", []) if isinstance(resp, dict) else resp.models
        names = set()
        for m in models:
            if isinstance(m, dict):
                n = m.get("model") or m.get("name") or ""
            else:
                n = getattr(m, "model", None) or getattr(m, "name", None) or ""
            names.add(n)
            names.add(n.split(":")[0])
        return names
    except Exception:
        return set()


# Compact output schema: only what the pipeline actually uses downstream.
SANITIZE_SCHEMA = {
    "type": "object",
    "properties": {
        "sanitized_log": {"type": "string"},
        "violations": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "violation_type": {"type": "string"},
                    "confidence_score": {"type": "number"},
                },
                "required": ["violation_type", "confidence_score"],
            },
        },
    },
    "required": ["sanitized_log", "violations"],
}

# Hybrid mode: the regex sanitizer does the masking, so the LLM only reports violations.
VIOLATIONS_SCHEMA = {
    "type": "object",
    "properties": {
        "violations": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "violation_type": {"type": "string"},
                    "confidence_score": {"type": "number"},
                },
                "required": ["violation_type", "confidence_score"],
            },
        },
    },
    "required": ["violations"],
}

HYBRID_SYSTEM_PROMPT = (
    "You are a PCI-DSS compliance checker. List the PCI-DSS violations in the transaction log as JSON: "
    "{\"violations\": [{\"violation_type\": ..., \"confidence_score\": 0-1}]}. "
    "Use short types such as 'Full PAN stored' or 'CVV in log'. Return an empty list if there are none. "
    "Do not repeat the log."
)

STRUCTURED_SYSTEM_PROMPT = (
    "You are a PCI-DSS compliance checker. Given a transaction log, return JSON with "
    "'sanitized_log' (PAN masked to first 6 and last 4 digits, CVV removed, cardholder name "
    "partially masked) and 'violations' (each with 'violation_type' such as 'Full PAN stored' "
    "or 'CVV in log', and 'confidence_score' 0-1). No other fields, no explanation."
)


def one_call(model, messages, fmt=None):
    t0 = time.perf_counter()
    kwargs = {"format": fmt} if fmt else {}
    r = ollama.chat(model=model, messages=messages, options={"temperature": 0.0}, **kwargs)
    wall = time.perf_counter() - t0
    get = (lambda k: r.get(k)) if isinstance(r, dict) else (lambda k: getattr(r, k, None))
    msg = get("message")
    content = msg["content"] if isinstance(msg, dict) else msg.content
    ns = 1e9
    return {
        "wall_s": wall,
        "prompt_tokens": get("prompt_eval_count") or 0,
        "output_tokens": get("eval_count") or 0,
        "ttft_s": ((get("load_duration") or 0) + (get("prompt_eval_duration") or 0)) / ns,
        "decode_tok_s": (get("eval_count") or 0) / max((get("eval_duration") or 1) / ns, 1e-9),
        "content": content,
    }


def parses_as_json(text):
    start, end = text.find("{"), text.rfind("}") + 1
    if start == -1 or end == 0:
        return False
    try:
        json.loads(text[start:end])
        return True
    except json.JSONDecodeError:
        return False


def cvv_quality(rows, truths):
    """Precision/recall of 'CVV in log' detection against the synthetic ground truth."""
    tp = fp = fn = 0
    for r, has_cvv in zip(rows, truths):
        flagged = False
        try:
            text = r["content"]
            data = json.loads(text[text.find("{"):text.rfind("}") + 1])
            flagged = any("cvv" in str(v.get("violation_type", "")).lower()
                          for v in data.get("violations", []) if isinstance(v, dict))
        except Exception:
            pass
        tp += flagged and has_cvv
        fp += flagged and not has_cvv
        fn += (not flagged) and has_cvv
    return {"cvv_precision": round(tp / (tp + fp), 3) if tp + fp else None,
            "cvv_recall": round(tp / (tp + fn), 3) if tp + fn else None,
            "cvv_records": sum(truths)}


def summarise(name, rows, wall_total):
    lat = sorted(r["wall_s"] for r in rows)
    pct = lambda p: lat[min(len(lat) - 1, int(p * len(lat)))]
    return {
        "stage": name,
        "records": len(rows),
        "total_s": round(wall_total, 2),
        "records_per_s": round(len(rows) / wall_total, 3),
        "latency_p50_s": round(pct(0.50), 3),
        "latency_p95_s": round(pct(0.95), 3),
        "ttft_p50_s": round(statistics.median(r["ttft_s"] for r in rows), 3),
        "decode_tok_s_mean": round(statistics.mean(r["decode_tok_s"] for r in rows), 1),
        "output_tokens_mean": round(statistics.mean(r["output_tokens"] for r in rows), 1),
        "json_ok_rate": round(sum(parses_as_json(r["content"]) for r in rows) / len(rows), 3),
    }


def run_stage(name, model, make_messages, items, concurrency, fmt=None):
    # warm-up so model load time isn't counted in every record
    one_call(model, make_messages(items[0]), fmt)
    t0 = time.perf_counter()
    if concurrency == 1:
        rows = [one_call(model, make_messages(x), fmt) for x in items]
    else:
        with ThreadPoolExecutor(concurrency) as pool:
            rows = list(pool.map(lambda x: one_call(model, make_messages(x), fmt), items))
    res = summarise(name, rows, time.perf_counter() - t0)
    res["model"] = model
    res["_rows"] = rows
    return res


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=50)
    ap.add_argument("--concurrency", type=int, default=1)
    ap.add_argument("--structured", action="store_true",
                    help="schema-constrained JSON output with a compact prompt")
    ap.add_argument("--hybrid", action="store_true",
                    help="regex sanitizer masks; LLM returns violations only")
    ap.add_argument("--out", default=None)
    args = ap.parse_args()

    client = OllamaClient()
    import random
    from faker import Faker
    random.seed(0)
    Faker.seed(0)
    raw = generate_transactions(args.n)
    txs = [json.dumps(t) for t in raw]
    truths = [("cvv" in t) for t in raw]
    have = installed_models()
    if args.out is None:
        mode = "hybrid" if args.hybrid else ("structured" if args.structured else "baseline")
        tag = mode + f"_c{args.concurrency}"
        args.out = f"benchmarks/results_llm_{tag}.json"
    results = {"config": {"n": args.n, "concurrency": args.concurrency, "structured": args.structured, "hybrid": args.hybrid,
                          "python": platform.python_version(), "os": platform.platform()},
               "gpu_before": gpu_info(), "stages": []}

    if args.hybrid:
        sys_prompt, user_prefix = HYBRID_SYSTEM_PROMPT, "Transaction log: "
    else:
        sys_prompt = STRUCTURED_SYSTEM_PROMPT if args.structured else client.system_prompt
        user_prefix = "Sanitize and analyze the following transaction log: "
    stages = [
        ("sanitize", client.sanitizer_model,
         lambda t: [{"role": "system", "content": sys_prompt},
                    {"role": "user", "content": f"{user_prefix}{t}"}]),
        ("risk", client.risk_model,
         lambda t: [{"role": "user", "content":
                     f"Analyze the following transaction and provide a risk assessment in JSON format.\n\n"
                     f"Transaction: {t}\nTransaction History: []\n\nReturn ONLY the JSON object."}]),
    ]
    for name, model, make in stages:
        if have and model not in have:
            print(f"skip {name}: model '{model}' not installed")
            results["stages"].append({"stage": name, "model": model, "skipped": "not installed"})
            continue
        print(f"running {name} on {model} ({args.n} records, concurrency {args.concurrency})...")
        fmt = None
        if name == "sanitize":
            fmt = VIOLATIONS_SCHEMA if args.hybrid else (SANITIZE_SCHEMA if args.structured else None)
        res = run_stage(name, model, make, txs, args.concurrency, fmt)
        if name == "sanitize":
            res.update(cvv_quality(res.pop("_rows"), truths))
            if args.hybrid:
                # the masking itself is done by the regex sanitizer; include its cost
                import io, contextlib
                from agents.data_sanitizer import DataSanitizer
                ds = DataSanitizer(mode="regex")
                t0 = time.perf_counter()
                with contextlib.redirect_stdout(io.StringIO()):
                    for t in txs:
                        ds.sanitize_transaction(t)
                res["regex_mask_total_s"] = round(time.perf_counter() - t0, 4)
        else:
            res.pop("_rows", None)
        res["gpu_after"] = gpu_info()
        results["stages"].append(res)
        print(json.dumps(res, indent=2))

    with open(args.out, "w") as f:
        json.dump(results, f, indent=2)
    print(f"\nsaved {args.out}")


if __name__ == "__main__":
    main()
