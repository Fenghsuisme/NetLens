"""
E6：雙卡異質分工同時滿載（W2）。卡 A 跑 CodeBERT INT8 吞吐迴圈、卡 B 跑 LLM 連續修復，
三個階段：codebert 單獨 → llm 單獨 → 兩者同時，比較各自吞吐是否互相干擾。
GPU 負載以 xpu-smi dump 記錄（此 VM 的 utilization 欄位為 N/A，改看 power.draw 與 memory.used；
B70 power.limit = 230 W）。

用法（在 reviewer/ 下）：
  python scripts/ov/b70/e6_hetero.py --llm ~/models/ov/qwen2.5-coder-32b-int4-ov --duration 90
輸出：docs/ov_results/b70/hetero.jsonl、docs/ov_results/b70/gpu_metrics_<phase>_dev<N>.csv
"""
import argparse
import json
import os
import socket
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
OUT_DIR = os.environ.get("E6_OUT_DIR") or os.path.join(HERE, "..", "..", "..", "docs", "ov_results", "b70")
SEQ = 512


def role_codebert(a):
    import numpy as np
    import openvino as ov
    core = ov.Core()
    m = core.read_model(a.codebert)
    m.reshape({i.get_any_name(): [a.batch, SEQ] for i in m.inputs})
    cm = core.compile_model(m, a.cls_device, {"PERFORMANCE_HINT": "THROUGHPUT"})
    nreq = cm.get_property("OPTIMAL_NUMBER_OF_INFER_REQUESTS")
    q = ov.AsyncInferQueue(cm, nreq)
    rng = np.random.default_rng(0)
    ids = rng.integers(3, 50000, size=(a.batch, SEQ), dtype=np.int64)
    x = {"input_ids": ids, "attention_mask": np.ones((a.batch, SEQ), np.int64)}
    cm.create_infer_request().infer(x)  # 同步暖機（見 retry.sh）
    for _ in range(nreq * 2):
        q.start_async(x)
    q.wait_all()
    print("READY", flush=True)
    n, t = 0, time.perf_counter()
    while time.perf_counter() - t < a.duration:
        q.start_async(x)
        n += a.batch
    q.wait_all()
    el = time.perf_counter() - t
    print(json.dumps({"codebert_fps": round(n / el, 1), "funcs": n, "elapsed_s": round(el, 1)}), flush=True)


def role_llm(a):
    import openvino_genai as g
    sys.path.insert(0, os.path.join(HERE, "..", "llm_demo"))
    from llm_prompt import SYSTEM, PLAYBOOK, PROMPT, cwe_of
    pipe = g.LLMPipeline(a.llm, a.llm_device, DYNAMIC_QUANTIZATION_GROUP_SIZE="0")
    tok = pipe.get_tokenizer()
    findings = json.load(open(a.findings, encoding="utf-8"))
    prompts = [tok.apply_chat_template([{"role": "system", "content": SYSTEM}, {"role": "user", "content": PROMPT.format(
        guideline=PLAYBOOK.get(cwe_of(f["category"]), "OWASP best practice"), **f)}], add_generation_prompt=True)
        for f in findings]
    c = g.GenerationConfig()
    c.max_new_tokens = 600
    c.do_sample = False
    c.apply_chat_template = False
    w = g.GenerationConfig()
    w.max_new_tokens = 8
    w.apply_chat_template = False
    pipe.generate(prompts[0], w)
    print("READY", flush=True)
    fixes, toks, t, i = 0, 0, time.perf_counter(), 0
    while time.perf_counter() - t < a.duration:
        r = pipe.generate([prompts[i % len(prompts)]], c)
        toks += r.perf_metrics.get_num_generated_tokens()
        fixes += 1
        i += 1
    el = time.perf_counter() - t
    print(json.dumps({"llm_fixes": fixes, "llm_tokens": toks, "elapsed_s": round(el, 1),
                      "llm_tok_s": round(toks / el, 1), "llm_s_per_fix": round(el / fixes, 2)}), flush=True)


def spawn(role, a):
    args = [sys.executable, os.path.abspath(__file__), "--role", role]
    for k in ("codebert", "llm", "cls_device", "llm_device", "batch", "duration", "findings"):
        args += ["--" + k.replace("_", "-"), str(getattr(a, k))]
    return subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)


def wait_ready(p):
    for line in p.stdout:
        if line.startswith("READY"):
            return


def result(p):
    out = [l for l in p.stdout.read().splitlines() if l.startswith("{")]
    p.wait()
    if not out:
        raise SystemExit(f"子行程失敗 rc={p.returncode}（可能是 xe job timeout，交給 retry.sh 重跑）")
    return json.loads(out[-1])


def monitor(phase, secs):
    procs = []
    for d in (0, 1):
        f = open(os.path.join(OUT_DIR, f"gpu_metrics_{phase}_dev{d}.csv"), "w")
        procs.append(subprocess.Popen(["xpu-smi", "dump", "--device", str(d), "--metrics", "m,p",
                                       "--interval", "1", "--number", str(int(secs))], stdin=subprocess.DEVNULL, stdout=f, stderr=subprocess.DEVNULL))
    return procs


def summarize_power(phase):
    out = {}
    for d in (0, 1):
        p = os.path.join(OUT_DIR, f"gpu_metrics_{phase}_dev{d}.csv")
        rows = [l.split(",") for l in open(p).read().splitlines()]
        if len(rows) < 2:
            continue
        hdr = [h.strip() for h in rows[0]]
        pw = [float(r[hdr.index("power.draw (W)")]) for r in rows[1:] if len(r) == len(hdr)]
        mem = [float(r[hdr.index("memory.used (MiB)")]) for r in rows[1:] if len(r) == len(hdr)]
        if pw:
            pw_sorted = sorted(pw)
            out[f"GPU.{d}"] = {"power_w_median": round(pw_sorted[len(pw) // 2], 1), "power_w_max": round(max(pw), 1),
                               "mem_used_mib_max": round(max(mem), 0), "samples": len(pw)}
    return out


def orchestrate(a):
    os.makedirs(OUT_DIR, exist_ok=True)
    import openvino as ov
    base = {"host": socket.gethostname(), "ov_version": ov.get_version(), "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "codebert": a.codebert, "llm": os.path.basename(a.llm.rstrip("/")), "cls_device": a.cls_device,
            "llm_device": a.llm_device, "batch": a.batch, "duration_s": a.duration}
    rows = []
    for phase, roles in (("codebert_only", ["codebert"]), ("llm_only", ["llm"]), ("both", ["codebert", "llm"])):
        ps = {r: spawn(r, a) for r in roles}
        for p in ps.values():
            wait_ready(p)
        mon = monitor(phase, a.duration + 5)
        res = {r: result(p) for r, p in ps.items()}
        for m in mon:
            m.wait()
        row = {**base, "phase": phase, **{k: v for r in res.values() for k, v in r.items() if k != "elapsed_s"},
               "gpu": summarize_power(phase)}
        rows.append(row)
        gp = row["gpu"]
        cb = f"CodeBERT {row['codebert_fps']:.0f} functions/s" if "codebert_fps" in row else "CodeBERT idle"
        lm = f"LLM {row['llm_tok_s']:.1f} tok/s, {row['llm_s_per_fix']:.1f} s/fix" if "llm_tok_s" in row else "LLM idle"
        pw = "  ".join(f"{d} {v['power_w_median']:.0f} W" for d, v in gp.items())
        print(f"\033[1m[{phase:>13}]\033[0m  {cb:<28} {lm:<32} power: {pw}", flush=True)
    solo = {k: v for r in rows[:2] for k, v in r.items() if k in ("codebert_fps", "llm_tok_s")}
    both = rows[2]
    rows[2]["retention_vs_solo"] = {k: round(both.get(k, 0) / v, 3) for k, v in solo.items() if v}
    with open(os.path.join(OUT_DIR, "hetero.jsonl"), "a", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    r = rows[2]["retention_vs_solo"]
    print("\n\033[92m both cards loaded at once — throughput kept: " +
          ", ".join(f"{k.split('_')[0]} {v * 100:.1f}%" for k, v in r.items()) + "\033[0m")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--role", default="orchestrate", choices=["orchestrate", "codebert", "llm"])
    ap.add_argument("--codebert", default=os.path.join(HERE, "..", "..", "..", "models", "codebert_ov_int8", "openvino_model.xml"))
    ap.add_argument("--llm", default=os.path.expanduser("~/models/ov/qwen2.5-coder-32b-int4-ov"))
    ap.add_argument("--cls-device", default="GPU.0")
    ap.add_argument("--llm-device", default="GPU.1")
    ap.add_argument("--batch", type=int, default=32)
    ap.add_argument("--duration", type=float, default=90)
    ap.add_argument("--findings", default=os.path.join(HERE, "..", "llm_demo", "findings_v2.json"))
    a = ap.parse_args()
    {"orchestrate": orchestrate, "codebert": role_codebert, "llm": role_llm}[a.role](a)


if __name__ == "__main__":
    main()
