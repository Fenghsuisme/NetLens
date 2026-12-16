"""
E2：CodeBERT INT8 雙卡吞吐（函式/秒）。

模式：
  single   : 各卡單獨跑（基準），逐張量
  manual   : 每張卡各一個 static-shape 模型 + AsyncInferQueue，同時送（應用層分流，NetLens 實際會用的方式）
  auto     : AUTO:GPU.0,GPU.1 + PERFORMANCE_HINT=CUMULATIVE_THROUGHPUT（OpenVINO 內建多裝置）

用法（在 reviewer/ 下）：
  python scripts/ov/b70/e2_multicard.py --model models/codebert_ov_int8/openvino_model.xml --tag ov_int8 \
      --devices GPU.0,GPU.1 --batch 32 --duration 20 --modes single,manual,auto
"""
import argparse
import json
import socket
import threading
import time

import numpy as np
import openvino as ov

SEQ = 512


def inputs(bs, seed=0):
    rng = np.random.default_rng(seed)
    ids = rng.integers(3, 50000, size=(bs, SEQ), dtype=np.int64)
    ids[:, 0], ids[:, -1] = 0, 2
    return {"input_ids": ids, "attention_mask": np.ones((bs, SEQ), dtype=np.int64)}


def compile_static(core, path, dev, bs, hint="THROUGHPUT"):
    m = core.read_model(path)
    m.reshape({i.get_any_name(): [bs, SEQ] for i in m.inputs})
    return core.compile_model(m, dev, {"PERFORMANCE_HINT": hint})


def run_queue(cm, x, bs, duration, out, key, sync_warmup=True):
    if sync_warmup:
        # B70 VM：剛編譯完就以多個 stream 同時丟非同步請求，偶發 xe 驅動 job timeout（新 context 的前幾個 job）
        # → CL_OUT_OF_RESOURCES。先同步跑一次暖機。
        cm.create_infer_request().infer(x)
    nreq = cm.get_property("OPTIMAL_NUMBER_OF_INFER_REQUESTS")
    q = ov.AsyncInferQueue(cm, nreq)
    for _ in range(nreq * 2):
        q.start_async(x)
    q.wait_all()
    n, t = 0, time.perf_counter()
    while time.perf_counter() - t < duration:
        q.start_async(x)
        n += bs
    q.wait_all()
    out[key] = {"fps": round(n / (time.perf_counter() - t), 1), "nreq": int(nreq)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", required=True)
    ap.add_argument("--tag", required=True)
    ap.add_argument("--devices", default="GPU.0,GPU.1")
    ap.add_argument("--batch", type=int, default=32)
    ap.add_argument("--duration", type=float, default=20)
    ap.add_argument("--modes", default="single,manual,auto")
    ap.add_argument("--out", default="docs/ov_results/b70/multi_card.jsonl")
    ap.add_argument("--no-sync-warmup", action="store_true")
    a = ap.parse_args()
    devs = a.devices.split(",")
    modes = a.modes.split(",")
    core = ov.Core()
    x = inputs(a.batch)
    base = {"tag": a.tag, "host": socket.gethostname(), "ov_version": ov.get_version(), "batch": a.batch,
            "duration_s": a.duration, "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "device_names": {d: core.get_property(d, "FULL_DEVICE_NAME") for d in devs}}
    rows = []

    if "single" in modes:
        for d in devs:
            r = {}
            run_queue(compile_static(core, a.model, d, a.batch), x, a.batch, a.duration, r, d, not a.no_sync_warmup)
            rows.append({**base, "mode": "single", "device": d, **r[d]})

    if "manual" in modes and len(devs) > 1:
        cms = {d: compile_static(core, a.model, d, a.batch) for d in devs}
        r = {}
        ths = [threading.Thread(target=run_queue, args=(cms[d], x, a.batch, a.duration, r, d, not a.no_sync_warmup)) for d in devs]
        for t in ths:
            t.start()
        for t in ths:
            t.join()
        rows.append({**base, "mode": "manual", "device": "+".join(devs), "per_device": r,
                     "fps": round(sum(v["fps"] for v in r.values()), 1)})

    if "auto" in modes and len(devs) > 1:
        dev = "AUTO:" + ",".join(devs)
        try:
            r = {}
            run_queue(compile_static(core, a.model, dev, a.batch, "CUMULATIVE_THROUGHPUT"), x, a.batch, a.duration, r, dev,
                      not a.no_sync_warmup)
            rows.append({**base, "mode": "auto_cumulative", "device": dev, **r[dev]})
        except Exception as e:
            rows.append({**base, "mode": "auto_cumulative", "device": dev, "error": str(e)[:300]})

    singles = [r["fps"] for r in rows if r["mode"] == "single"]
    for r in rows:
        if r["mode"] != "single" and "fps" in r and singles:
            r["scaling_vs_best_single"] = round(r["fps"] / max(singles), 2)
    with open(a.out, "a", encoding="utf-8") as f:
        for r in rows:
            print(json.dumps(r, ensure_ascii=False))
            f.write(json.dumps(r, ensure_ascii=False) + "\n")


if __name__ == "__main__":
    main()
