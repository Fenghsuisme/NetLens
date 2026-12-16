"""
E4：併發容量。模擬 N 位開發者同時（或在 --arrival-window 秒內均勻）送審，每人一份「典型 PR」工作量：
  - --funcs 個函式的 CodeBERT 分類（卡 A，INT8 static shape，AsyncInferQueue）
  - 分類完成後送 1 題 LLM 修復（卡 B，openvino-genai ContinuousBatchingPipeline，與其他人的請求動態併批）
每位開發者的完成時間 = 到達 → 修復輸出完成。回報 p50 / p95 / max 與整體吞吐。

用法（在 reviewer/ 下）：
  python scripts/ov/b70/e4_concurrency.py --codebert models/codebert_ov_int8/openvino_model.xml \
      --llm ~/models/ov/qwen2.5-coder-7b-int4-ov --users 1,5,10,25,50,100
"""
import argparse
import json
import os
import socket
import statistics
import sys
import threading
import time

import numpy as np
import openvino as ov
import openvino_genai as ov_genai

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "llm_demo"))
from llm_prompt import SYSTEM, PLAYBOOK, PROMPT, cwe_of  # noqa: E402

SEQ = 512


def pct(xs, p):
    xs = sorted(xs)
    return round(xs[min(len(xs) - 1, int(round(p / 100 * (len(xs) - 1))))], 2)


class Classifier:
    """卡 A：每位開發者的 funcs 個函式補成固定 batch 一次送出。"""

    def __init__(self, path, dev, batch):
        core = ov.Core()
        m = core.read_model(path)
        m.reshape({i.get_any_name(): [batch, SEQ] for i in m.inputs})
        self.cm = core.compile_model(m, dev, {"PERFORMANCE_HINT": "THROUGHPUT"})
        self.nreq = self.cm.get_property("OPTIMAL_NUMBER_OF_INFER_REQUESTS")
        self.q = ov.AsyncInferQueue(self.cm, self.nreq)
        rng = np.random.default_rng(0)
        ids = rng.integers(3, 50000, size=(batch, SEQ), dtype=np.int64)
        ids[:, 0], ids[:, -1] = 0, 2
        self.x = {"input_ids": ids, "attention_mask": np.ones((batch, SEQ), dtype=np.int64)}
        self.batch = batch
        self.cm.create_infer_request().infer(self.x)  # 同步暖機（見 retry.sh）
        for _ in range(self.nreq * 2):  # 暖機
            self.q.start_async(self.x)
        self.q.wait_all()


def run_level(n, a, clf, pipe, prompts, cfg, tri_prompts=(), tri_cfg=None):
    t0 = time.perf_counter()
    arrive = [t0 + (a.arrival_window * i / max(1, n - 1) if n > 1 else 0) for i in range(n)]
    cls_done = [None] * n
    ready, lock = [], threading.Lock()

    def cb(_req, uid):
        cls_done[uid] = time.perf_counter()
        with lock:
            ready.append(uid)

    clf.q.set_callback(cb)

    def submitter():
        for uid in range(n):
            d = arrive[uid] - time.perf_counter()
            if d > 0:
                time.sleep(d)
            for _ in range(-(-a.funcs // clf.batch)):  # 函式數 > batch 時送多批（此處以最後一批的 callback 為準）
                clf.q.start_async(clf.x, uid)

    th = threading.Thread(target=submitter)
    th.start()

    handles, done, out_tok, gen = {}, [None] * n, [0] * n, {}
    while True:
        with lock:
            new, ready[:] = ready[:], []
        for uid in new:
            # 混合負載：1 題修復 + --triage 題資料流判斷（同一張卡、同一個 continuous batching 排程）
            hs = [pipe.add_request(uid * 100, prompts[uid % len(prompts)], cfg)]
            for j in range(a.triage):
                hs.append(pipe.add_request(uid * 100 + 1 + j, tri_prompts[(uid * a.triage + j) % len(tri_prompts)], tri_cfg))
            handles[uid] = hs
        if pipe.has_non_finished_requests():
            pipe.step()
        else:
            time.sleep(0.001)
        now = time.perf_counter()
        for uid, hs in list(handles.items()):
            if done[uid] is None and all(h.get_status() == ov_genai.GenerationStatus.FINISHED for h in hs):
                done[uid] = now
                for j, h in enumerate(hs):
                    try:
                        ids = h.read_all()[0].generated_ids
                        out_tok[uid] += len(ids)
                        gen[(uid, j)] = list(ids)
                    except Exception:
                        pass
        if all(d is not None for d in done):
            break
    th.join()
    clf.q.wait_all()
    lat = [done[i] - arrive[i] for i in range(n)]
    cls = [cls_done[i] - arrive[i] for i in range(n)]
    wall = max(done) - t0
    return {
        "users": n, "funcs_per_user": a.funcs, "triage_per_user": a.triage, "fix_per_user": 1, "arrival_window_s": a.arrival_window,
        "e2e_p50_s": pct(lat, 50), "e2e_p95_s": pct(lat, 95), "e2e_max_s": round(max(lat), 2),
        "classify_p50_s": pct(cls, 50), "classify_p95_s": pct(cls, 95),
        "wall_s": round(wall, 2), "users_per_min": round(n / wall * 60, 1),
        "llm_out_tokens_total": sum(out_tok), "llm_tok_s_aggregate": round(sum(out_tok) / wall, 1),
        "_gen": gen,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--codebert", required=True)
    ap.add_argument("--llm", required=True)
    ap.add_argument("--cls-device", default="GPU.0")
    ap.add_argument("--llm-device", default="GPU.1")
    ap.add_argument("--users", default="1,5,10,25,50,100")
    ap.add_argument("--funcs", type=int, default=30)
    ap.add_argument("--cls-batch", type=int, default=32)
    ap.add_argument("--arrival-window", type=float, default=0.0, help="0 = 全部同時到達（最壞情況）")
    ap.add_argument("--max-new-tokens", type=int, default=600)
    ap.add_argument("--kv-cache-gb", type=int, default=12)
    ap.add_argument("--draft", default="", help="speculative decoding 草稿模型（例如 3B INT4）")
    ap.add_argument("--findings", default=os.path.join(HERE, "..", "llm_demo", "findings_v2.json"))
    ap.add_argument("--triage", type=int, default=0, help="每人另外幾題 LLM 資料流判斷（混合負載；0 = 只有修復，同舊版 E4）")
    ap.add_argument("--out", default="docs/ov_results/b70/concurrency.jsonl")
    ap.add_argument("--dump", help="每個請求的輸出文字寫到此 jsonl（檢查品質用）")
    a = ap.parse_args()

    clf = Classifier(a.codebert, a.cls_device, a.cls_batch)
    sc = ov_genai.SchedulerConfig()
    sc.cache_size = a.kv_cache_gb
    t = time.perf_counter()
    props = {"DYNAMIC_QUANTIZATION_GROUP_SIZE": "0"} if a.llm_device.startswith("GPU") else {}
    if a.draft:
        props["draft_model"] = ov_genai.draft_model(a.draft, a.llm_device, **props)
    pipe = ov_genai.ContinuousBatchingPipeline(a.llm, sc, a.llm_device, props)
    load_s = round(time.perf_counter() - t, 1)
    tok = pipe.get_tokenizer()
    findings = json.load(open(a.findings, encoding="utf-8"))
    prompts = [tok.apply_chat_template(
        [{"role": "system", "content": SYSTEM},
         {"role": "user", "content": PROMPT.format(guideline=PLAYBOOK.get(cwe_of(f["category"]), "OWASP best practice"), **f)}],
        add_generation_prompt=True) for f in findings]
    cfg = ov_genai.GenerationConfig()
    cfg.max_new_tokens = a.max_new_tokens
    cfg.do_sample = False
    cfg.apply_chat_template = False
    if a.draft:
        cfg.num_assistant_tokens = 5

    tri_prompts, tri_cfg = [], None
    if a.triage:
        sys.path.insert(0, HERE)
        import llm_triage as LT
        lang = {"python": "Python", "javascript": "JavaScript", "php": "PHP", "java": "Java"}
        for f in findings:
            p = LT.generic_prompt(f["code"], lang.get(f["language"], f["language"]), [cwe_of(f["category"])])
            if p:
                tri_prompts.append(tok.apply_chat_template([{"role": "system", "content": LT.SYSTEM}, {"role": "user", "content": p}],
                                                           add_generation_prompt=True))
        tri_cfg = ov_genai.GenerationConfig()
        tri_cfg.max_new_tokens = 480
        tri_cfg.do_sample = False
        tri_cfg.apply_chat_template = False
        if a.draft:
            tri_cfg.num_assistant_tokens = 5
    core = ov.Core()
    base = {"host": socket.gethostname(), "ov_version": ov.get_version(), "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "codebert": a.codebert, "llm": os.path.basename(a.llm.rstrip("/")), "llm_load_s": load_s,
            "draft": os.path.basename(a.draft.rstrip("/")) if a.draft else None,
            "cls_device": a.cls_device, "llm_device": a.llm_device, "kv_cache_gb": a.kv_cache_gb,
            "device_names": {d: core.get_property(d, "FULL_DEVICE_NAME") for d in {a.cls_device, a.llm_device}}}
    run_level(1, a, clf, pipe, prompts, cfg, tri_prompts, tri_cfg)  # 暖機
    # 輸出品質檢查（12/3：CB + 草稿模型在多請求時會產生亂碼 → 延遲數字要配上「輸出是否仍正確」）
    # greedy 解碼下，同一 prompt 不論幾人同時，輸出都該一樣 → 以「第一次（最少人數）看到的輸出」為參考，算一致率
    if a.triage:
        import llm_triage as LT
    ref = {}

    def quality(gen, n):
        same = tot = bad = tri = tri_ok = 0
        for (uid, j), ids in gen.items():
            key = ("fix", uid % len(prompts)) if j == 0 else ("tri", (uid * a.triage + j - 1) % len(tri_prompts))
            txt = tok.decode(ids, skip_special_tokens=True)
            bad += txt.count("!") > 50 or "VERTheDICT" in txt
            if j > 0:
                tri += 1
                tri_ok += LT.parse(txt) is not None
            if key in ref:
                tot += 1
                same += ref[key] == ids
            else:
                ref[key] = ids
        if a.dump:
            with open(a.dump, "a", encoding="utf-8") as f:
                for (uid, j), ids in sorted(gen.items()):
                    f.write(json.dumps({"llm": base["llm"], "users": n, "uid": uid, "req": j, "text": tok.decode(ids, skip_special_tokens=True)}, ensure_ascii=False) + "\n")
        return {"q_identical_to_ref": f"{same}/{tot}", "q_garbled": bad, "q_triage_parsed": f"{tri_ok}/{tri}"}

    for n in [int(x) for x in a.users.split(",")]:
        r = {**base, **run_level(n, a, clf, pipe, prompts, cfg, tri_prompts, tri_cfg)}
        r.update(quality(r.pop("_gen"), n))
        print(json.dumps(r, ensure_ascii=False), flush=True)
        with open(a.out, "a", encoding="utf-8") as f:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")


if __name__ == "__main__":
    main()
