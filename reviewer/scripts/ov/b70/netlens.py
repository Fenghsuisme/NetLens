# -*- coding: utf-8 -*-
"""
netlens.py — 一個指令跑完 NetLens 程式碼審查（偵測 → CodeBERT 過濾 → LLM 複查），三段在不同硬體上「流水線」同時跑。

產品線（12/3 隊長決定；全部全地端，主打低誤報 = 共識策略：CodeBERT 判有洞 且 LLM 複查也判有洞才呈現）：
  precision   精準版   CPU：Semgrep │ GPU.0：CodeBERT INT8 │ GPU.1：Qwen2.5-Coder-32B INT4 + 3B 草稿 複查
  enterprise  企業版   同上，複查改用 7B（高併發、反應快）
  lite        輕量版   CodeBERT 在 CPU（或內顯）；預設不做 LLM 複查。可串接第三方 LLM（OpenAI 相容 API，需明確指定，
                       程式片段會送到該服務）：--llm-base-url / --llm-model / 環境變數 NETLENS_LLM_API_KEY

流水線：檔案依語言分塊（--chunk 檔）
  [CPU 執行緒]  Semgrep 一塊接一塊（每塊 --jobs 個行程）
  [主執行緒]    拿到一塊 → 抽函式 → CodeBERT（GPU.0，模型只編譯一次）→ 判定 → 呈現的資料流類命中送 LLM 佇列
  [LLM 行程]    啟動時就載入模型（與 Semgrep 重疊）；佇列有工作就成批送 ContinuousBatchingPipeline
  → 三段重疊。結尾印各段忙碌時間、總時間與「依序執行」的差。

LLM 只複查 CodeBERT 判為呈現（confirmed / disputed）且屬資料流類 CWE 的命中（CWE_DESC：SQLi、命令注入、路徑穿越、XSS、SSRF …）；
其他類別（弱加密、寫死金鑰…）不是資料流問題，維持 CodeBERT 判斷。LLM 判 SAFE → 移到 llm_suppressed（報告仍保留，可查）；
解析失敗 → 保守保留。prompt 與 repo_triage.py（真實專案 0.34/KLOC 的設定）相同。

用法（在 reviewer/ 下）：
  python scripts/ov/b70/netlens.py <repo> --profile precision --out r.json
  python scripts/ov/b70/netlens.py <repo> --profile lite --llm-base-url http://host:8000/v1 --llm-model qwen3
"""
import argparse
import hashlib
import json
import multiprocessing as mp
import os
import queue
import socket
import sys
import threading
import time

import numpy as np

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import scan_repo as SR  # noqa: E402  （會 chdir 到 reviewer/）
import llm_triage as LT  # noqa: E402

S, T = SR.S, SR.T
MODELS = os.path.expanduser("~/models/ov")
PROFILES = {
    # 12/3 實測：ContinuousBatchingPipeline + 草稿模型（speculative）在 B70 上多請求併批時輸出會錯亂
    # （例如 "VERTheDICT: SAFE"；bagisto 194 題有 123 題無法解析）→ 複查不用草稿。單一請求的修補（LLMPipeline）不受影響。
    "precision": {"codebert": "GPU.0", "llm": "openvino", "model": f"{MODELS}/qwen2.5-coder-32b-int4-ov",
                  "draft": None, "llm_device": "GPU.1"},
    "enterprise": {"codebert": "GPU.0", "llm": "openvino", "model": f"{MODELS}/qwen2.5-coder-7b-int4-ov",
                   "draft": None, "llm_device": "GPU.1"},
    "lite": {"codebert": "CPU", "llm": None, "model": None, "draft": None, "llm_device": None},
}
LANG_NAME = {"python": "Python", "javascript": "JavaScript", "php": "PHP", "java": "Java"}
MAX_NEW = 480
T0 = time.perf_counter()


def now():
    return round(time.perf_counter() - T0, 2)


def log(msg):
    print(f"\033[96m[{now():7.1f}s] {msg}\033[0m", file=sys.stderr, flush=True)


# ── GPU.0：CodeBERT（編譯一次，之後每塊直接推論）──────────────────────
class CodeBERT:
    def __init__(self, device, model_xml, batch=32):
        import openvino as ov
        from transformers import AutoTokenizer
        self.ov, self.batch = ov, batch
        self.tok = AutoTokenizer.from_pretrained(S.BASE_MODEL)
        core = ov.Core()
        m = core.read_model(model_xml)
        m.reshape({i.get_any_name(): [batch, SR.SEQ] for i in m.inputs})
        cfg = {"PERFORMANCE_HINT": "THROUGHPUT"}
        if device.startswith("GPU"):
            cfg["CACHE_DIR"] = SR.OV_CACHE
        self.cm = core.compile_model(m, device, cfg)
        z = np.ones((batch, SR.SEQ), np.int64)
        self.cm.create_infer_request().infer({"input_ids": z, "attention_mask": z})  # 同步暖機
        self.q = ov.AsyncInferQueue(self.cm, self.cm.get_property("OPTIMAL_NUMBER_OF_INFER_REQUESTS"))
        self.busy = 0.0

    def __call__(self, snippets):
        if not snippets:
            return np.zeros((0, 17), np.float32)
        t = time.perf_counter()
        enc = self.tok([SR.preprocess(s) for s in snippets], max_length=SR.SEQ, padding="max_length",
                       truncation=True, return_tensors="np")
        n, b = len(snippets), self.batch
        nb = -(-n // b)
        pad = nb * b - n
        ids = np.concatenate([enc["input_ids"], np.ones((pad, SR.SEQ), np.int64)]) if pad else enc["input_ids"]
        am = np.concatenate([enc["attention_mask"], np.ones((pad, SR.SEQ), np.int64)]) if pad else enc["attention_mask"]
        logits = np.zeros((nb * b, 17), np.float32)

        def cb(req, k):
            logits[k * b:(k + 1) * b] = req.get_output_tensor(0).data

        self.q.set_callback(cb)
        for k in range(nb):
            self.q.start_async({"input_ids": ids[k * b:(k + 1) * b], "attention_mask": am[k * b:(k + 1) * b]}, k)
        self.q.wait_all()
        lg = logits[:n]
        e = np.exp(lg - lg.max(axis=1, keepdims=True))
        self.busy += time.perf_counter() - t
        return e / e.sum(axis=1, keepdims=True)


# ── GPU.1：LLM 複查行程（啟動就載模型，與 Semgrep 重疊）─────────────────
def llm_process(model, draft, device, inq, outq, batch, kv_gb):
    os.environ.setdefault("OV_CACHE", os.path.expanduser("~/work/ov_cache"))
    import openvino_genai as ov_genai
    t = time.perf_counter()
    sc = ov_genai.SchedulerConfig()
    sc.cache_size = kv_gb
    props = {"DYNAMIC_QUANTIZATION_GROUP_SIZE": "0", "CACHE_DIR": os.environ["OV_CACHE"]}
    if draft:
        props["draft_model"] = ov_genai.draft_model(draft, device, **props)
    pipe = ov_genai.ContinuousBatchingPipeline(model, sc, device, props)
    tok = pipe.get_tokenizer()
    cfg = ov_genai.GenerationConfig()
    cfg.max_new_tokens, cfg.do_sample, cfg.apply_chat_template = MAX_NEW, False, False
    if draft:
        cfg.num_assistant_tokens = 5
    pipe.generate([tok.apply_chat_template([{"role": "user", "content": "hi"}], add_generation_prompt=True)], [cfg])
    outq.put(("ready", time.perf_counter() - t))
    busy, done = 0.0, False
    while not done:
        jobs = [inq.get()]
        while len(jobs) < batch:  # 佇列裡已有的一起送（continuous batching）
            try:
                jobs.append(inq.get_nowait())
            except queue.Empty:
                break
        if jobs[-1] is None:
            done = True
            jobs = jobs[:-1]
        if None in jobs:
            done = True
            jobs = [j for j in jobs if j is not None]
        if not jobs:
            continue
        t = time.perf_counter()
        prompts = [tok.apply_chat_template([{"role": "system", "content": LT.SYSTEM}, {"role": "user", "content": j["prompt"]}],
                                           add_generation_prompt=True) for j in jobs]
        res = pipe.generate(prompts, [cfg] * len(prompts))
        texts = [r.m_generation_ids[0] if hasattr(r, "m_generation_ids") else r.texts[0] for r in res]
        for k, txt in enumerate(texts):  # B70 + CB 偶發整串 "!!!!" → 單獨重跑一次（同 llm_triage）
            if LT.parse(txt) is None and txt.count("!") > 50:
                r1 = pipe.generate([prompts[k]], [cfg])[0]
                texts[k] = r1.m_generation_ids[0] if hasattr(r1, "m_generation_ids") else r1.texts[0]
        busy += time.perf_counter() - t
        outq.put(("results", [(j["key"], LT.parse(x), x) for j, x in zip(jobs, texts)]))
    outq.put(("busy", busy))


class APIReviewer:
    """輕量版：串接第三方 OpenAI 相容 LLM（明確指定才用；程式片段會送出）。"""

    def __init__(self, base_url, model, workers=4):
        sys.path.insert(0, os.getcwd())
        from version_check.llm_backends import OpenAICompatBackend
        self.be = OpenAICompatBackend("third_party", base_url, model, os.environ.get("NETLENS_LLM_API_KEY"),
                                      max_tokens=MAX_NEW)
        self.outq = queue.Queue()
        self.inq = queue.Queue()
        self.busy = 0.0
        self.ths = [threading.Thread(target=self._run, daemon=True) for _ in range(workers)]
        for th in self.ths:
            th.start()
        self.outq.put(("ready", 0.0))

    def _run(self):
        while True:
            j = self.inq.get()
            if j is None:
                return
            t = time.perf_counter()
            try:
                txt = self.be.complete(LT.SYSTEM, j["prompt"])
            except Exception as e:  # 連線失敗 → 不判（保守保留）
                txt = f"ERROR {e}"
            self.busy += time.perf_counter() - t
            self.outq.put(("results", [(j["key"], LT.parse(txt), txt)]))

    def close(self):
        for _ in self.ths:
            self.inq.put(None)
        for th in self.ths:
            th.join()
        self.outq.put(("busy", self.busy))


def main():
    ap = argparse.ArgumentParser(description="NetLens 一鍵審查（雙 B70 流水線）")
    ap.add_argument("path")
    ap.add_argument("--profile", choices=list(PROFILES), default="precision")
    ap.add_argument("--no-llm", action="store_true", help="不做 LLM 複查（只到 CodeBERT）")
    ap.add_argument("--llm-base-url", help="輕量版：第三方 OpenAI 相容 API（會把程式片段送出）")
    ap.add_argument("--llm-model", help="輕量版：第三方模型名稱；precision / enterprise：改用其他 OpenVINO 模型目錄（例如 14B）")
    ap.add_argument("--no-draft", action="store_true", help="不用草稿模型")
    ap.add_argument("--verdict-cache", help="LLM 判斷逐筆寫入此 jsonl；重跑時沿用（以 prompt 雜湊為鍵）")
    ap.add_argument("--review-all", action="store_true",
                    help="評估用：CodeBERT 過濾掉的資料流類命中也交給 LLM（可同時算出「共識」與「LLM 取代 CodeBERT」）；呈現結果仍是共識")
    ap.add_argument("--jobs", type=int, default=64, help="Semgrep 行程數")
    ap.add_argument("--chunk", type=int, default=400, help="每塊檔案數（流水線粒度）")
    ap.add_argument("--llm-batch", type=int, default=16)
    ap.add_argument("--kv-gb", type=int, default=int(os.environ.get("KV_CACHE_GB", "10")))
    ap.add_argument("--with-official", action="store_true")
    ap.add_argument("--max-files", type=int, default=0)
    ap.add_argument("--files-from", help="改用檔案清單（每行一個路徑；例如 funnel/<專案>.files，可與告警漏斗直接比較）")
    ap.add_argument("--out")
    ap.add_argument("--log", default="docs/ov_results/b70/pipeline/pipeline.jsonl")
    ap.add_argument("--tag", default="")
    a = ap.parse_args()
    prof = dict(PROFILES[a.profile])
    if a.llm_base_url:
        if not a.llm_model:
            ap.error("--llm-base-url 需要 --llm-model")
        prof.update(llm="api")
    elif a.llm_model and prof["llm"] == "openvino":
        prof["model"] = os.path.expanduser(a.llm_model)
    if a.no_draft:
        prof["draft"] = None
    if a.no_llm:
        prof["llm"] = None

    if a.files_from:
        files = []
        for ln in open(a.files_from, encoding="utf-8"):
            p = ln.strip()
            lang = next((l for l, e in S.LANG_EXT.items() if e == os.path.splitext(p)[1].lower()), None)
            if p and lang:
                files.append((p, lang))
    else:
        files = SR.collect(a.path, a.max_files, True)
    langs = {}
    for _, l in files:
        langs[l] = langs.get(l, 0) + 1
    log(f"profile={a.profile}  {len(files)} 檔 {langs}（略過 {len(SR.skipped_generated)} 個打包產物）")

    # LLM 先啟動（載入 32B 約數十秒，與 Semgrep 重疊）
    llm, outq, inq, proc = None, None, None, None
    if prof["llm"] == "openvino":
        ctx = mp.get_context("spawn")
        inq, outq = ctx.Queue(), ctx.Queue()
        proc = ctx.Process(target=llm_process, args=(prof["model"], prof["draft"], prof["llm_device"], inq, outq,
                                                     a.llm_batch, a.kv_gb), daemon=True)
        proc.start()
        log(f"LLM 行程啟動：{os.path.basename(prof['model'])}" + (f" + 草稿 {os.path.basename(prof['draft'])}" if prof["draft"] else "")
            + f" on {prof['llm_device']}")
    elif prof["llm"] == "api":
        llm = APIReviewer(a.llm_base_url, a.llm_model)
        inq, outq = llm.inq, llm.outq
        log(f"⚠️  第三方 LLM：{a.llm_base_url}（{a.llm_model}）— 程式片段會送到該服務")

    # Semgrep 執行緒：一塊接一塊
    chunks = []
    for lang in sorted(langs):
        fl = [p for p, l in files if l == lang]
        chunks += [(lang, fl[i:i + a.chunk]) for i in range(0, len(fl), a.chunk)]
    sg_q = queue.Queue(maxsize=4)
    sg_busy = [0.0]

    def semgrep_thread():
        for lang, fl in chunks:
            t = time.perf_counter()
            m, e = SR.semgrep_batch(fl, lang, a.with_official, a.jobs)
            sg_busy[0] += time.perf_counter() - t
            sg_q.put((lang, fl, m, e))
        sg_q.put(None)

    sth = threading.Thread(target=semgrep_thread, daemon=True)
    sth.start()

    t = time.perf_counter()
    cb = CodeBERT(prof["codebert"], os.path.join(S.OV_MODEL_DIR, "openvino_model.xml"))
    cb_compile = time.perf_counter() - t
    log(f"CodeBERT INT8 就緒 on {prof['codebert']}（{cb_compile:.1f} s）")

    sc = S.Scanner(use_model=False, with_official=a.with_official)
    sc.model = object()
    pred = {}
    sc.classify = lambda snip, language=None: (pred[snip][0], S.LABEL_NAMES.get(pred[snip][0], str(pred[snip][0])), pred[snip][1])
    cur = {"f": None, "m": {}}
    T.run_semgrep = lambda code, language, rules_path=None: cur["m"].get(cur["f"], [])

    results, sent, verdicts, loc, sg_hits, sg_err, other_busy = [], {}, {}, 0, 0, 0, 0.0
    queued = set()
    cache_f = None
    if a.verdict_cache:  # 斷線 / 重開後續跑：已回答的 prompt 不再送
        if os.path.exists(a.verdict_cache):
            for ln in open(a.verdict_cache, encoding="utf-8"):
                d = json.loads(ln)
                verdicts[d["key"]] = (d["verdict"], d["text"])
            log(f"verdict cache：已有 {len(verdicts)} 筆")
        cache_f = open(a.verdict_cache, "a", encoding="utf-8")
    llm_ready = None
    first_llm_job = None

    def drain(block=False):
        nonlocal llm_ready
        while outq is not None:
            try:
                kind, val = outq.get(timeout=1) if block else outq.get_nowait()
            except queue.Empty:
                return
            if kind == "ready":
                llm_ready = now()
                log(f"LLM 就緒（載入 {val:.1f} s）")
            elif kind == "results":
                for k, v, txt in val:
                    verdicts[k] = (v, txt)
                    if cache_f:
                        cache_f.write(json.dumps({"key": k, "verdict": v, "text": txt}, ensure_ascii=False) + "\n")
                        cache_f.flush()
            elif kind == "busy":
                return val

    n_chunk = 0
    while True:
        item = sg_q.get()
        if item is None:
            break
        lang, fl, m, e = item
        n_chunk += 1
        sg_hits += sum(len(v) for v in m.values())
        sg_err += e
        cur["m"] = m
        t = time.perf_counter()
        codes, snips = {}, []
        for p in fl:
            try:
                code = open(p, encoding="utf-8", errors="ignore").read()
            except Exception:
                continue
            codes[p] = code
            loc += code.count("\n") + 1
            cur["f"] = os.path.abspath(p)
            snips += [it["snippet"] for it in S.process_all(code, lang, with_official=a.with_official)["to_codebert"]]
        other_busy += time.perf_counter() - t
        new = [s for s in dict.fromkeys(snips) if s not in pred]
        probs = cb(new)
        for s, pr in zip(new, probs):
            pred[s] = (int(pr.argmax()), float(pr.max()))
        t = time.perf_counter()
        n_jobs = 0
        for p in fl:
            if p not in codes:
                continue
            cur["f"] = os.path.abspath(p)
            r = sc.scan_code(codes[p], lang, p)
            results.append(r)
            if inq is None:
                continue
            # engine_only = 只靠規則回報的類別（不經 CodeBERT）；其中資料流類（LDAP / XPath 注入、trust boundary …）也交給 LLM 複查
            for bucket in (("confirmed", "disputed", "engine_only", "filtered") if a.review_all else ("confirmed", "disputed", "engine_only")):
                for h in r[bucket]:
                    cwe = h.get("engine_cwe") or h.get("cwe")
                    if bucket == "engine_only":
                        if cwe not in LT.CWE_DESC:
                            continue
                        h["snippet"] = T.extract_enclosing_function(codes[p], int(h["line"]), lang)[0]
                    k = f"{r['file']}|{h['line']}|{cwe}"
                    prompt = LT.generic_prompt(h["snippet"], LANG_NAME.get(lang, lang), [cwe])
                    if prompt and k not in sent:
                        # 同一函式、同一 CWE 的多個命中 → prompt 完全相同，只問一次（OWASP Java：7,625 → 見 llm_unique_prompts）
                        pk = hashlib.sha1(prompt.encode()).hexdigest()
                        sent[k] = pk
                        if pk not in queued and pk not in verdicts:
                            queued.add(pk)
                            inq.put({"key": pk, "prompt": prompt})
                            n_jobs += 1
        other_busy += time.perf_counter() - t
        if n_jobs and first_llm_job is None:
            first_llm_job = now()
        drain()
        log(f"塊 {n_chunk}/{len(chunks)} {lang} {len(fl)} 檔：Semgrep {sum(len(v) for v in m.values())} 筆 → "
            f"CodeBERT {len(new)} 函式 → 送 LLM {n_jobs}（命中 {len(sent)}、不重複 prompt {len(set(sent.values()))}、已回 {len(verdicts)}）")
    t_detect_done = now()

    llm_busy = 0.0
    if prof["llm"] == "openvino":
        inq.put(None)
        while True:
            v = drain(block=True)
            if v is not None:
                llm_busy = v
                break
            if not proc.is_alive() and outq.empty():
                log("⚠️  LLM 行程提前結束")
                break
        proc.join(timeout=30)
    elif prof["llm"] == "api":
        llm.close()
        llm_busy = drain(block=True) or llm.busy
    total = now()

    # 共識：資料流類呈現命中，LLM 判 SAFE → 移到 llm_suppressed
    cnt = {"confirmed": 0, "disputed": 0, "engine_only": 0, "filtered": 0, "llm_suppressed": 0, "llm_unparsed": 0}
    for r in results:
        r["llm_suppressed"] = []
        for bucket in ("confirmed", "disputed", "engine_only"):
            keep = []
            for h in r[bucket]:
                k = sent.get(f"{r['file']}|{h['line']}|{h.get('engine_cwe') or h.get('cwe')}")
                if k in verdicts:
                    v, txt = verdicts[k]
                    h["llm_verdict"] = v
                    h["llm_reason"] = txt[-600:]
                    if v == "SAFE":
                        r["llm_suppressed"].append({**h, "codebert_bucket": bucket})
                        continue
                    cnt["llm_unparsed"] += v is None
                keep.append(h)
            r[bucket] = keep
        for h in r["filtered"]:  # --review-all：記下 LLM 對被過濾命中的判斷（不改變呈現）
            k = sent.get(f"{r['file']}|{h['line']}|{h.get('engine_cwe')}")
            if k in verdicts:
                h["llm_verdict"], h["llm_reason"] = verdicts[k][0], verdicts[k][1][-600:]
        for k in ("confirmed", "disputed", "engine_only", "filtered", "llm_suppressed"):
            cnt[k] += len(r[k])
    presented = cnt["confirmed"] + cnt["disputed"]
    seq = sg_busy[0] + cb.busy + other_busy + llm_busy + cb_compile
    row = {"tag": a.tag, "profile": a.profile, "repo": os.path.abspath(a.path), "host": socket.gethostname(),
           "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "files": len(results), "loc": loc, "chunks": len(chunks),
           "semgrep_hits": sg_hits, "semgrep_errors": sg_err, "functions": len(pred),
           "llm": None if not prof["llm"] else (a.llm_model if prof["llm"] == "api" else os.path.basename(prof["model"])),
           "draft": os.path.basename(prof["draft"]) if prof["llm"] == "openvino" and prof["draft"] else None,
           "llm_hits_reviewed": len(sent), "llm_unique_prompts": len(set(sent.values())), "llm_answered": len(verdicts), "review_all": a.review_all,
           "verdicts": cnt, "presented": presented, "presented_per_kloc": round(presented / loc * 1000, 2) if loc else None,
           "busy_s": {"semgrep_cpu": round(sg_busy[0], 1), "codebert_gpu": round(cb.busy, 2), "extract_verdict_cpu": round(other_busy, 1),
                      "llm": round(llm_busy, 1), "codebert_compile": round(cb_compile, 1)},
           "timeline_s": {"llm_ready": llm_ready, "first_llm_job": first_llm_job, "detect_done": t_detect_done, "total": total},
           "sequential_sum_s": round(seq, 1), "wall_s": total,
           "overlap_saving_pct": round((1 - total / seq) * 100, 1) if seq else None}
    print(f"\n\033[1m{len(results):,} 檔 · {loc:,} 行  總時間 {total:.1f} s\033[0m  （profile {a.profile}）")
    print(f"  Semgrep {sg_hits:,} 筆 → CodeBERT 判呈現 {presented + cnt['llm_suppressed']:,}"
          + (f" → LLM 複查 {len(sent):,} 筆，判安全移除 {cnt['llm_suppressed']:,}" if prof["llm"] else "")
          + (f"（無法解析 {sum(1 for v, _ in verdicts.values() if v is None)}，保守保留）" if prof["llm"] else "")
          + f" → \033[91m呈現 {presented:,}（{row['presented_per_kloc']} / 千行）\033[0m")
    print(f"  各段忙碌：Semgrep(CPU) {sg_busy[0]:.1f} s · CodeBERT({prof['codebert']}) {cb.busy:.1f} s · "
          f"LLM({prof['llm_device'] or prof['llm'] or '-'}) {llm_busy:.1f} s · 其他 CPU {other_busy:.1f} s")
    if prof["llm"]:
        print(f"  依序執行約 {seq:.1f} s → 流水線 {total:.1f} s（省 {row['overlap_saving_pct']}%）")
    if a.log:
        os.makedirs(os.path.dirname(a.log), exist_ok=True)
        with open(a.log, "a", encoding="utf-8") as f:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")
    if a.out:
        json.dump({"profile": a.profile, "summary": row, "results": results}, open(a.out, "w", encoding="utf-8"),
                  ensure_ascii=False, indent=1)


if __name__ == "__main__":
    main()
