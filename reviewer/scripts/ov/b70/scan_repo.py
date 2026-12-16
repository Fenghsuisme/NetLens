"""
scan_repo.py — 整個 repo 的批次掃描（E5 / W1），判定邏輯與 scan.py 完全相同。

scan.py 逐檔呼叫 Semgrep（每檔一次 subprocess，約 2–3 s）且上限 500 檔，無法做整個 repo。
這裡改成：
  1. collect   ：收檔（同 scan.py 的 LANG_EXT / SKIP_DIRS，無 500 檔上限，可用 --max-files 限制）
  2. semgrep   ：依語言分組，每組一次 semgrep（--jobs 平行），規則 = rule_paths(lang)（與 scan.py 相同）
  3. extract   ：把每檔的 Semgrep 結果注入 transport_layer.run_semgrep，沿用 process_all 的分流與抽函式
  4. codebert  ：所有片段一次 tokenize，INT8 IR 以 static batch 送一張或兩張 GPU（AsyncInferQueue）
  5. verdict   ：把預先算好的 (label, conf) 注入 Scanner.classify，呼叫原本的 Scanner.scan_code
各階段計時寫入 --log（JSON lines）；--out 輸出與 scan.py --json 相同格式。

用法（在 reviewer/ 下）：
  python scripts/ov/b70/scan_repo.py <repo> --devices GPU.0,GPU.1 --out r.json --log docs/ov_results/b70/e2e.jsonl
"""
import argparse
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time

import numpy as np

# 確保 venv 的 bin（semgrep）在 PATH 上：從 login shell / CI 呼叫時 PATH 可能沒有它
os.environ["PATH"] = os.path.dirname(sys.executable) + os.pathsep + os.environ.get("PATH", "")
REVIEWER = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
sys.path.insert(0, REVIEWER)
os.chdir(REVIEWER)

import scan as S  # noqa: E402
import transport_layer as T  # noqa: E402

SEQ = 512
# OpenVINO 編譯快取：GPU kernel 編譯結果存檔，第二次起直接載入（PR 審查這種短任務的啟動時間主要花在這裡）
OV_CACHE = os.environ.get("NETLENS_OV_CACHE", os.path.expanduser("~/work/ov_cache"))


def stage(msg):
    print(f"\033[96m▸ {msg}\033[0m", file=sys.stderr, flush=True)


GENERATED_DIRS = {"dist", "build"}
MAX_BYTES = 1 << 20
skipped_generated = []


def is_generated(root, n, full):
    """建置產物：*.min.js、dist/、build/ 底下、或 > 1 MB 的單檔（打包 bundle）。"""
    parts = set(os.path.relpath(root).split(os.sep))
    return n.endswith(".min.js") or bool(parts & GENERATED_DIRS) or os.path.getsize(full) > MAX_BYTES


def collect(path, max_files, skip_generated=True):
    files = []
    for root, dirs, names in os.walk(path):
        dirs[:] = [d for d in dirs if d not in S.SKIP_DIRS and not d.startswith(".")]
        for n in names:
            ext = os.path.splitext(n)[1].lower()
            lang = next((l for l, e in S.LANG_EXT.items() if e == ext), None)
            if lang and skip_generated and is_generated(os.path.relpath(root, path), n, os.path.join(root, n)):
                skipped_generated.append(os.path.join(root, n))
                continue
            if lang:
                files.append((os.path.join(root, n), lang))
                if max_files and len(files) >= max_files:
                    return files
    return files


# B70 VM 實測：semgrep-core 每個 worker 建一個 io_uring，總數超過約 40 時 RLIMIT_MEMLOCK（8 MB，hard limit 同）
# 不夠 → "Unix_error: Cannot allocate memory io_uring_queue_init"，semgrep-core exit 2、results 為空。
# EIO_BACKEND=posix 改用 posix I/O 後端即可（實測 -j 128 正常、速度相同）。
SEMGREP_ENV = {**os.environ, "EIO_BACKEND": "posix"}
# 另外實測：此 VM 上 semgrep 的 --jobs 對速度沒有作用（django 300 檔：-j 1 與 -j 32 都約 40 s，兩種 I/O 後端皆同），
# 改用行程層級平行：檔案分片給 N 個獨立 semgrep 行程、各 -j 1（300 檔：8 行程 8.4 s、32 行程 4.5 s，結果相同）。
SEMGREP_JOBS_CAP = 1  # 每個 semgrep 行程的 --jobs；行程數 = --jobs 參數


def _semgrep_once(cfg, part, jobs, lang):
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as t:
        out = t.name
    proc = subprocess.run(T._detect_semgrep_cmd() + cfg + [
        "--no-git-ignore", "--json", "--quiet", "--jobs", str(jobs), "--max-target-bytes", "0",
        "--timeout", "30", "--output", out, *part], capture_output=True, env=SEMGREP_ENV)
    if not os.path.exists(out):
        raise RuntimeError(f"semgrep 失敗 rc={proc.returncode} {proc.stderr[-300:]!r}")
    data = json.load(open(out, encoding="utf-8"))
    os.unlink(out)
    fatal = [e for e in data.get("errors", []) if e.get("type") == "SemgrepError"]
    if fatal:
        # semgrep-core 整體失敗時 results 為空——不可當成「沒有漏洞」
        raise RuntimeError(f"semgrep fatal（{lang}）：{str(fatal[0].get('message'))[:300]}")
    return data


def semgrep_batch(paths, lang, with_official, jobs, chunk=2000):
    """回傳 ({abs_path: [finding…]}, 非致命錯誤數)，finding 欄位與 transport_layer.run_semgrep 相同。
    檔案依大小輪流分片給 ceil(jobs / SEMGREP_JOBS_CAP) 個 semgrep 行程同時跑。"""
    rules = [r for r in T.rule_paths(lang, with_official=with_official)
             if str(r).startswith(("p/", "r/")) or os.path.exists(r)]
    cfg = sum((["--config", str(r)] for r in rules), [])
    nproc = max(1, min(len(paths), -(-jobs // SEMGREP_JOBS_CAP)))
    per = min(jobs, SEMGREP_JOBS_CAP)
    # 依檔案大小輪流分片，平衡各行程負載
    order = sorted(paths, key=lambda p: -os.path.getsize(p))
    shards = [order[k::nproc] for k in range(nproc)]
    parts = [sh[i:i + chunk] for sh in shards for i in range(0, len(sh), chunk) if sh]
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(nproc) as ex:
        datas = list(ex.map(lambda part: _semgrep_once(cfg, part, per, lang), parts))
    out_map = {os.path.abspath(p): [] for p in paths}
    errors = 0
    for data in datas:
        errors += len(data.get("errors", []))
        for r in data.get("results", []):
            extra = r.get("extra", {})
            cwes = T._normalize_cwes(extra.get("metadata", {}).get("cwe"))
            out_map.setdefault(os.path.abspath(r["path"]), []).append({
                "rule_id": r.get("check_id", ""), "cwes": cwes, "cwe": T._pick_primary_cwe(cwes),
                "start_line": r.get("start", {}).get("line"), "end_line": r.get("end", {}).get("line"),
                "message": extra.get("message", ""), "severity": extra.get("severity", ""),
            })
    return out_map, errors


def preprocess(snippet):
    """與 Scanner.classify 相同的前處理。"""
    code = S._strip_comments(snippet) if S.STRIP_COMMENTS else snippet
    if len(code) < 10:
        code = snippet
    return code[:2000]


def infer(enc, devices, batch, model_xml):
    import openvino as ov
    core = ov.Core()
    n = enc["input_ids"].shape[0]
    nb = -(-n // batch)
    pad = nb * batch - n
    ids = np.concatenate([enc["input_ids"], np.ones((pad, SEQ), np.int64)]) if pad else enc["input_ids"]
    am = np.concatenate([enc["attention_mask"], np.ones((pad, SEQ), np.int64)]) if pad else enc["attention_mask"]
    logits = np.zeros((nb * batch, 17), np.float32)
    per_dev = {}

    def run(dev, idxs):
        m = core.read_model(model_xml)
        m.reshape({i.get_any_name(): [batch, SEQ] for i in m.inputs})
        cm = core.compile_model(m, dev, {"PERFORMANCE_HINT": "THROUGHPUT", "CACHE_DIR": OV_CACHE})
        cm.create_infer_request().infer({"input_ids": ids[:batch], "attention_mask": am[:batch]})  # 同步暖機（見 retry.sh）
        q = ov.AsyncInferQueue(cm, cm.get_property("OPTIMAL_NUMBER_OF_INFER_REQUESTS"))

        def cb(req, b):
            logits[b * batch:(b + 1) * batch] = req.get_output_tensor(0).data

        q.set_callback(cb)
        t = time.perf_counter()
        for b in idxs:
            q.start_async({"input_ids": ids[b * batch:(b + 1) * batch],
                           "attention_mask": am[b * batch:(b + 1) * batch]}, b)
        q.wait_all()
        per_dev[dev] = {"batches": len(idxs), "infer_s": round(time.perf_counter() - t, 3)}

    # 編譯不計入推論時間：先各自 compile（在 run 內），以執行緒同時跑
    ths = [threading.Thread(target=run, args=(d, list(range(k, nb, len(devices))))) for k, d in enumerate(devices)]
    t = time.perf_counter()
    for th in ths:
        th.start()
    for th in ths:
        th.join()
    wall = time.perf_counter() - t
    lg = logits[:n]
    e = np.exp(lg - lg.max(axis=1, keepdims=True))
    return e / e.sum(axis=1, keepdims=True), per_dev, wall


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("path")
    ap.add_argument("--devices", default="GPU.0", help="逗號分隔，例如 GPU.0,GPU.1")
    ap.add_argument("--batch", type=int, default=32)
    ap.add_argument("--jobs", type=int, default=64,
                    help="同時執行的 semgrep 行程數（每個 -j 1）")
    ap.add_argument("--max-files", type=int, default=0)
    ap.add_argument("--with-official", action="store_true", help="納入 p/security-audit（預設不納入，同 --no-official）")
    ap.add_argument("--model", default=os.path.join(S.OV_MODEL_DIR, "openvino_model.xml"))
    ap.add_argument("--out")
    ap.add_argument("--log", default="docs/ov_results/b70/e2e.jsonl")
    ap.add_argument("--tag", default="")
    ap.add_argument("--include-generated", action="store_true",
                    help="也掃建置產物（*.min.js、dist/、build/、>1 MB 單檔）；預設略過")
    ap.add_argument("--files-from", help="改用檔案清單（每行一個路徑），忽略 path 的走訪")
    ap.add_argument("--summary", action="store_true", help="結尾印人類可讀摘要（錄影用），不印 JSON 列")
    a = ap.parse_args()
    devices = a.devices.split(",")
    tm = {}

    t = time.perf_counter()
    if a.files_from:
        # 外部給定檔案清單（每行一個路徑），例如 funnel_recompute 用舊報告的排除規則先篩好
        files = []
        for ln in open(a.files_from, encoding="utf-8"):
            p = ln.strip()
            ext = os.path.splitext(p)[1].lower()
            lang = next((l for l, e in S.LANG_EXT.items() if e == ext), None)
            if p and lang:
                files.append((p, lang))
    else:
        files = collect(a.path, a.max_files, not a.include_generated)
    tm["collect_s"] = time.perf_counter() - t
    langs = {}
    for _, l in files:
        langs[l] = langs.get(l, 0) + 1
    stage(f"[1/4] {len(files)} files  {langs}" +
          (f"  (skipped {len(skipped_generated)} generated/minified bundles)" if skipped_generated else ""))
    stage(f"[2/4] Semgrep rules on {a.jobs} CPU processes …")

    t = time.perf_counter()
    findings, sg_err = {}, 0
    for lang in sorted({l for _, l in files}):
        m, e = semgrep_batch([p for p, l in files if l == lang], lang, a.with_official, a.jobs)
        findings.update(m)
        sg_err += e
    tm["semgrep_s"] = time.perf_counter() - t
    stage(f"      {sum(len(v) for v in findings.values())} Semgrep hits in {tm['semgrep_s']:.1f} s")

    # extract：注入 Semgrep 結果，沿用 process_all
    cur = {"f": None}
    T.run_semgrep = lambda code, language, rules_path=None: findings.get(cur["f"], [])
    t = time.perf_counter()
    codes, snippets, loc = {}, [], 0
    for p, lang in files:
        try:
            code = open(p, encoding="utf-8", errors="ignore").read()
        except Exception:
            continue
        codes[p] = code
        loc += code.count("\n") + 1
        cur["f"] = os.path.abspath(p)
        for it in S.process_all(code, lang, with_official=a.with_official)["to_codebert"]:
            snippets.append(it["snippet"])
    tm["extract_s"] = time.perf_counter() - t
    stage(f"[3/4] CodeBERT INT8 on {', '.join(devices)}: {len(set(snippets))} unique functions …")

    # codebert：一次 tokenize、批次推論
    from transformers import AutoTokenizer
    tok = AutoTokenizer.from_pretrained(S.BASE_MODEL)
    uniq = list(dict.fromkeys(snippets))
    t = time.perf_counter()
    pre = [preprocess(s) for s in uniq]
    enc = tok(pre, max_length=SEQ, padding="max_length", truncation=True, return_tensors="np") if pre else None
    tm["tokenize_s"] = time.perf_counter() - t
    probs, per_dev, wall = (infer(dict(enc), devices, a.batch, a.model) if pre else (np.zeros((0, 17)), {}, 0.0))
    tm["codebert_s"] = wall
    stage(f"      classified in {wall:.2f} s ({len(uniq) / wall if wall else 0:.0f} functions/s)")
    stage("[4/4] verdicts (Semgrep × CodeBERT) …")
    pred = {s: (int(pr.argmax()), float(pr.max())) for s, pr in zip(uniq, probs)}

    # verdict：沿用 Scanner.scan_code，classify 改查表
    sc = S.Scanner(use_model=False, with_official=a.with_official)
    sc.model = object()  # 讓 scan_code 走模型分支

    def classify(snippet, language=None):
        lbl, conf = pred[snippet]
        return lbl, S.LABEL_NAMES.get(lbl, str(lbl)), conf

    sc.classify = classify
    t = time.perf_counter()
    results = []
    for p, lang in files:
        if p not in codes:
            continue
        cur["f"] = os.path.abspath(p)
        results.append(sc.scan_code(codes[p], lang, p))
    tm["verdict_s"] = time.perf_counter() - t
    total = sum(tm.values())

    cnt = {k: sum(len(r[k]) for r in results) for k in ("confirmed", "disputed", "filtered", "engine_only", "skipped")}
    import openvino as ov
    row = {"tag": a.tag, "repo": os.path.abspath(a.path), "host": socket.gethostname(), "ov_version": ov.get_version(),
           "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "devices": devices, "batch": a.batch,
           "semgrep_jobs": a.jobs, "with_official": a.with_official,
           "files": len(codes), "loc": loc, "skipped_generated": len(skipped_generated),
           "include_generated": a.include_generated, "semgrep_hits": sum(len(v) for v in findings.values()),
           "semgrep_errors": sg_err, "snippets": len(snippets), "unique_snippets": len(uniq),
           **{k: round(v, 2) for k, v in tm.items()}, "total_s": round(total, 2),
           "codebert_fps": round(len(uniq) / wall, 1) if wall else None, "per_device": per_dev, "verdicts": cnt}
    if a.summary:
        v = cnt
        judged = v["confirmed"] + v["disputed"] + v["filtered"]
        print(f"\n\033[1m{len(codes):,} files · {loc:,} lines reviewed in {total:.1f} s\033[0m  "
              f"(Semgrep {tm['semgrep_s']:.1f} s on {a.jobs} CPU processes · CodeBERT {tm['codebert_s']:.1f} s on {' + '.join(devices)})")
        print(f"  {row['semgrep_hits']:,} Semgrep hits → {judged:,} judged by CodeBERT")
        print(f"  \033[91m{v['confirmed']:,} confirmed\033[0m · \033[93m{v['disputed']:,} for review\033[0m · "
              f"\033[92m{v['filtered']:,} suppressed by CodeBERT as likely false positives ({v['filtered'] / judged * 100 if judged else 0:.0f}%)\033[0m")
    else:
        print(json.dumps(row, ensure_ascii=False))
    if a.log:
        os.makedirs(os.path.dirname(a.log), exist_ok=True)
        with open(a.log, "a", encoding="utf-8") as f:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")
    if a.out:
        json.dump({"model": a.model, "files_scanned": len(codes), "elapsed_sec": round(total, 2), "results": results},
                  open(a.out, "w", encoding="utf-8"), ensure_ascii=False, indent=1)


if __name__ == "__main__":
    main()
