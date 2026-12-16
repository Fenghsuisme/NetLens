# -*- coding: utf-8 -*-
"""
netlens_server.py — NetLens 審查服務（常駐；模型只載入一次，多個使用者共用 B70）。

一個專案進來 → 三條線同時跑：
  ① 環境檢測    version_check（執行環境版本：CVE / KEV / EOL）                 CPU
  ② 程式碼檢測  Semgrep 選點（CPU）→ CodeBERT INT8 判斷（--codebert-device）
  ③ 惡意套件檢測 supply_chain（惡意套件、仿冒名稱、已知漏洞套件）              CPU
  → 修復：程式碼檢測確認的問題，交給 LLM（預設 Qwen2.5-Coder-7B INT4，--llm-device）產生修補建議。
     所有使用者的修復請求進同一個 continuous batching 排程，一起分享 GPU。

兩種使用方式，同一支程式：
  地端（企業自己有 B70）：python scripts/ov/b70/netlens_server.py                     → 只聽 127.0.0.1
  雲端（呼叫我們的 B70）：NETLENS_TOKEN=... python scripts/ov/b70/netlens_server.py --host 0.0.0.0
                           （對外必須設定 token；用戶端帶 Authorization: Bearer <token>）
資源配置（見 /api/status）：
  雙卡：--codebert-device GPU.0 --llm-device GPU.1（預設；偵測與修復互不搶）
  單卡：--codebert-device GPU.0 --llm-device GPU.0
  --max-jobs 同時處理幾個專案（其餘排隊）· --semgrep-slots 同時幾個 Semgrep · --fix-per-job 每個專案最多修幾題

API：
  POST /api/scan?fix=5        body = 專案的 tar.gz → {"job": id}
  GET  /api/jobs/<id>         進度與報告
  GET  /api/status            服務與資源狀態（排隊數、各卡負責什麼、累計忙碌時間）
"""
import argparse
import io
import json
import os
import queue
import shutil
import sys
import tarfile
import tempfile
import threading
import time
import traceback
import uuid
from concurrent.futures import Future
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "llm_demo"))
import scan_repo as SR  # noqa: E402  （會 chdir 到 reviewer/）
from netlens import CodeBERT  # noqa: E402
from llm_prompt import SYSTEM, PLAYBOOK, PROMPT, cwe_of, fixed_code  # noqa: E402

S, T = SR.S, SR.T
import version_check.cli as VC  # noqa: E402
import supply_chain.cli as SC  # noqa: E402

LANG_NAME = {"python": "python", "javascript": "javascript", "php": "php", "java": "java"}
T0 = time.time()
os.environ["PATH"] = os.path.dirname(sys.executable) + os.pathsep + os.environ.get("PATH", "")  # venv 內的 semgrep


def log(msg):
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", file=sys.stderr, flush=True)


# ── 修復引擎：GPU 上一個 ContinuousBatchingPipeline，所有使用者共用 ─────────────
class FixEngine:
    def __init__(self, model, device, kv_gb, max_new, max_inflight):
        import openvino_genai as ov_genai
        self.g = ov_genai
        t = time.time()
        sc = ov_genai.SchedulerConfig()
        sc.cache_size = kv_gb
        props = {"CACHE_DIR": os.path.expanduser("~/work/ov_cache")}
        if device.startswith("GPU"):  # GPU 專用設定；CPU 用 OpenVINO 預設（對照實驗才公平）
            props["DYNAMIC_QUANTIZATION_GROUP_SIZE"] = "0"
        self.pipe = ov_genai.ContinuousBatchingPipeline(model, sc, device, props)
        self.tok = self.pipe.get_tokenizer()
        self.cfg = ov_genai.GenerationConfig()
        self.cfg.max_new_tokens, self.cfg.do_sample, self.cfg.apply_chat_template = max_new, False, False
        self.load_s = round(time.time() - t, 1)
        self.q = queue.Queue()
        self.max_inflight = max_inflight
        self.retried = 0
        self.running = 0
        self.done = 0
        self.busy = 0.0
        self.tokens = 0
        threading.Thread(target=self._loop, daemon=True).start()

    def submit(self, prompt):
        f = Future()
        self.q.put((self.tok.apply_chat_template([{"role": "system", "content": SYSTEM}, {"role": "user", "content": prompt}],
                                                 add_generation_prompt=True), f, 0))
        return f

    def _loop(self):
        handles, rid = [], 0
        while True:
            try:  # 新請求隨時加入正在跑的批次（continuous batching），但同時最多 max_inflight 個
                while len(handles) < self.max_inflight:
                    p, f, tries = self.q.get(timeout=0.05 if not handles else 0)
                    rid += 1
                    handles.append((self.pipe.add_request(rid, p, self.cfg), p, f, tries))
            except queue.Empty:
                pass
            if not handles:
                continue
            t = time.time()
            self.running = len(handles)
            self.pipe.step()
            self.busy += time.time() - t
            keep = []
            for h, p, f, tries in handles:
                if h.get_status() == self.g.GenerationStatus.FINISHED:
                    ids = h.read_all()[0].generated_ids
                    txt = self.tok.decode(ids, skip_special_tokens=True)
                    if "!" * 20 in txt and tries < 2:  # 12/3 實測：同卡 100 個請求時 63% 生成到一半變 "!!!!" → 重跑
                        self.retried += 1
                        self.q.put((p, f, tries + 1))
                        continue
                    self.tokens += len(ids)
                    self.done += 1
                    f.set_result(txt)
                else:
                    keep.append((h, p, f, tries))
            handles = keep
            self.running = len(handles)


# ── 每張卡一個修復行程 ──────────────────────────────────────────────────
# 12/3 實測：兩張卡的 ContinuousBatchingPipeline 放在同一個 Python 行程，step() 會互相等待
# （合計 1,076 tok/s ≈ 單卡 1,100）；各自一個行程則 1,102 + 1,103 = 2,205 tok/s。
def _engine_main(model, device, kv_gb, max_new, max_inflight, inq, outq):
    e = FixEngine(model, device, kv_gb, max_new, max_inflight)
    outq.put(("ready", e.load_s))

    def stats():
        while True:
            outq.put(("stats", {"running": e.running, "queued": e.q.qsize(), "done": e.done, "busy": e.busy,
                                "tokens": e.tokens, "retried": e.retried}))
            time.sleep(0.5)

    threading.Thread(target=stats, daemon=True).start()
    while True:
        rid, prompt = inq.get()
        e.submit(prompt).add_done_callback(lambda f, rid=rid: outq.put(("done", rid, f.result())))


class _QLen:
    def __init__(self, fn):
        self.qsize = fn


class ProcEngine:
    """與 FixEngine 相同的介面（submit → Future、running / done / busy / tokens / retried），實際在獨立行程裡跑。"""

    def __init__(self, model, device, kv_gb, max_new, max_inflight):
        import multiprocessing as mp
        ctx = mp.get_context("spawn")
        self.inq, self.outq = ctx.Queue(), ctx.Queue()
        self.proc = ctx.Process(target=_engine_main, args=(model, device, kv_gb, max_new, max_inflight, self.inq, self.outq),
                                daemon=True)
        self.proc.start()
        kind, self.load_s = self.outq.get()
        self.max_inflight = max_inflight
        self.futs, self.rid, self.lock = {}, 0, threading.Lock()
        self.running = self.done = self.tokens = self.retried = 0
        self.busy = 0.0
        self.q = _QLen(lambda: max(0, len(self.futs) - self.running))  # 送出但還沒開始生成的
        threading.Thread(target=self._reader, daemon=True).start()

    def submit(self, prompt):
        f = Future()
        with self.lock:
            self.rid += 1
            self.futs[self.rid] = f
            rid = self.rid
        self.inq.put((rid, prompt))
        return f

    def _reader(self):
        while True:
            m = self.outq.get()
            if m[0] == "done":
                with self.lock:
                    f = self.futs.pop(m[1])
                f.set_result(m[2])
            elif m[0] == "stats":
                for k, v in m[1].items():
                    if k != "queued":
                        setattr(self, k, v)


# ── CPU 工作（行程池執行，避開 Python GIL：多人同時用時三條線的 CPU 部分才能真正平行）─────────────
def env_lane(root):
    r = VC.run(root, mode="manual", use_runtime=False)
    out = []
    for L in r.get("languages", []):
        d, asm = L.get("detect", {}), L.get("assessment", {})
        ci = asm.get("cycle_info") or {}
        out.append({"language": d.get("language"), "version": d.get("version"), "evidence": d.get("evidence"),
                    "constraint": d.get("constraint"), "cycle": ci.get("cycle"), "eol": ci.get("eol"),
                    "latest": ci.get("latest"), "supported": ci.get("supported"),
                    "cve_count": len(asm.get("cves", [])),
                    "level": asm.get("level"), "reasons": asm.get("reasons", [])[:4],
                    "kev_cves": [c["id"] for c in asm.get("cves", []) if c.get("kev")][:5],
                    "upgrade_options": {k: {"version": o.get("version"), "code_changes_needed": o.get("hits"),
                                            "manual_review_items": o.get("manual_changes")}
                                        for k, o in (L.get("compat") or {}).get("by_option", {}).items()}})
    return {"runtimes": out}


def supply_lane(root):
    r = SC.scan(root)
    fs = r.get("findings", [])
    for f in fs:
        if os.path.isabs(str(f.get("file", ""))):
            f["file"] = os.path.relpath(f["file"], root)
    return {"manifests": r.get("manifests"), "packages": r.get("packages"),
            "counts": {k: sum(1 for f in fs if f.get("kind") == k) for k in ("malicious", "typosquat", "vulnerable")},
            "findings": fs}


_CUR = {"m": {}, "f": None}


def _patch():
    T.run_semgrep = lambda code, language, rules_path=None: _CUR["m"].get(_CUR["f"], [])


def code_detect(root, semgrep_jobs):
    """Semgrep（各語言同時）→ 抽出要給 CodeBERT 的函式"""
    _patch()
    files = SR.collect(root, 0, True)
    langs = sorted({l for _, l in files})
    sg = {}

    def run_sg(lang):
        sg[lang] = SR.semgrep_batch([p for p, l in files if l == lang], lang, False, semgrep_jobs)[0]

    ths = [threading.Thread(target=run_sg, args=(l,)) for l in langs]
    for th in ths:
        th.start()
    for th in ths:
        th.join()
    snips, loc = [], 0
    for p, lang in files:
        try:
            code = open(p, encoding="utf-8", errors="ignore").read()
        except Exception:
            continue
        loc += code.count("\n") + 1
        _CUR.update(m=sg.get(lang, {}), f=os.path.abspath(p))
        snips += [it["snippet"] for it in S.process_all(code, lang, with_official=False)["to_codebert"]]
    return {"files": files, "sg": sg, "snippets": list(dict.fromkeys(snips)), "loc": loc}


def code_judge(root, files, sg, pred):
    """CodeBERT 結果 + 規則 → confirmed / disputed / filtered …"""
    _patch()
    sc = S.Scanner(use_model=False, with_official=False)
    sc.model = object()
    sc.classify = lambda snip, language=None: (pred[snip][0], S.LABEL_NAMES.get(pred[snip][0], str(pred[snip][0])), pred[snip][1])
    res = []
    for p, lang in files:
        try:
            code = open(p, encoding="utf-8", errors="ignore").read()
        except Exception:
            continue
        _CUR.update(m=sg.get(lang, {}), f=os.path.abspath(p))
        r = sc.scan_code(code, lang, p)
        r["file"] = os.path.relpath(p, root)
        res.append(r)
    findings = []
    for r in res:
        for b in ("confirmed", "disputed", "engine_only"):
            for h in r[b]:
                findings.append({"file": r["file"], "language": r["language"], "line": int(h.get("line") or 0), "verdict": b,
                                 "cwe": h.get("engine_cwe") or h.get("cwe"),
                                 "category": h.get("engine_category_zh") or h.get("category_zh") or h.get("cwe"),
                                 "category_en": h.get("engine_category") or h.get("category"),
                                 "rule": h.get("engine_rule") or h.get("rule"),
                                 "confidence": round(float(h.get("model_conf") or 0), 3) or None,
                                 "snippet": h.get("snippet")})
    order = {"confirmed": 0, "disputed": 1, "engine_only": 2}
    findings.sort(key=lambda f: (order[f["verdict"]], -(f["confidence"] or 0)))
    return {"counts": {b: sum(1 for f in findings if f["verdict"] == b) for b in order},
            "filtered_by_codebert": sum(len(r["filtered"]) for r in res), "findings": findings}


# ── 服務狀態 ───────────────────────────────────────────────────────────────
class Service:
    def __init__(self, a):
        self.a = a
        self.jobs = {}
        self.pending = queue.Queue()
        self.active = 0
        self.lock = threading.Lock()
        self.cb_lock = threading.Lock()
        import multiprocessing as mp
        from concurrent.futures import ProcessPoolExecutor
        self.pool = ProcessPoolExecutor(a.cpu_workers, mp_context=mp.get_context("spawn"))
        for f in [self.pool.submit(time.sleep, 0) for _ in range(a.cpu_workers)]:  # 預先啟動
            f.result()
        log(f"CodeBERT INT8 → {a.codebert_device}")
        self.cb = CodeBERT(a.codebert_device, os.path.join(S.OV_MODEL_DIR, "openvino_model.xml"))
        self.engines = []
        if a.llm_device != "none":  # 可多張卡各跑一份修復模型（例如 GPU.0,GPU.1），請求分給比較閒的那張
            for dev in a.llm_device.split(","):
                log(f"修復模型 {os.path.basename(a.llm.rstrip('/'))} → {dev}")
                E = FixEngine if a.llm_same_process else ProcEngine
                e = E(os.path.expanduser(a.llm), dev, a.kv_gb, a.max_new_tokens, a.llm_max_inflight)
                e.device = dev
                self.engines.append(e)
                log(f"修復模型就緒（{e.load_s} s）")
        self.fix = self.engines[0] if self.engines else None
        for _ in range(a.max_jobs):
            threading.Thread(target=self._worker, daemon=True).start()

    # ---- 排程 ----
    def submit(self, tar_bytes, fix_n, name):
        jid = uuid.uuid4().hex[:10]
        self.jobs[jid] = {"job": jid, "name": name, "status": "queued", "submitted": time.time(), "fix_n": fix_n,
                          "lanes": {k: {"state": "waiting"} for k in ("env", "code", "supply", "fix")}}
        self.pending.put((jid, tar_bytes))
        return jid

    def _worker(self):
        while True:
            jid, data = self.pending.get()
            with self.lock:
                self.active += 1
            try:
                self._run(jid, data)
            except Exception as e:
                self.jobs[jid].update(status="error", error=f"{e}", trace=traceback.format_exc()[-2000:])
            finally:
                with self.lock:
                    self.active -= 1

    def _run(self, jid, data):
        job = self.jobs[jid]
        job.update(status="running", started=time.time())
        tmp = tempfile.mkdtemp(prefix="netlens_job_")
        try:
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tf:
                tf.extractall(tmp, filter="data")  # 不信任的上傳：擋絕對路徑、../、裝置檔
            lanes = job["lanes"]

            def lane(name, fn):
                lanes[name].update(state="running", t0=time.time())
                try:
                    lanes[name]["result"] = fn(tmp)
                    lanes[name]["state"] = "done"
                except Exception as e:
                    lanes[name].update(state="error", error=str(e), trace=traceback.format_exc()[-1500:])
                lanes[name]["elapsed_s"] = round(time.time() - lanes[name].pop("t0"), 2)

            th = [threading.Thread(target=lane, args=(n, f)) for n, f in
                  (("env", lambda r: self.pool.submit(env_lane, r).result()), ("code", self._code),
                   ("supply", lambda r: self.pool.submit(supply_lane, r).result()))]
            for t in th:
                t.start()
            th[1].join()  # 程式碼檢測一結束就開始修復（不等另外兩條線）
            if lanes["code"]["state"] == "done" and self.fix and job["fix_n"] > 0:
                lane("fix", lambda _: self._fix(lanes["code"]["result"], job["fix_n"]))
            else:
                lanes["fix"]["state"] = "skipped"
            for t in th:
                t.join()
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
        job.update(status="done", finished=time.time(), total_s=round(time.time() - job["started"], 2),
                   wait_s=round(job["started"] - job["submitted"], 2))

    # ---- ② 程式碼檢測：Semgrep + 抽函式（CPU 行程池）→ CodeBERT（本行程，GPU）→ 判定（CPU 行程池）----
    def _code(self, root):
        t = time.time()
        d = self.pool.submit(code_detect, root, self.a.semgrep_jobs).result()
        sg_s = time.time() - t
        t = time.time()
        with self.cb_lock:  # 同一張卡上的 CodeBERT 由各專案輪流用（每次一整批）
            probs = self.cb(d["snippets"])
        cb_s = time.time() - t
        pred = {sn: (int(pr.argmax()), float(pr.max())) for sn, pr in zip(d["snippets"], probs)}
        out = self.pool.submit(code_judge, root, d["files"], d["sg"], pred).result()
        out.update(files=len(d["files"]), loc=d["loc"], functions_to_codebert=len(d["snippets"]),
                   semgrep_s=round(sg_s, 2), codebert_s=round(cb_s, 3))
        return out

    # ---- 修復：確認的問題交給 LLM ----
    def _fix(self, code_res, n):
        cand, seen = [], set()
        for f in code_res["findings"]:
            # 同一個位置只修一次（例如 CWE-77 與 CWE-78 同時命中同一行）
            if f["verdict"] == "confirmed" and f.get("snippet") and (f["file"], f["line"]) not in seen:
                seen.add((f["file"], f["line"]))
                cand.append(f)
        cand = cand[:n]
        futs = []
        for f in cand:
            prompt = PROMPT.format(file=f["file"], line=f["line"], category=f"{f['category_en']} ({f['cwe']})",
                                   semgrep_rule=f["rule"], guideline=PLAYBOOK.get(f["cwe"], "OWASP best practice"),
                                   language=LANG_NAME.get(f["language"], f["language"]), code=f["snippet"].rstrip() + "\n")
            eng = min(self.engines, key=lambda e: e.running + e.q.qsize())
            futs.append((f, eng.submit(prompt), time.time()))
        out = []
        for f, fu, t in futs:
            txt = fu.result()
            exp = txt.split("### Fixed code")[0].replace("### Explanation", "").strip()
            out.append({"file": f["file"], "line": f["line"], "cwe": f["cwe"], "category": f["category"],
                        "explanation": exp, "fixed_code": fixed_code(txt), "latency_s": round(time.time() - t, 2)})
            if os.environ.get("NETLENS_DEBUG_RAW"):  # 只供量測（截斷分析）；預設不回傳原始輸出
                out[-1]["raw"] = txt
        return {"fixes": out}

    def status(self):
        a = self.a
        return {"uptime_s": round(time.time() - T0), "mode": "cloud" if a.host not in ("127.0.0.1", "localhost", "::1") else "on-prem",
                "devices": {"cpu": f"CPU 行程池 {a.cpu_workers}（環境、套件、Semgrep 每次 {a.semgrep_jobs} 行程、規則判定）",
                            "codebert": f"{a.codebert_device}（INT8）",
                            "fix_llm": f"{a.llm_device}（{os.path.basename(a.llm.rstrip('/'))}）" if self.fix else "無"},
                "jobs": {"active": self.active, "queued": self.pending.qsize(), "max_parallel": a.max_jobs,
                         "done": sum(1 for j in self.jobs.values() if j["status"] == "done")},
                "codebert_busy_s": round(self.cb.busy, 2),
                "fix_llm": {"max_inflight": sum(e.max_inflight for e in self.engines),
                            "retried_garbled": sum(e.retried for e in self.engines), "running": sum(e.running for e in self.engines),
                            "queued": sum(e.q.qsize() for e in self.engines), "done": sum(e.done for e in self.engines),
                            "busy_s": round(sum(e.busy for e in self.engines), 1), "tokens": sum(e.tokens for e in self.engines),
                            "per_device": {e.device: {"running": e.running, "queued": e.q.qsize(), "done": e.done, "busy_s": round(e.busy, 1)}
                                           for e in self.engines}} if self.engines else None,
                "config": {"host": a.host, "codebert_device": a.codebert_device,
                           "llm_devices": [e.device for e in self.engines],
                           "llm_model": os.path.basename(a.llm.rstrip("/")) if self.engines else None,
                           "cpu_workers": a.cpu_workers, "semgrep_jobs": a.semgrep_jobs, "max_jobs": a.max_jobs,
                           "fix_per_job": a.fix_per_job, "llm_max_inflight": a.llm_max_inflight,
                           "hardware": os.environ.get("NETLENS_HW_LABEL", "")},
                "cpu_percent": _cpu_percent()}

    def job_list(self):
        keep = ("job", "name", "status", "submitted", "total_s", "wait_s")
        out = []
        for j in sorted(self.jobs.values(), key=lambda j: -j["submitted"])[:50]:
            s = {k: j.get(k) for k in keep}
            s["lanes"] = {k: v.get("state") for k, v in j["lanes"].items()}
            out.append(s)
        return out


def _cpu_percent():
    try:
        import psutil
        return psutil.cpu_percent(interval=None)
    except Exception:
        return None


CONSOLE = os.path.join(HERE, "console")
CTYPES = {".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8",
          ".svg": "image/svg+xml", ".png": "image/png", ".woff2": "font/woff2"}


def make_handler(svc, token):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, code, obj):
            b = json.dumps(obj, ensure_ascii=False, default=str).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)

        def _auth(self):
            if token and self.headers.get("Authorization", "") != f"Bearer {token}":
                self._send(401, {"error": "unauthorized"})
                return False
            return True

        def _static(self, path):
            # 網頁主控台（不含資料；資料仍走需要 token 的 /api/*）
            rel = "index.html" if path in ("/", "/console", "/console/") else path.removeprefix("/console/")
            full = os.path.realpath(os.path.join(CONSOLE, rel))
            if not full.startswith(os.path.realpath(CONSOLE) + os.sep) or not os.path.isfile(full):
                return self._send(404, {"error": "not found"})
            b = open(full, "rb").read()
            self.send_response(200)
            self.send_header("Content-Type", CTYPES.get(os.path.splitext(full)[1], "application/octet-stream"))
            self.send_header("Content-Length", str(len(b)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(b)

        def do_GET(self):
            u = urlparse(self.path)
            if not u.path.startswith("/api/"):
                return self._static(u.path)
            if not self._auth():
                return
            if u.path == "/api/jobs":
                return self._send(200, svc.job_list())
            if u.path == "/api/status":
                return self._send(200, svc.status())
            if u.path.startswith("/api/jobs/"):
                j = svc.jobs.get(u.path.rsplit("/", 1)[-1])
                return self._send(200, j) if j else self._send(404, {"error": "no such job"})
            self._send(404, {"error": "not found"})

        def do_POST(self):
            if not self._auth():
                return
            u = urlparse(self.path)
            if u.path != "/api/scan":
                return self._send(404, {"error": "not found"})
            n = int(self.headers.get("Content-Length", "0"))
            if n <= 0 or n > svc.a.max_upload_mb * 2 ** 20:
                return self._send(413, {"error": f"upload must be 1 B – {svc.a.max_upload_mb} MB"})
            q = parse_qs(u.query)
            fix_n = min(int(q.get("fix", [svc.a.fix_per_job])[0]), svc.a.fix_per_job)
            self._send(202, {"job": svc.submit(self.rfile.read(n), fix_n, q.get("name", [""])[0])})
    return H


def main():
    ap = argparse.ArgumentParser(description="NetLens 審查服務（地端 / 雲端同一支）")
    ap.add_argument("--host", default="127.0.0.1", help="地端預設只聽本機；雲端用 0.0.0.0（必須設 NETLENS_TOKEN）")
    ap.add_argument("--port", type=int, default=8787)
    ap.add_argument("--codebert-device", default="GPU.0")
    ap.add_argument("--llm-device", default="GPU.1", help="修復模型放哪張卡；多張用逗號（GPU.0,GPU.1）；none = 不做修復")
    ap.add_argument("--llm", default="~/models/ov/qwen2.5-coder-7b-int4-ov")
    ap.add_argument("--kv-gb", type=int, default=12)
    ap.add_argument("--max-new-tokens", type=int, default=600)
    ap.add_argument("--llm-max-inflight", type=int, default=24,
                    help="同一張卡同時生成的修復請求上限（12/3 實測 7B：50 個時 1/50 亂碼、100 個時 63/100 亂碼），其餘排隊")
    ap.add_argument("--llm-same-process", action="store_true", help="修復模型放在服務主行程（舊做法；多張卡時會互相等待）")
    ap.add_argument("--max-jobs", type=int, default=16, help="同時處理幾個專案")
    ap.add_argument("--cpu-workers", type=int, default=128, help="CPU 行程池大小（環境 / 套件 / Semgrep / 判定）")
    ap.add_argument("--semgrep-jobs", type=int, default=8, help="每個 Semgrep 幾個行程")
    ap.add_argument("--fix-per-job", type=int, default=5)
    ap.add_argument("--max-upload-mb", type=int, default=200)
    a = ap.parse_args()
    token = os.environ.get("NETLENS_TOKEN", "")
    if a.host not in ("127.0.0.1", "localhost", "::1") and not token:
        ap.error("對外開放（--host 非本機）必須設定環境變數 NETLENS_TOKEN")
    svc = Service(a)
    ThreadingHTTPServer.request_queue_size = 256  # 預設 5：多人同時上傳會被 reset
    ThreadingHTTPServer.daemon_threads = True
    srv = ThreadingHTTPServer((a.host, a.port), make_handler(svc, token))
    log(f"NetLens 服務就緒：http://{a.host}:{a.port}（{'雲端模式，需 token' if token else '地端模式'}）")
    srv.serve_forever()


if __name__ == "__main__":
    main()
