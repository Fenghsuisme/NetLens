# -*- coding: utf-8 -*-
"""
cost_bench.py — 成本實測（NetLens_成本實測_交接.md）：在「產品等級」的硬體條件下量每台能服務幾人。

每個情境：用 taskset 限 CPU 核心啟動一支獨立的 netlens_server → warm-up（不計）→ 依序 N 個使用者同時送專案
（三條線 + 修復 3 題）→ 同時取樣 CPU（只算允許的核心）、主機 RAM、服務行程樹 RSS、每張卡功耗 / VRAM（xpu-smi）。
不改產品邏輯，只改啟動參數（裝置、行程池大小、限核）。

  python scripts/ov/b70/cost_bench.py --scenario P1 --cpus 0-15 --cpu-workers 16 --codebert-device GPU.0 --llm-device GPU.0
  python scripts/ov/b70/cost_bench.py --scenario P4 --cpus 0-7 --cpu-workers 8 --codebert-device CPU --llm-device none --fix 0
"""
import argparse
import collections
import json
import os
import signal
import statistics
import subprocess
import sys
import threading
import time

import psutil

HERE = os.path.dirname(os.path.abspath(__file__))
REVIEWER = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, HERE)
from netlens_client import call, pack  # noqa: E402


def pct(xs, p):
    xs = sorted(xs)
    if not xs:
        return None
    return round(xs[min(len(xs) - 1, int(round(p / 100 * (len(xs) - 1))))], 2)


def cpu_list(spec):
    out = []
    for part in spec.split(","):
        a, _, b = part.partition("-")
        out += list(range(int(a), int(b or a) + 1))
    return out


class Sampler:
    """每秒取樣：允許核心的 CPU 使用率、主機 RAM、服務行程樹 RSS、各卡功耗 / VRAM。"""

    def __init__(self, cpus, server_pid, devices=(0, 1)):
        self.cpus, self.pid, self.devices = cpus, server_pid, devices
        self.cpu, self.ram, self.rss = [], [], []
        self.gpu = {d: [] for d in devices}  # (power W, vram GB)
        self.stop = threading.Event()
        self.procs = []

    def _xpu(self, dev):
        p = subprocess.Popen(["xpu-smi", "dump", "--device", str(dev), "--metrics", "m,p", "--interval", "1"],
                             stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        self.procs.append(p)
        hdr = None
        for line in p.stdout:
            if self.stop.is_set():
                break
            cols = [c.strip() for c in line.split(",")]
            if cols[0] == "Timestamp":
                hdr = cols
                continue
            if hdr and len(cols) == len(hdr):
                try:
                    self.gpu[dev].append((float(cols[hdr.index("power.draw (W)")]),
                                          float(cols[hdr.index("memory.used (MiB)")]) / 1024))
                except ValueError:
                    pass

    def _host(self):
        psutil.cpu_percent(percpu=True)
        while not self.stop.wait(1.0):
            per = psutil.cpu_percent(percpu=True)
            self.cpu.append(sum(per[c] for c in self.cpus) / len(self.cpus))
            self.ram.append(psutil.virtual_memory().used / 2 ** 30)
            try:
                pr = psutil.Process(self.pid)
                self.rss.append(sum(x.memory_info().rss for x in [pr] + pr.children(recursive=True)) / 2 ** 30)
            except psutil.Error:
                pass

    def __enter__(self):
        self.th = [threading.Thread(target=self._host, daemon=True)] + \
                  [threading.Thread(target=self._xpu, args=(d,), daemon=True) for d in self.devices]
        for t in self.th:
            t.start()
        return self

    def __exit__(self, *e):
        self.stop.set()
        for p in self.procs:
            p.terminate()

    def summary(self):
        r = lambda x, n=1: round(x, n) if x is not None else None
        g = {d: v for d, v in self.gpu.items()}
        return {"cpu_util_avg": r(statistics.mean(self.cpu)) if self.cpu else None, "cpu_util_peak": r(max(self.cpu)) if self.cpu else None,
                "gpu_power_avg_w": [r(statistics.mean(p for p, _ in g[d])) if g[d] else None for d in self.devices],
                "gpu_power_peak_w": [r(max(p for p, _ in g[d])) if g[d] else None for d in self.devices],
                "vram_peak_gb": [r(max(v for _, v in g[d]), 2) if g[d] else None for d in self.devices],
                "ram_host_peak_gb": r(max(self.ram)) if self.ram else None,
                "ram_server_tree_peak_gb": r(max(self.rss), 2) if self.rss else None,
                "samples": len(self.cpu)}


def run_users(server, data, n, fix):
    res = [None] * n

    def user(i):
        t = time.time()
        try:
            jid = call(server, f"/api/scan?fix={fix}&name=user{i}", data)["job"]
            while True:
                j = call(server, f"/api/jobs/{jid}")
                if j["status"] in ("done", "error"):
                    break
                time.sleep(0.25)
        except Exception as e:
            j = {"status": "error", "error": str(e)}
        j["e2e_s"] = time.time() - t
        res[i] = j

    t0 = time.time()
    th = [threading.Thread(target=user, args=(i,)) for i in range(n)]
    for t in th:
        t.start()
    for t in th:
        t.join()
    return res, time.time() - t0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--scenario", required=True)
    ap.add_argument("--cpus", default="", help="taskset 核心清單，例如 0-15；空 = 不限")
    ap.add_argument("--cpu-workers", type=int, default=16)
    ap.add_argument("--codebert-device", default="GPU.0")
    ap.add_argument("--llm-device", default="GPU.1")
    ap.add_argument("--max-jobs", type=int, default=64)
    ap.add_argument("--project", default=os.path.expanduser("~/work/demo-3lane"))
    ap.add_argument("--users", default="1,10,25,40,80")
    ap.add_argument("--fix", type=int, default=3)
    ap.add_argument("--port", type=int, default=8790)
    ap.add_argument("--idle", action="store_true", help="服務就緒後先量 20 s 閒置")
    ap.add_argument("--stop-p95", type=float, default=180)
    ap.add_argument("--server-args", default="", help="額外傳給 netlens_server.py 的參數，例如 '--fix-per-job 12'")
    ap.add_argument("--tag", default="")
    ap.add_argument("--out", default="docs/ov_results/b70/service/cost/cost_runs.jsonl")
    a = ap.parse_args()
    os.chdir(REVIEWER)
    os.makedirs(os.path.dirname(a.out), exist_ok=True)
    rawdir = os.path.join(os.path.dirname(a.out), "raw")
    os.makedirs(rawdir, exist_ok=True)
    cpus = cpu_list(a.cpus) if a.cpus else list(range(psutil.cpu_count()))
    server = f"http://127.0.0.1:{a.port}"
    cmd = ([ "taskset", "-c", a.cpus] if a.cpus else []) + [sys.executable, "scripts/ov/b70/netlens_server.py", "--port", str(a.port),
           "--codebert-device", a.codebert_device, "--llm-device", a.llm_device, "--cpu-workers", str(a.cpu_workers),
           "--max-jobs", str(a.max_jobs)] + a.server_args.split()
    tag = a.tag or a.scenario
    log = open(os.path.join(rawdir, f"server_{tag}.log"), "w")
    print("啟動：", " ".join(cmd), flush=True)
    srv = subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
    try:
        t = time.time()
        while True:
            try:
                st = call(server, "/api/status")
                break
            except Exception:
                if srv.poll() is not None or time.time() - t > 900:
                    raise SystemExit(f"服務沒起來，見 {log.name}")
                time.sleep(2)
        ready_s = round(time.time() - t, 1)
        print(f"服務就緒 {ready_s} s", flush=True)
        data, nfiles = pack(a.project)
        idle = None
        if a.idle:
            with Sampler(cpus, srv.pid) as s:
                time.sleep(20)
            sm = s.summary()
            idle = {"gpu_power_w": sm["gpu_power_avg_w"], "vram_gb": sm["vram_peak_gb"], "cpu_util": sm["cpu_util_avg"],
                    "ram_server_tree_gb": sm["ram_server_tree_peak_gb"]}
            print("閒置：", idle, flush=True)
        # warm-up（不計）：先 1 人再 4 人，讓 CodeBERT / LLM 編譯、行程池起來
        for n in (1, 4):
            run_users(server, data, n, a.fix)
        print("warm-up 完成", flush=True)
        proj = None
        for n in [int(x) for x in a.users.split(",")]:
            st0 = call(server, "/api/status")
            with Sampler(cpus, srv.pid) as s:
                res, wall = run_users(server, data, n, a.fix)
            st1 = call(server, "/api/status")
            ok = [j for j in res if j.get("status") == "done"]
            e2e = [j["e2e_s"] for j in ok]
            lane = lambda k: [j["lanes"][k]["elapsed_s"] for j in ok if "elapsed_s" in j["lanes"][k]]
            code = [j["lanes"]["code"].get("result") or {} for j in ok]
            if proj is None and code and code[0]:
                proj = {"project": os.path.basename(a.project), "files": code[0].get("files"), "loc": code[0].get("loc"),
                        "upload_files": nfiles, "repairs_per_user": a.fix}
            fixes = [f for j in ok for f in (j["lanes"]["fix"].get("result") or {}).get("fixes", [])]
            groups = collections.defaultdict(list)
            for f in fixes:
                groups[(f["file"], f["line"], f["cwe"])].append(f.get("fixed_code") or "")
            agree = sum(collections.Counter(v).most_common(1)[0][1] for v in groups.values())
            fl = st1.get("fix_llm") or {}
            fl0 = st0.get("fix_llm") or {}
            row = {"scenario": a.scenario, "tag": tag, "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                   "gpus": len({d for d in (a.codebert_device, *a.llm_device.split(",")) if d.startswith("GPU")}),
                   "cpu_cores": len(cpus), "cpu_workers": a.cpu_workers, "server_args": a.server_args, "fix_per_user": a.fix, "codebert_device": a.codebert_device, "llm_device": a.llm_device,
                   "users": n, "p50_s": pct(e2e, 50), "p95_s": pct(e2e, 95), "max_s": round(max(e2e), 2) if e2e else None,
                   "total_s": round(wall, 2), "projects_per_min": round(len(ok) / wall * 60, 1),
                   "errors": n - len(ok), "garble_retries": (fl.get("retried_garbled", 0) - fl0.get("retried_garbled", 0)) if fl else None,
                   "fixes": len(fixes), "parse_rate": round(sum(1 for f in fixes if f.get("fixed_code")) / len(fixes), 4) if fixes else None,
                   "greedy_agree": round(agree / len(fixes), 4) if fixes else None,
                   "lane_avg_s": {k: round(statistics.mean(v), 2) if v else None for k, v in
                                  (("env", lane("env")), ("code", lane("code")), ("semgrep", [c.get("semgrep_s", 0) for c in code]),
                                   ("codebert", [c.get("codebert_s", 0) for c in code]), ("supply", lane("supply")), ("llm", lane("fix")))},
                   "lane_p95_s": {k: pct(v, 95) for k, v in
                                  (("env", lane("env")), ("code", lane("code")), ("semgrep", [c.get("semgrep_s", 0) for c in code]),
                                   ("codebert", [c.get("codebert_s", 0) for c in code]), ("supply", lane("supply")), ("llm", lane("fix")))},
                   "wait_p95_s": pct([j["wait_s"] for j in ok], 95),
                   "codebert_busy_s": round(st1["codebert_busy_s"] - st0["codebert_busy_s"], 2),
                   "llm_busy_s": round(fl.get("busy_s", 0) - fl0.get("busy_s", 0), 1) if fl else None,
                   **s.summary(), "server_ready_s": ready_s, "workload": proj,
                   "result_file": f"service/cost/raw/{tag}_u{n}.json"}
            if idle:
                row["idle"] = idle
            json.dump([{"status": j.get("status"), "e2e_s": round(j["e2e_s"], 2), "error": j.get("error"),
                        "lanes": {k: {"state": v.get("state"), "elapsed_s": v.get("elapsed_s")} for k, v in j.get("lanes", {}).items()},
                        "fixes": [{"file": f["file"], "line": f["line"], "cwe": f["cwe"], "latency_s": f["latency_s"],
                                   "has_code": bool(f.get("fixed_code")), **({"raw": f["raw"]} if "raw" in f else {})} for f in (j.get("lanes", {}).get("fix", {}).get("result") or {}).get("fixes", [])]}
                       for j in res], open(os.path.join(rawdir, f"{tag}_u{n}.json"), "w"), ensure_ascii=False)
            with open(a.out, "a", encoding="utf-8") as fo:
                fo.write(json.dumps(row, ensure_ascii=False) + "\n")
            print(f"[{tag}] {n} 人：p50 {row['p50_s']} / p95 {row['p95_s']} / max {row['max_s']} s · {row['projects_per_min']} 專案/分 · "
                  f"錯誤 {row['errors']} · 亂碼重跑 {row['garble_retries']} · CPU {row['cpu_util_avg']}%/{row['cpu_util_peak']}% · "
                  f"GPU W {row['gpu_power_avg_w']}/{row['gpu_power_peak_w']} · 瓶頸線 p95 {row['lane_p95_s']}", flush=True)
            if (row["p95_s"] or 1e9) > a.stop_p95 or row["errors"] > 0.05 * n:
                print(f"p95 > {a.stop_p95} s 或錯誤 > 5%，停止加人", flush=True)
                break
    finally:
        os.killpg(srv.pid, signal.SIGTERM)
        try:
            srv.wait(60)
        except subprocess.TimeoutExpired:
            os.killpg(srv.pid, signal.SIGKILL)


if __name__ == "__main__":
    main()
