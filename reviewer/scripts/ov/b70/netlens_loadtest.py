# -*- coding: utf-8 -*-
"""
netlens_loadtest.py — N 個使用者同時把專案送進 NetLens 服務（三條線 + 修復），量每個人的完整等待時間。
用來回答「多人同時用時，B70 資源怎麼配」：雙卡 vs 單卡、同時處理幾個專案。

  python scripts/ov/b70/netlens_loadtest.py ~/work/demo-3lane --users 1,5,10,20 --fix 3 --tag dual --out docs/ov_results/b70/service/loadtest.jsonl
"""
import argparse
import json
import os
import statistics
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from netlens_client import call, pack  # noqa: E402


def pct(xs, p):
    xs = sorted(xs)
    return round(xs[min(len(xs) - 1, int(round(p / 100 * (len(xs) - 1))))], 2)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("project")
    ap.add_argument("--server", default="http://127.0.0.1:8787")
    ap.add_argument("--users", default="1,5,10,20")
    ap.add_argument("--fix", type=int, default=3)
    ap.add_argument("--tag", default="")
    ap.add_argument("--out", default="docs/ov_results/b70/service/loadtest.jsonl")
    ap.add_argument("--pretty", action="store_true", help="錄影用：印一行人看的摘要，不印 JSON")
    a = ap.parse_args()
    token = os.environ.get("NETLENS_TOKEN", "")
    data, nfiles = pack(a.project)
    os.makedirs(os.path.dirname(a.out), exist_ok=True)
    for n in [int(x) for x in a.users.split(",")]:
        st0 = call(a.server, "/api/status", token=token)
        res = [None] * n
        peak = {"queued": 0, "llm_running": 0, "llm_queued": 0}
        stop = threading.Event()

        def watch():
            while not stop.is_set():
                s = call(a.server, "/api/status", token=token)
                peak["queued"] = max(peak["queued"], s["jobs"]["queued"])
                if s.get("fix_llm"):
                    peak["llm_running"] = max(peak["llm_running"], s["fix_llm"]["running"])
                    peak["llm_queued"] = max(peak["llm_queued"], s["fix_llm"]["queued"])
                time.sleep(0.2)

        def user(i):
            try:
                _user(i)
            except Exception as e:
                res[i] = {"status": "error", "error": str(e)}

        def _user(i):
            t = time.time()
            jid = call(a.server, f"/api/scan?fix={a.fix}&name=user{i}", data, token)["job"]
            while True:
                j = call(a.server, f"/api/jobs/{jid}", token=token)
                if j["status"] in ("done", "error"):
                    break
                time.sleep(0.2)
            j["e2e_s"] = time.time() - t
            res[i] = j

        wt = threading.Thread(target=watch, daemon=True)
        wt.start()
        t0 = time.time()
        th = [threading.Thread(target=user, args=(i,)) for i in range(n)]
        for t in th:
            t.start()
        for t in th:
            t.join()
        wall = time.time() - t0
        stop.set()
        st1 = call(a.server, "/api/status", token=token)
        ok = [j for j in res if j["status"] == "done"]
        e2e = [j["e2e_s"] for j in ok]
        lane = lambda k: [j["lanes"][k].get("elapsed_s", 0) for j in ok]
        fixes = [f for j in ok for f in (j["lanes"]["fix"].get("result") or {}).get("fixes", [])]
        row = {"tag": a.tag, "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "devices": st1["devices"], "max_parallel_jobs": st1["jobs"]["max_parallel"],
               "users": n, "fix_per_user": a.fix, "project_files": nfiles, "errors": n - len(ok),
               "e2e_p50_s": pct(e2e, 50), "e2e_p95_s": pct(e2e, 95), "e2e_max_s": round(max(e2e), 2),
               "wait_p95_s": pct([j["wait_s"] for j in ok], 95),
               "lane_p95_s": {k: pct(lane(k), 95) for k in ("env", "code", "supply", "fix")},
               "fixes": len(fixes), "fix_missing_code": sum(1 for f in fixes if not f.get("fixed_code")),
               "wall_s": round(wall, 2), "projects_per_min": round(n / wall * 60, 1), "peak": peak,
               "codebert_busy_s": round(st1["codebert_busy_s"] - st0["codebert_busy_s"], 2),
               "llm_busy_s": round(st1["fix_llm"]["busy_s"] - st0["fix_llm"]["busy_s"], 1) if st1.get("fix_llm") else None,
               "llm_retried_garbled": st1["fix_llm"]["retried_garbled"] - st0["fix_llm"]["retried_garbled"] if st1.get("fix_llm") else None}
        if a.pretty:
            print(f"{n} users → all done in {row['wall_s']} s · each user waited p50 {row['e2e_p50_s']} s / p95 {row['e2e_p95_s']} s · "
                  f"{row['projects_per_min']} projects/min · AI fixes {row['fixes']} · errors {row['errors']} · garbled retried {row['llm_retried_garbled']}",
                  flush=True)
        else:
            print(json.dumps(row, ensure_ascii=False), flush=True)
        with open(a.out, "a", encoding="utf-8") as f:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")


if __name__ == "__main__":
    main()
