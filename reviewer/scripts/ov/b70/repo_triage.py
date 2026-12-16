"""
repo_triage.py — 整個 repo 掃描結果（scan_repo.py --out）的資料流類命中交給本地 LLM 判斷，重算告警漏斗。

  python scripts/ov/b70/repo_triage.py run  docs/ov_results/b70/funnel/*.scan.json --out docs/ov_results/b70/funnel/llm_32b.jsonl
  python scripts/ov/b70/repo_triage.py score docs/ov_results/b70/funnel/*.scan.json --verdicts ... --funnel docs/ov_results/b70/funnel/funnel.json

兩種策略（只影響資料流類 CWE；其他類別維持 CodeBERT 判斷）：
  replace       Semgrep → LLM（取代 CodeBERT；與 OWASP 0.60 的設定相同）：LLM 判 VULNERABLE 才呈現
  second_opinion CodeBERT 判呈現的照舊；CodeBERT 過濾的再問 LLM，判 VULNERABLE 的補回（PR 審查的設定）
LLM 看到的是命中所在函式（含前置 import），不是整個檔案（真實專案檔案太大）。
"""
import argparse
import json
import multiprocessing as mp
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import llm_triage as LT  # noqa: E402

LANG_NAME = {"python": "Python", "javascript": "JavaScript", "php": "PHP", "java": "Java"}


def hits(scans):
    for f in scans:
        proj = os.path.basename(f).replace(".scan.json", "")
        for r in json.load(open(f, encoding="utf-8"))["results"]:
            for k in ("confirmed", "disputed", "filtered"):
                for h in r[k]:
                    yield proj, r, k, h


def key(proj, h):
    return f"{proj}|{h['file']}|{h['line']}|{h.get('engine_cwe')}"


def cmd_run(a):
    jobs, seen = [], set()
    done = set()
    if os.path.exists(a.out):
        done = {d["test"] for d in map(json.loads, open(a.out, encoding="utf-8"))}
    for proj, r, k, h in hits(a.scans):
        kk = key(proj, h)
        if kk in seen or kk in done:
            continue
        p = LT.generic_prompt(h["snippet"], LANG_NAME.get(r["language"], r["language"]), [h.get("engine_cwe")])
        if p:
            seen.add(kk)
            jobs.append({"test": kk, "cat": h.get("engine_cwe"), "bucket": k, "prompt": p})
    devs = a.devices.split(",")
    print(f"{len(jobs)} jobs ({len(done)} done) on {devs}", flush=True)
    t = time.perf_counter()
    ps = []
    for i, d in enumerate(devs):
        part = a.out + f".{d}"
        pr = mp.Process(target=LT.worker, args=(d, a.model, "", jobs[i::len(devs)], part, 480, a.batch))
        pr.start()
        ps.append((pr, part))
    for pr, part in ps:
        pr.join()
    with open(a.out, "a", encoding="utf-8") as fo:
        for pr, part in ps:
            if os.path.exists(part):
                fo.write(open(part, encoding="utf-8").read())
                os.remove(part)
    print(f"done in {time.perf_counter() - t:.0f}s; exit codes {[p.exitcode for p, _ in ps]}")


def cmd_score(a):
    v = {d["test"]: d["verdict"] for d in map(json.loads, open(a.verdicts, encoding="utf-8"))}
    fun = {r["project"]: r for r in json.load(open(a.funnel, encoding="utf-8"))["rows"] if "loc" in r}
    rows, tot = [], {}
    for f in a.scans:
        proj = os.path.basename(f).replace(".scan.json", "")
        c = {"presented_codebert": 0, "replace": 0, "second_opinion": 0, "taint_hits": 0, "llm_vuln": 0,
             "llm_safe_of_codebert_shown": 0, "llm_vuln_of_codebert_filtered": 0, "unparsed": 0}
        seen = set()
        for _, r, k, h in hits([f]):
            kk = key(proj, h)
            if (kk, k) in seen:
                continue
            seen.add((kk, k))
            shown = k in ("confirmed", "disputed")
            c["presented_codebert"] += shown
            if kk not in v:  # 非資料流類：維持 CodeBERT
                c["replace"] += shown
                c["second_opinion"] += shown
                continue
            c["taint_hits"] += 1
            vv = v[kk]
            c["unparsed"] += vv is None
            vul = vv != "SAFE"  # 解析失敗保守當有洞
            c["llm_vuln"] += vul
            c["replace"] += vul
            c["second_opinion"] += shown or vul
            c["llm_safe_of_codebert_shown"] += shown and not vul
            c["llm_vuln_of_codebert_filtered"] += (not shown) and vul
        kl = fun[proj]["loc"] / 1000
        rows.append({"project": proj, "loc": fun[proj]["loc"], **c,
                     **{f"{x}_per_kloc": round(c[x] / kl, 2) for x in ("presented_codebert", "replace", "second_opinion")}})
        for x in c:
            tot[x] = tot.get(x, 0) + c[x]
    tot["loc"] = sum(r["loc"] for r in rows)
    kl = tot["loc"] / 1000
    for x in ("presented_codebert", "replace", "second_opinion"):
        tot[f"{x}_per_kloc"] = round(tot[x] / kl, 2)
    out = {"rows": rows, "total": tot}
    if a.out:
        json.dump(out, open(a.out, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    for r in rows:
        print(r)
    print("TOTAL", tot)


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("scans", nargs="+")
    r.add_argument("--model", default=os.path.expanduser("~/models/ov/qwen2.5-coder-32b-int4-ov"))
    r.add_argument("--devices", default="GPU.0,GPU.1")
    r.add_argument("--batch", type=int, default=32)
    r.add_argument("--out", required=True)
    s = sub.add_parser("score")
    s.add_argument("scans", nargs="+")
    s.add_argument("--verdicts", required=True)
    s.add_argument("--funnel", required=True)
    s.add_argument("--out", default="")
    a = ap.parse_args()
    (cmd_run if a.cmd == "run" else cmd_score)(a)


if __name__ == "__main__":
    mp.set_start_method("spawn")
    main()
