"""
grade_fixes.py — LLM 修補的自動評分（修復閉環：修補 → 語法檢查 → NetLens 重掃）

每題：
  format    : 輸出有沒有 ### Fixed code 區塊
  syntax    : 修補能否通過語法/編譯檢查（python compile、node --check、php -l、javac + java_stubs）
              先檢查原始碼當對照：原始碼本身不過 → n/a（不算 LLM 的錯）
  rescan    : 用 NetLens Semgrep（--no-model --no-official）重掃修補後的程式碼，
              cleared = 同 CWE 不再命中；still_flagged = 仍命中
  closed_loop_pass = format 且 syntax ∈ {ok, n/a} 且 rescan == cleared
自動評分只是下限檢查：重掃通過 ≠ 修補正確（例如刪掉功能也會通過），正確性仍需依 expected 人工抽查。

用法（在 reviewer/ 下）：
  python scripts/ov/llm_demo/grade_fixes.py docs/ov_results/b70/llm_qwen2.5-coder-7b_v3.json \
      --findings scripts/ov/llm_demo/findings_v3.json
輸出：<輸入>_grade.json（逐題）＋ 附加一行摘要到 docs/ov_results/b70/grade_summary.jsonl
"""
import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor

# 確保 venv 的 bin（semgrep）在 PATH 上：從 login shell / CI 呼叫時 PATH 可能沒有它
os.environ["PATH"] = os.path.dirname(sys.executable) + os.pathsep + os.environ.get("PATH", "")
HERE = os.path.dirname(os.path.abspath(__file__))
REVIEWER = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, HERE)
from llm_prompt import fixed_code  # noqa: E402

EXT = {"python": ".py", "javascript": ".js", "php": ".php", "java": ".java"}


def syntax_ok(code, lang, stubs):
    d = tempfile.mkdtemp(prefix="syn_")
    try:
        if lang == "python":
            try:
                compile(code, "x.py", "exec")
                return True, ""
            except SyntaxError as e:
                return False, str(e)
        if lang == "javascript":
            ext = ".mjs" if re.search(r"^\s*(import|export)\s", code, re.M) else ".js"
            p = os.path.join(d, "x" + ext)
            open(p, "w", encoding="utf-8").write(code)
            r = subprocess.run(["node", "--check", p], capture_output=True, text=True, timeout=60)
            return r.returncode == 0, r.stderr[-300:]
        if lang == "php":
            if "<?php" not in code:
                code = "<?php\n" + code
            p = os.path.join(d, "x.php")
            open(p, "w", encoding="utf-8").write(code)
            r = subprocess.run(["php", "-l", p], capture_output=True, text=True, timeout=60)
            return r.returncode == 0, (r.stdout + r.stderr)[-300:]
        if lang == "java":
            m = re.search(r"public\s+(?:final\s+|abstract\s+)*(?:class|interface|enum|record)\s+(\w+)", code)
            name = m.group(1) if m else "Snippet"
            p = os.path.join(d, name + ".java")
            open(p, "w", encoding="utf-8").write(code)
            # 程式碼自己定義的類別（例如修補時補上 class Product）不再加 stub，否則 duplicate class
            own = set(re.findall(r"\b(?:class|interface|enum|record)\s+(\w+)", code))
            srcs = [p] + [os.path.join(stubs, f) for f in os.listdir(stubs) if f.endswith(".java")
                          and f[:-5] != name and f[:-5] not in own]
            r = subprocess.run(["javac", "-d", d, *srcs], capture_output=True, text=True, timeout=120)
            return r.returncode == 0, r.stderr[-300:]
        return None, "unsupported"
    finally:
        shutil.rmtree(d, ignore_errors=True)


def rescan_with_model(items, device):
    """完整 NetLens 流程重掃（Semgrep + CodeBERT，scan_repo.py）。
    回傳 {key: [仍被回報的 cwe…]}：confirmed / disputed / engine_only 算仍回報；filtered（含 incoherent、low_confidence）算已清除。"""
    tmp = tempfile.mkdtemp(prefix="rescanm_")
    names = {}
    for i, (k, code, lang) in enumerate(items):
        fn = f"r{i:04d}{EXT[lang]}"
        names[fn] = k
        if lang == "php" and "<?php" not in code:
            code = "<?php\n" + code
        open(os.path.join(tmp, fn), "w", encoding="utf-8").write(code)
    out = tmp + ".json"
    pr = subprocess.run([sys.executable, os.path.join(REVIEWER, "scripts", "ov", "b70", "scan_repo.py"), tmp,
                         "--devices", device, "--out", out, "--log", ""], cwd=REVIEWER, capture_output=True, text=True)
    if pr.returncode != 0:
        raise RuntimeError("scan_repo 失敗：" + pr.stderr[-1500:])
    found = {}
    for r in json.load(open(out, encoding="utf-8"))["results"]:
        fn = os.path.basename(r["file"])
        found[fn] = [h.get("engine_cwe") for kk in ("confirmed", "disputed") for h in r[kk]] + \
                    [h.get("cwe") for h in r["engine_only"]]
    shutil.rmtree(tmp, ignore_errors=True)
    os.unlink(out)
    return {names[fn]: found.get(fn, []) for fn in names}


def rescan(items, jobs):
    """items: [(key, code, lang)] → {key: [hit cwe…]}"""
    tmp = tempfile.mkdtemp(prefix="rescan_")
    shards = [os.path.join(tmp, f"s{i}") for i in range(jobs)]
    for s in shards:
        os.makedirs(s)
    names = {}
    for i, (k, code, lang) in enumerate(items):
        fn = f"r{i:04d}{EXT[lang]}"
        names[fn] = k
        if lang == "php" and "<?php" not in code:
            code = "<?php\n" + code
        open(os.path.join(shards[i % jobs], fn), "w", encoding="utf-8").write(code)

    def one(d):
        out = d + ".json"
        subprocess.run([sys.executable, "scan.py", d, "--no-model", "--no-official", "--json", "--out", out],
                       cwd=REVIEWER, capture_output=True)
        res = {}
        if os.path.exists(out):
            for r in json.load(open(out, encoding="utf-8"))["results"]:
                res[os.path.basename(r["file"])] = [h.get("engine_cwe") for kk, v in r.items() if isinstance(v, list)
                                                    for h in v if isinstance(h, dict)]
        return res

    found = {}
    with ThreadPoolExecutor(jobs) as ex:
        for r in ex.map(one, shards):
            found.update(r)
    shutil.rmtree(tmp, ignore_errors=True)
    return {names[fn]: found.get(fn, []) for fn in names}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("outputs")
    ap.add_argument("--findings", required=True)
    ap.add_argument("--stubs", default=os.path.join(HERE, "java_stubs"))
    ap.add_argument("--jobs", type=int, default=16)
    ap.add_argument("--with-model", metavar="DEVICE", help="改用完整 NetLens（Semgrep + CodeBERT）重掃，例如 GPU.0")
    ap.add_argument("--summary", default=os.path.join(REVIEWER, "docs", "ov_results", "b70", "grade_summary.jsonl"))
    a = ap.parse_args()

    outs = json.load(open(a.outputs, encoding="utf-8"))
    fmap = {f["id"]: f for f in json.load(open(a.findings, encoding="utf-8"))}
    rows, to_scan = [], []
    for r in outs["results"]:
        f = fmap[r["id"]]
        lang = f["language"]
        cwe = re.search(r"CWE-\d+", f["category"]).group(0)
        fix = fixed_code(r["output"])
        row = {"id": r["id"], "language": lang, "cwe": cwe, "category": f["category"], "format": fix is not None,
               "total_s": r.get("total_s")}
        if fix is not None:
            orig_ok, _ = syntax_ok(f["code"], lang, a.stubs)
            ok, err = syntax_ok(fix, lang, a.stubs)
            row["syntax"] = "ok" if ok else ("n/a" if not orig_ok else "fail")
            if not ok:
                row["syntax_err"] = err
            to_scan.append((r["id"], fix, lang))
        else:
            row["syntax"] = "no_fix"
        rows.append(row)

    hits = rescan_with_model(to_scan, a.with_model) if a.with_model else rescan(to_scan, a.jobs)
    for row in rows:
        if row["format"]:
            h = hits.get(row["id"], [])
            row["rescan"] = "still_flagged" if row["cwe"] in h else "cleared"
            row["rescan_hits"] = h
        else:
            row["rescan"] = "no_fix"
        row["closed_loop_pass"] = row["format"] and row["syntax"] in ("ok", "n/a") and row["rescan"] == "cleared"

    dst = os.path.splitext(a.outputs)[0] + ("_grade_model.json" if a.with_model else "_grade.json")
    json.dump(rows, open(dst, "w", encoding="utf-8"), ensure_ascii=False, indent=1)

    def rate(rs, key, val):
        return f"{sum(1 for x in rs if x[key] == val)}/{len(rs)}"

    summ = {"outputs": os.path.basename(a.outputs), "model": outs.get("model"), "n": len(rows),
            "rescan_mode": f"netlens_full({a.with_model})" if a.with_model else "semgrep_only",
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "format_ok": rate(rows, "format", True), "syntax_ok": rate(rows, "syntax", "ok"),
            "syntax_fail": rate(rows, "syntax", "fail"), "syntax_na": rate(rows, "syntax", "n/a"),
            "rescan_cleared": rate(rows, "rescan", "cleared"), "closed_loop_pass": rate(rows, "closed_loop_pass", True),
            "by_language": {l: rate([x for x in rows if x["language"] == l], "closed_loop_pass", True) for l in EXT},
            "by_cwe": {c: rate([x for x in rows if x["cwe"] == c], "closed_loop_pass", True)
                       for c in sorted({x["cwe"] for x in rows})}}
    print(json.dumps(summ, ensure_ascii=False, indent=1))
    with open(a.summary, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(summ, ensure_ascii=False) + "\n")


if __name__ == "__main__":
    main()
