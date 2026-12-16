"""
owasp_score.py — OWASP BenchmarkJava v1.2 計分：純 Semgrep vs NetLens 兩階段（Semgrep + CodeBERT）。

輸入：scan_repo.py --out 的掃描結果（BenchmarkJava/src 全部檔案），expectedresults-1.2.csv（官方標準答案）。
單位：每個 BenchmarkTestNNNNN.java（2,740 個）。某系統「回報」該檔 = 該檔有任一 finding 的 CWE 屬於該題類別。
  semgrep      ：所有 Semgrep 命中（confirmed / disputed / filtered / engine_only，不論模型判定）
  netlens_conf ：NetLens 對使用者的「確認漏洞」（confirmed，排除低信任類別）+ engine_only（不經模型的 B 類）
  netlens_all  ：netlens_conf + 建議複查（disputed、低信任 confirmed）
TPR = TP/(TP+FN)、FPR = FP/(FP+TN)、Youden = TPR − FPR；整體分數 = 各類別平均（Benchmark 官方算法）。

用法（在 reviewer/ 下）：
  python scripts/ov/b70/owasp_score.py --scan docs/ov_results/b70/owasp/scan.json \
      --expected ~/work/oss/BenchmarkJava/expectedresults-1.2.csv --out docs/ov_results/b70/owasp/score.json
"""
import argparse
import csv
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", ".."))
import scan as S  # noqa: E402

# Benchmark 類別 → 視為命中的 CWE（官方 CWE + 常見相關 CWE）
CAT_CWES = {
    "cmdi": {"CWE-78", "CWE-77"}, "crypto": {"CWE-327", "CWE-326"}, "hash": {"CWE-328", "CWE-327", "CWE-916"},
    "ldapi": {"CWE-90"}, "pathtraver": {"CWE-22", "CWE-23", "CWE-36"}, "securecookie": {"CWE-614", "CWE-1004"},
    "sqli": {"CWE-89", "CWE-564"}, "trustbound": {"CWE-501"}, "weakrand": {"CWE-330", "CWE-338"},
    "xpathi": {"CWE-643"}, "xss": {"CWE-79", "CWE-80"},
}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--scan", required=True)
    ap.add_argument("--expected", required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()

    truth = {}
    for row in csv.reader(open(a.expected)):
        if row and not row[0].startswith("#"):
            truth[row[0].strip()] = (row[1].strip(), row[2].strip() == "true")

    rep = {"semgrep": {}, "netlens_conf": {}, "netlens_all": {}}
    for r in json.load(open(a.scan, encoding="utf-8"))["results"]:
        m = re.search(r"(BenchmarkTest\d{5})\.java$", r["file"])
        if not m:
            continue
        t = m.group(1)
        sg, conf, allr = set(), set(), set()
        for k in ("confirmed", "disputed", "filtered", "engine_only"):
            for h in r[k]:
                cwes = set(h.get("semgrep_cwes") or []) | {h.get("engine_cwe") or h.get("cwe")}
                cwes |= set(h.get("cwes") or [])
                cwes.discard(None)
                sg |= cwes
                if k == "engine_only" or (k == "confirmed" and h.get("engine_category") not in S.LOW_TRUST_CATEGORIES):
                    conf |= cwes
                if k in ("confirmed", "disputed", "engine_only"):
                    allr |= cwes
        rep["semgrep"][t], rep["netlens_conf"][t], rep["netlens_all"][t] = sg, conf, allr

    out = {"n_tests": len(truth), "systems": {}}
    for sysname, R in rep.items():
        cats = {}
        for cat in sorted(CAT_CWES):
            tp = fn = fp = tn = 0
            for t, (c, vuln) in truth.items():
                if c != cat:
                    continue
                hit = bool(R.get(t, set()) & CAT_CWES[cat])
                if vuln:
                    tp += hit
                    fn += not hit
                else:
                    fp += hit
                    tn += not hit
            tpr = tp / (tp + fn) if tp + fn else 0.0
            fpr = fp / (fp + tn) if fp + tn else 0.0
            cats[cat] = {"TP": tp, "FN": fn, "FP": fp, "TN": tn, "TPR": round(tpr, 3), "FPR": round(fpr, 3),
                         "Youden": round(tpr - fpr, 3)}
        avg = {k: round(sum(c[k] for c in cats.values()) / len(cats), 3) for k in ("TPR", "FPR", "Youden")}
        out["systems"][sysname] = {"average": avg, "categories": cats}
    json.dump(out, open(a.out, "w", encoding="utf-8"), ensure_ascii=False, indent=1)

    print(f"{'category':14s}" + "".join(f"{s:>26s}" for s in rep))
    print(f"{'':14s}" + "   TPR   FPR  Youden  " * 0 + "".join(f"{'TPR  FPR  Youden':>26s}" for _ in rep))
    for cat in sorted(CAT_CWES):
        row = f"{cat:14s}"
        for s in rep:
            c = out["systems"][s]["categories"][cat]
            row += f"{c['TPR']:>12.2f}{c['FPR']:>6.2f}{c['Youden']:>8.2f}"
        print(row)
    row = f"{'AVERAGE':14s}"
    for s in rep:
        c = out["systems"][s]["average"]
        row += f"{c['TPR']:>12.2f}{c['FPR']:>6.2f}{c['Youden']:>8.2f}"
    print(row)


if __name__ == "__main__":
    main()
