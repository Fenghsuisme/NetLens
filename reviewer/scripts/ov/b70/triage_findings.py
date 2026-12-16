"""triage_findings.py — LLM 資料流判斷在我們自己的 104 題已知漏洞（findings_v3.json）上的召回：應全部判 VULNERABLE。
  python scripts/ov/b70/triage_findings.py --version v3 --device GPU.1 --out docs/ov_results/b70/triage_findings_v3.jsonl
"""
import argparse
import json
import multiprocessing as mp
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import llm_triage as LT  # noqa: E402

LANG = {"python": "Python", "javascript": "JavaScript", "php": "PHP", "java": "Java"}

if __name__ == "__main__":
    mp.set_start_method("spawn")
    ap = argparse.ArgumentParser()
    ap.add_argument("--version", default="v3")
    ap.add_argument("--device", default="GPU.1")
    ap.add_argument("--model", default=os.path.expanduser("~/models/ov/qwen2.5-coder-32b-int4-ov"))
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    F = json.load(open(os.path.join(HERE, "..", "llm_demo", "findings_v3.json"), encoding="utf-8"))
    jobs = []
    for f in F:
        cwe = re.search(r"CWE-\d+", f["category"]).group(0)
        p = LT.generic_prompt(f["code"], LANG[f["language"]], [cwe], a.version)
        if p:
            jobs.append({"test": f["id"], "cat": cwe, "prompt": p})
    if os.path.exists(a.out):
        os.remove(a.out)
    LT.worker(a.device, a.model, "", jobs, a.out, 480, 16)
    R = list(map(json.loads, open(a.out, encoding="utf-8")))
    vul = sum(d["verdict"] == "VULNERABLE" for d in R)
    print(f"{a.version}: data-flow findings {len(R)}, judged VULNERABLE {vul} ({vul / len(R) * 100:.1f}%), "
          f"unparsed {sum(d['verdict'] is None for d in R)}")
