"""
fix_loop.py — 多輪修復閉環：第 1 輪沿用 E3 輸出；閉環沒過的題目，把具體失敗原因回饋給 LLM（多輪對話）再修，最多 --rounds 輪。

回饋內容
  - 沒有 ### Fixed code 區塊 → 提醒輸出格式
  - 語法 / 編譯失敗 → 附上編譯器錯誤訊息
  - NetLens Semgrep 重掃仍命中 → 附上規則 ID、行號、規則訊息
最終輸出與 ov_llm_explain.py 相同格式（results[].output 為最後一輪），可直接交給 grade_fixes.py（含 --with-model）評分。

用法（在 reviewer/ 下）：
  python scripts/ov/b70/fix_loop.py --model ~/models/ov/qwen2.5-coder-7b-int4-ov \
      --first docs/ov_results/b70/llm_qwen2.5-coder-7b_v3.json --findings scripts/ov/llm_demo/findings_v3.json \
      --rounds 3 --out docs/ov_results/b70/llm_qwen2.5-coder-7b_v3_loop.json
"""
import argparse
import json
import os
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "llm_demo"))
import scan_repo as R  # noqa: E402
from llm_prompt import SYSTEM, PLAYBOOK, PROMPT, cwe_of, fixed_code, make_diff  # noqa: E402
import grade_fixes as G  # noqa: E402

STUBS = os.path.join(HERE, "..", "llm_demo", "java_stubs")


def check(items):
    """items: {id: (code, lang, cwe)} → {id: (ok, feedback 或 None)}（語法 + NetLens Semgrep 重掃，同 CWE 才算仍回報）"""
    res, scan = {}, {}
    for k, (code, lang, cwe) in items.items():
        if code is None:
            res[k] = (False, "Your answer did not contain a `### Fixed code` block. Answer again in exactly the requested format.")
            continue
        ok, err = G.syntax_ok(code, lang, STUBS)
        if not ok:
            res[k] = (False, f"Your fixed code does not compile / parse:\n```\n{err.strip()[-600:]}\n```\n"
                             "Return the complete corrected code again, in the same format, making sure it compiles.")
            continue
        scan[k] = (code, lang, cwe)
    if scan:
        tmp = tempfile.mkdtemp(prefix="fixloop_")
        paths = {}
        for k, (code, lang, cwe) in scan.items():
            p = os.path.join(tmp, f"{k}{G.EXT[lang]}")
            open(p, "w", encoding="utf-8").write(("<?php\n" + code) if lang == "php" and "<?php" not in code else code)
            paths[os.path.abspath(p)] = k
        hits = {}
        for lang in {v[1] for v in scan.values()}:
            m, _ = R.semgrep_batch([p for p, k in paths.items() if scan[k][1] == lang], lang, False, 32)
            hits.update(m)
        for p, k in paths.items():
            cwe = scan[k][2]
            same = [h for h in hits.get(p, []) if cwe in (h.get("cwes") or [])]
            if not same:
                res[k] = (True, None)
            else:
                lines = "\n".join(f"- line {h['start_line']}: rule `{h['rule_id'].split('.')[-1]}` — {h['message'][:200]}" for h in same[:3])
                res[k] = (False, f"The NetLens scanner still reports {cwe} in your fixed code:\n{lines}\n"
                                 "Fix the root cause (do not just rename variables or hide the pattern), and return the "
                                 "complete corrected code again in the same format.")
    return res


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", required=True)
    ap.add_argument("--device", default="GPU.1")
    ap.add_argument("--first", required=True, help="第 1 輪的 E3 輸出 JSON")
    ap.add_argument("--findings", required=True)
    ap.add_argument("--rounds", type=int, default=3, help="總輪數（含第 1 輪）")
    ap.add_argument("--max-new-tokens", type=int, default=600,
                    help="每輪輸出上限；Java 修補常含整個類別，600 會被截斷（12/3 實測 3 題）")
    ap.add_argument("--out", required=True)
    ap.add_argument("--draft", help="speculative decoding 草稿模型（例如 3B INT4）")
    a = ap.parse_args()
    import openvino_genai as g

    F = {f["id"]: f for f in json.load(open(a.findings, encoding="utf-8"))}
    first = json.load(open(a.first, encoding="utf-8"))
    state = {r["id"]: {"history": [r["output"]], "rounds": 1, "total_s": r["total_s"], "feedback": []} for r in first["results"]}

    props = {"DYNAMIC_QUANTIZATION_GROUP_SIZE": "0", "CACHE_DIR": R.OV_CACHE}
    if a.draft:
        props["draft_model"] = g.draft_model(a.draft, a.device, DYNAMIC_QUANTIZATION_GROUP_SIZE="0", CACHE_DIR=R.OV_CACHE)
    pipe = g.LLMPipeline(a.model, a.device, **props)
    tok = pipe.get_tokenizer()
    cfg = g.GenerationConfig()
    cfg.max_new_tokens = a.max_new_tokens
    cfg.do_sample = False
    cfg.apply_chat_template = False
    if a.draft:
        cfg.num_assistant_tokens = 5

    per_round = []
    for rnd in range(1, a.rounds + 1):
        pending = {k: (fixed_code(s["history"][-1]), F[k]["language"], cwe_of(F[k]["category"]))
                   for k, s in state.items() if not s.get("passed")}
        verdict = check(pending)
        for k, (ok, fb) in verdict.items():
            if ok:
                state[k]["passed"] = True
                state[k]["passed_round"] = state[k]["rounds"]
            else:
                state[k]["last_feedback"] = fb
        npass = sum(1 for s in state.values() if s.get("passed"))
        per_round.append({"round": rnd, "passed_semgrep_loop": npass, "n": len(state)})
        print(f"round {rnd}: {npass}/{len(state)} pass (syntax + NetLens Semgrep re-scan)", flush=True)
        if rnd == a.rounds:
            break
        for k, s in state.items():
            if s.get("passed"):
                continue
            f = F[k]
            prompt = PROMPT.format(guideline=PLAYBOOK.get(cwe_of(f["category"]), "OWASP best practice"), **f)
            msgs = [{"role": "system", "content": SYSTEM}, {"role": "user", "content": prompt}]
            for i, out in enumerate(s["history"]):
                msgs.append({"role": "assistant", "content": out})
                if i < len(s["feedback"]):
                    msgs.append({"role": "user", "content": s["feedback"][i]})
            msgs.append({"role": "user", "content": s["last_feedback"]})
            s["feedback"].append(s["last_feedback"])
            t = time.perf_counter()
            text = pipe.generate([tok.apply_chat_template(msgs, add_generation_prompt=True)], cfg).texts[0]
            s["total_s"] += time.perf_counter() - t
            s["history"].append(text)
            s["rounds"] += 1

    results = []
    for r in first["results"]:
        s = state[r["id"]]
        results.append({**{k: v for k, v in r.items() if k not in ("output", "diff", "stream")},
                        "output": s["history"][-1], "diff": make_diff(F[r["id"]], s["history"][-1]),
                        "rounds": s["rounds"], "passed_semgrep_loop": bool(s.get("passed")),
                        "passed_round": s.get("passed_round"), "total_s": round(s["total_s"], 2),
                        "history": s["history"], "feedback": s["feedback"]})
    json.dump({"model": a.model, "device": a.device, "first": os.path.basename(a.first), "rounds": a.rounds,
               "per_round": per_round, "results": results}, open(a.out, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    print(json.dumps(per_round))


if __name__ == "__main__":
    main()
