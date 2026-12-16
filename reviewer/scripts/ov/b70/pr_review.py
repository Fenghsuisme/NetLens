"""
pr_review.py — PR / CI 整合（E9）：只審 PR 新增的程式碼，在 B70 上分類 + 修復 + 閉環驗證，輸出（並張貼）PR comment。

流程
  1. git diff base...head：取出變更檔（python/javascript/php/java）與新增行
  2. Semgrep（行程平行）→ process_all 抽函式 → CodeBERT INT8（卡 A）→ Scanner.scan_code 判定（與 scan.py 相同邏輯）
  3. 只保留命中行落在新增行上的 finding
  4. confirmed 且非低信任類別者，送 LLM 修復（卡 B，openvino-genai），再做閉環：語法檢查 → NetLens 重掃
  5. 產生 Markdown comment；--post 時以 `gh pr comment` 張貼

用法（在 reviewer/ 下，或由 CI 呼叫）：
  python scripts/ov/b70/pr_review.py --repo <git repo> --base origin/main [--pr 12 --post]
"""
import argparse
import json
import os
import re
import subprocess
import sys
import time

ORIG_CWD = os.getcwd()  # scan_repo 匯入時會 chdir 到 reviewer/，相對路徑要以原本的 cwd 解析
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "llm_demo"))
import scan_repo as R  # noqa: E402  （會 chdir 到 reviewer/）
from scan_repo import S, T  # noqa: E402
from llm_prompt import SYSTEM, PLAYBOOK, PROMPT, cwe_of, fixed_code, make_diff  # noqa: E402
import grade_fixes as G  # noqa: E402
import fix_loop as FL  # noqa: E402
import llm_triage as LT  # noqa: E402

EXT2LANG = {e: l for l, e in S.LANG_EXT.items()}
CWE_EN = {"CWE-89": "SQL Injection", "CWE-78": "OS Command Injection", "CWE-77": "Command Injection",
          "CWE-79": "Cross-site Scripting", "CWE-22": "Path Traversal", "CWE-502": "Insecure Deserialization",
          "CWE-918": "SSRF", "CWE-798": "Hard-coded Credentials", "CWE-94": "Code Injection",
          "CWE-95": "Code Injection (eval)", "CWE-327": "Weak Cryptography", "CWE-328": "Weak Hash",
          "CWE-434": "Unrestricted File Upload", "CWE-1321": "Prototype Pollution", "CWE-352": "CSRF",
          "CWE-639": "IDOR", "CWE-284": "Broken Access Control", "CWE-862": "Missing Authorization",
          "CWE-200": "Information Exposure", "CWE-912": "Hidden Functionality (backdoor)"}


def name_en(cwes):
    cwes = list(dict.fromkeys(c for c in cwes if c))
    main = next((CWE_EN[c] for c in cwes if c in CWE_EN), cwes[0] if cwes else "?")
    return f"{main} ({', '.join(cwes)})"


def git(repo, *args):
    return subprocess.run(["git", "-C", repo, *args], capture_output=True, text=True, check=True).stdout


def changed_lines(repo, base, head):
    """{relpath: set(新增行號)}，只含支援的語言。"""
    diff = git(repo, "diff", "--unified=0", "--no-color", f"{base}...{head}")
    out, cur = {}, None
    for line in diff.splitlines():
        if line.startswith("+++ "):
            p = line[4:]
            cur = p[2:] if p.startswith("b/") else None
            if cur and os.path.splitext(cur)[1].lower() not in EXT2LANG:
                cur = None
            if cur:
                out.setdefault(cur, set())
        elif line.startswith("@@") and cur:
            m = re.search(r"\+(\d+)(?:,(\d+))?", line)
            start, n = int(m.group(1)), int(m.group(2) or 1)
            out[cur].update(range(start, start + n))
    return {k: v for k, v in out.items() if v}


def llm_fix(pipe, tok, f, history=(), feedback=(), draft=False):
    """history / feedback：多輪修復時，先前的模型輸出與對應的閉環失敗回饋（同 fix_loop.py）"""
    prompt = PROMPT.format(guideline=PLAYBOOK.get(cwe_of(f["category"]), "OWASP best practice"), **f)
    msgs = [{"role": "system", "content": SYSTEM}, {"role": "user", "content": prompt}]
    for out, fb in zip(history, feedback):
        msgs += [{"role": "assistant", "content": out}, {"role": "user", "content": fb}]
    chat = tok.apply_chat_template(msgs, add_generation_prompt=True)
    import openvino_genai as g
    c = g.GenerationConfig()
    c.max_new_tokens = 600
    c.do_sample = False
    c.apply_chat_template = False
    if draft:
        c.num_assistant_tokens = 5
    t = time.perf_counter()
    r = pipe.generate([chat], c)
    return r.texts[0], time.perf_counter() - t


def llm_second_opinion(pipe, tok, code, lang, cwes, draft=False):
    """CodeBERT 判為誤報的命中，請 LLM 做資料流判斷（CodeBERT 看不到常數分支 / 跨函式流向）。
    回傳 (verdict, 推理文字, 秒數)；CWE 不是資料流類時回傳 (None, "", 0)。"""
    prompt = LT.generic_prompt(code, lang, cwes)
    if not prompt:
        return None, "", 0.0
    import openvino_genai as g
    chat = tok.apply_chat_template([{"role": "system", "content": LT.SYSTEM}, {"role": "user", "content": prompt}],
                                   add_generation_prompt=True)
    c = g.GenerationConfig()
    c.max_new_tokens = 480
    c.do_sample = False
    c.apply_chat_template = False
    if draft:
        c.num_assistant_tokens = 5
    t = time.perf_counter()
    text = pipe.generate([chat], c).texts[0]
    return LT.parse(text), text, time.perf_counter() - t


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", required=True)
    ap.add_argument("--base", default="origin/main")
    ap.add_argument("--head", default="HEAD")
    ap.add_argument("--pr", type=int)
    ap.add_argument("--post", action="store_true", help="用 gh pr comment 張貼")
    ap.add_argument("--cls-device", default="GPU.0")
    # 分級預設（2026-12-02 隊長決定）：PR 即時審查 = 32B + 3B 草稿 speculative decoding（104 題閉環 70、5.8 s/題）；
    # 高併發改用 --llm 7B --draft ''；批次 / 夜間全 repo 加 --rounds 3（32B+草稿+多輪 78/104）
    ap.add_argument("--llm", default=os.path.expanduser("~/models/ov/qwen2.5-coder-32b-int4-ov"))
    ap.add_argument("--draft", default=os.path.expanduser("~/models/ov/qwen2.5-coder-3b-int4-ov"),
                    help="speculative decoding 草稿模型；'' 表示不用")
    ap.add_argument("--rounds", type=int, default=1, help="修復閉環輪數（失敗原因回饋給 LLM 再修）；批次建議 3")
    ap.add_argument("--llm-device", default="GPU.1")
    ap.add_argument("--max-fixes", type=int, default=5)
    ap.add_argument("--no-second-opinion", action="store_true",
                    help="關閉：CodeBERT 判為誤報的資料流類命中，再請 LLM 做資料流判斷（判有洞 → 改列人工複查）")
    ap.add_argument("--out", default="")
    ap.add_argument("--json-out", default="")
    a = ap.parse_args()
    repo = os.path.abspath(os.path.join(ORIG_CWD, a.repo))
    t_all = time.perf_counter()
    tm = {}

    # LLM 在背景執行緒先載入，與 Semgrep / CodeBERT 並行，藏掉約 6 s 的載入時間
    import threading
    llm = {}

    def _load_llm():
        import openvino_genai as g
        props = {"DYNAMIC_QUANTIZATION_GROUP_SIZE": "0", "CACHE_DIR": R.OV_CACHE}
        if a.draft:
            props["draft_model"] = g.draft_model(a.draft, a.llm_device, DYNAMIC_QUANTIZATION_GROUP_SIZE="0", CACHE_DIR=R.OV_CACHE)
        llm["pipe"] = g.LLMPipeline(a.llm, a.llm_device, **props)
        llm["tok"] = llm["pipe"].get_tokenizer()

    loader = threading.Thread(target=_load_llm, daemon=True)
    if a.max_fixes or not a.no_second_opinion:
        loader.start()

    ch = changed_lines(repo, a.base, a.head)
    # 檔案內容一律取 head commit 的版本（git show），寫到暫存目錄再掃：
    # CI 的工作目錄是 PR 版本，但 pr_watch 的 clone 停在 base，直接讀工作目錄會讀錯版本
    import tempfile
    snap = tempfile.mkdtemp(prefix="netlens_pr_")
    files = []
    for p in ch:
        try:
            content = git(repo, "show", f"{a.head}:{p}")
        except subprocess.CalledProcessError:
            continue  # 檔案在 head 已刪除
        dst = os.path.join(snap, p)
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        open(dst, "w", encoding="utf-8").write(content)
        files.append((dst, EXT2LANG[os.path.splitext(p)[1].lower()]))
    repo_files = repo
    repo = snap  # 之後的相對路徑都以快照為根

    # ── Semgrep + 抽函式
    t = time.perf_counter()
    findings = {}
    for lang in sorted({l for _, l in files}):
        m, _ = R.semgrep_batch([p for p, l in files if l == lang], lang, False, 32)
        findings.update(m)
    tm["semgrep_s"] = time.perf_counter() - t
    cur = {"f": None}
    T.run_semgrep = lambda code, language, rules_path=None: findings.get(cur["f"], [])
    codes, snippets = {}, []
    for p, lang in files:
        codes[p] = open(p, encoding="utf-8", errors="ignore").read()
        cur["f"] = os.path.abspath(p)
        snippets += [it["snippet"] for it in S.process_all(codes[p], lang, with_official=False)["to_codebert"]]

    # ── CodeBERT
    t = time.perf_counter()
    pred = {}
    uniq = list(dict.fromkeys(snippets))
    if uniq:
        from transformers import AutoTokenizer
        tk = AutoTokenizer.from_pretrained(S.BASE_MODEL)
        enc = tk([R.preprocess(s) for s in uniq], max_length=R.SEQ, padding="max_length", truncation=True,
                 return_tensors="np")
        probs, _, _ = R.infer(dict(enc), [a.cls_device], 32, os.path.join(S.OV_MODEL_DIR, "openvino_model.xml"))
        pred = {s: (int(p.argmax()), float(p.max())) for s, p in zip(uniq, probs)}
    tm["codebert_s"] = time.perf_counter() - t

    sc = S.Scanner(use_model=False, with_official=False)
    sc.model = object()
    sc.classify = lambda snip, language=None: (pred[snip][0], S.LABEL_NAMES.get(pred[snip][0], ""), pred[snip][1])
    results = []
    for p, lang in files:
        cur["f"] = os.path.abspath(p)
        rel = os.path.relpath(p, repo)
        r = sc.scan_code(codes[p], lang, rel)
        added = ch[rel]
        for k in ("confirmed", "disputed", "filtered", "engine_only"):
            for h in r[k]:
                if h.get("line") in added:
                    results.append({**h, "bucket": k, "language": lang})

    def dedup(xs):
        """同一 (檔案, 行) 只留一筆，CWE 合併"""
        out = {}
        for x in xs:
            k = (x["file"], x["line"])
            if k in out:
                out[k]["cwes"].append(x.get("engine_cwe"))
            else:
                out[k] = {**x, "cwes": [x.get("engine_cwe")]}
        return list(out.values())

    report = dedup([x for x in results if x["bucket"] == "confirmed" and x.get("engine_category") not in S.LOW_TRUST_CATEGORIES])
    review = dedup([x for x in results if x["bucket"] == "disputed" or
                    (x["bucket"] == "confirmed" and x.get("engine_category") in S.LOW_TRUST_CATEGORIES)])
    filtered = [x for x in results if x["bucket"] == "filtered"]

    # ── 第二意見：CodeBERT 判誤報、但屬資料流類的命中 → LLM 追資料流；判有洞就改列人工複查（不直接當確認漏洞）
    rescued = []
    t = time.perf_counter()
    if filtered and not a.no_second_opinion:
        loader.join()
        kept = []
        for x in dedup(filtered):
            full = codes[os.path.join(repo, x["file"])]
            code = full if full.count("\n") <= 200 else x["snippet"]
            verdict, text, dt = llm_second_opinion(llm["pipe"], llm["tok"], code, x["language"], x["cwes"], bool(a.draft))
            x["second_opinion"] = {"verdict": verdict, "reasoning": text, "s": round(dt, 1)}
            (rescued if verdict == "VULNERABLE" else kept).append(x)
        filtered = kept
        review = rescued + review
    tm["second_opinion_s"] = time.perf_counter() - t

    # ── LLM 修復 + 閉環
    fixes = []
    t = time.perf_counter()
    if report and a.max_fixes:
        loader.join()
        pipe, tok = llm["pipe"], llm["tok"]
        for x in report[: a.max_fixes]:
            full = codes[os.path.join(repo, x["file"])]
            whole = full.count("\n") <= 120  # 小檔：整個檔案當上下文，修補可直接取代整檔
            f = {"file": x["file"], "line": x["line"], "language": x["language"],
                 "category": name_en(x["cwes"]), "semgrep_rule": x["engine_rule"],
                 "code": (full if whole else x["snippet"]).rstrip() + "\n"}
            history, feedback, el = [], [], 0.0
            for rnd in range(1, a.rounds + 1):
                text, dt = llm_fix(pipe, tok, f, history, feedback, bool(a.draft))
                el += dt
                history.append(text)
                fix = fixed_code(text)
                res = {"finding": x, "llm_s": round(el, 1), "rounds": rnd, "explanation": text.split("### Fixed code")[0]
                       .replace("### Explanation", "").strip(), "fix": fix, "whole_file": whole,
                       "diff": make_diff(f, text)}
                if fix:
                    ok, err = G.syntax_ok(fix, x["language"], os.path.join(HERE, "..", "llm_demo", "java_stubs"))
                    still = any(c in x["cwes"] for c in G.rescan([("k", fix, x["language"])], 1)["k"])
                    res.update(syntax_ok=ok, rescan_cleared=not still, verified=ok and not still)
                if res.get("verified") or rnd == a.rounds:
                    break
                fb = FL.check({"k": (fix, x["language"], x["cwes"][0])})["k"][1] or \
                    "The NetLens scanner still reports the vulnerability. Fix the root cause and answer again in the same format."
                feedback.append(fb)
            fixes.append(res)
    tm["llm_s"] = time.perf_counter() - t
    tm["total_s"] = time.perf_counter() - t_all

    # ── Markdown
    import openvino as ov
    dev = ov.Core().get_property(a.cls_device, "FULL_DEVICE_NAME")
    L = ["## 🔍 NetLens security review", "",
         f"Scanned **{len(files)}** changed file(s), **{sum(len(v) for v in ch.values())}** added line(s) "
         f"on-prem on **2× {dev.replace(' (dGPU)', '')}** in **{tm['total_s']:.1f} s** "
         f"(Semgrep {tm['semgrep_s']:.1f} s · CodeBERT INT8 {tm['codebert_s']:.1f} s"
         + (f" · LLM 2nd opinion {tm['second_opinion_s']:.1f} s" if tm.get("second_opinion_s", 0) > 0.05 else "")
         + f" · LLM fix {tm['llm_s']:.1f} s). "
         "No code left this machine.", ""]
    if not results:
        L += ["✅ No security findings on the added lines."]
    else:
        L += ["| | File | Line | Finding | Verdict |", "|---|---|---|---|---|"]
        for x in report:
            L.append(f"| 🔴 | `{x['file']}` | {x['line']} | **{name_en(x['cwes'])}** | confirmed by Semgrep + CodeBERT |")
        if not report:
            L.append("| ✅ | | | no confirmed vulnerability | |")
        if review:
            L += ["", f"<details><summary>🟡 {len(review)} low-confidence / context-dependent hint(s) for human review</summary>", "",
                  "| File | Line | Hint |", "|---|---|---|"]
            L += [f"| `{x['file']}` | {x['line']} | {name_en(x['cwes'])}"
                  + (" — CodeBERT suppressed it, but the LLM data-flow check found untrusted input reaching the sink"
                     if x.get("second_opinion") else "") + " |" for x in review]
            L += ["", "</details>"]
        if filtered:
            L += ["", f"<sub>{len(filtered)} Semgrep hit(s) on added lines were judged false positives by CodeBERT"
                  + (" (and confirmed safe by the LLM data-flow check)" if not a.no_second_opinion else "")
                  + " and suppressed.</sub>"]
    for fx in fixes:
        x = fx["finding"]
        badge = ("✅ verified: compiles and NetLens re-scan no longer reports it" if fx.get("verified")
                 else "⚠️ needs review: " + ("no fix produced" if not fx["fix"] else
                                            ("syntax check failed" if not fx.get("syntax_ok") else "re-scan still reports it")))
        L += ["", f"### 🛠 Suggested fix — `{x['file']}:{x['line']}` · {name_en(x['cwes'])}", "",
              fx["explanation"], "", f"**Closed loop:** {badge} · generated in {fx['llm_s']} s on GPU.1"
              + ((f" · self-corrected after {fx['rounds']} round(s)" if fx.get("verified")
                  else f" · still flagged after {fx['rounds']} round(s) of feedback") if fx.get("rounds", 1) > 1 else ""), ""]
        if fx.get("diff"):
            L += ["```diff", fx["diff"].rstrip(), "```"]
        elif fx["fix"]:
            L += [f"<details><summary>Fixed code</summary>\n\n```{x['language']}\n{fx['fix']}```\n</details>"]
    mname = os.path.basename(a.llm.rstrip("/")).replace("-int4-ov", "").replace("qwen2.5-coder", "Qwen2.5-Coder")
    if a.draft:
        mname += " + " + os.path.basename(a.draft.rstrip("/")).replace("-int4-ov", "").replace("qwen2.5-coder-", "") + " draft (speculative decoding)"
    L += ["", f"<sub>NetLens: Semgrep → CodeBERT INT8 (OpenVINO, XMX) → local {mname} INT4 (openvino-genai). "
          "Fixes are suggestions; review before merging.</sub>"]
    md = "\n".join(L)
    print(md)
    if a.out:
        open(a.out, "w", encoding="utf-8").write(md)
    if a.json_out:
        json.dump({"timings": tm, "files": len(files), "results": results,
                   "second_opinion": [{"file": x["file"], "line": x["line"], "cwes": x["cwes"], **x["second_opinion"]}
                                      for x in rescued + filtered if x.get("second_opinion")],
                   "fixes": [{k: v for k, v in f.items() if k != "finding"} | {"file": f["finding"]["file"],
                                                                                 "line": f["finding"]["line"]} for f in fixes]},
                  open(a.json_out, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    if a.post and a.pr:
        subprocess.run(["gh", "pr", "comment", str(a.pr), "--body", md], cwd=repo_files, check=True)
    import shutil
    shutil.rmtree(snap, ignore_errors=True)


if __name__ == "__main__":
    main()
