"""
llm_triage.py — 第二階段改用本地 LLM 做「資料流判斷」（取代 / 補強 CodeBERT），在 OWASP BenchmarkJava 上量 Youden。

動機：CodeBERT 是單函式文字分類器，算不出 `if ((7*42) - num > 200) bar = "safe"` 這種常數分支、
也追不到 List.remove / Map.get 之後到底是哪個值流進 sink。LLM 可以照程式語意逐步推。

設計（先定好，不依答案調整）：
  - 只對「污染類」類別（使用者輸入流到 sink：cmdi / ldapi / pathtraver / sqli / trustbound / xpathi / xss）問 LLM，
    且只問 Semgrep 有命中該類的檔案（LLM 只能刪告警，不會新增）。
  - 非污染類（crypto / hash / weakrand / securecookie）取決於用了哪個 API / 參數，不是資料流，保留 Semgrep 結果。
  - Prompt 通用（不提 Benchmark、不給範例答案），整個檔案給 LLM，要求簡短推理後輸出一行 VERDICT。
  - 解析失敗 → 保守當成 VULNERABLE（不漏報）。

用法（在 reviewer/ 下）：
  python scripts/ov/b70/llm_triage.py run --scan docs/ov_results/b70/owasp/scan_official.json \
      --model ~/models/ov/qwen2.5-coder-32b-int4-ov --devices GPU.0,GPU.1 --out docs/ov_results/b70/owasp/llm_32b.jsonl
  python scripts/ov/b70/llm_triage.py score --scan ... --verdicts ... --expected ~/work/oss/BenchmarkJava/expectedresults-1.2.csv
"""
import argparse
import csv
import json
import multiprocessing as mp
import os
import re
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from owasp_score import CAT_CWES  # noqa: E402

TAINT_CATS = {"cmdi", "ldapi", "pathtraver", "sqli", "trustbound", "xpathi", "xss"}
CAT_DESC = {
    "cmdi": "OS command injection (untrusted data reaches a command executed via Runtime.exec / ProcessBuilder)",
    "ldapi": "LDAP injection (untrusted data reaches an LDAP search filter)",
    "pathtraver": "path traversal (untrusted data reaches a file system path that is opened, read or written)",
    "sqli": "SQL injection (untrusted data is concatenated into a SQL statement that is executed)",
    "trustbound": "trust boundary violation (untrusted data is stored into the HTTP session)",
    "xpathi": "XPath injection (untrusted data reaches an XPath expression that is evaluated)",
    "xss": "cross-site scripting (untrusted data is written to the HTTP response without HTML encoding)",
}
SYSTEM = "You are a meticulous application security analyst. You trace data flow precisely and evaluate code literally."
PROMPT = """Decide whether the following Java code is vulnerable to {desc}.

Untrusted data = anything derived from the HTTP request (parameters, headers, cookies, query string, body).
Trace precisely what value finally reaches the sink:
- Evaluate constant expressions and conditions exactly (e.g. arithmetic on constants, switch on a fixed character).
- Track collections exactly: which element is added, removed, or retrieved by index or key.
- A value replaced by a constant or a safe value before the sink is NOT vulnerable.
- Proper sanitization for this sink (PreparedStatement parameters, HTML encoding, etc.) is NOT vulnerable.
Only the flow into this kind of sink matters; ignore other issues.

```java
{code}
```

Think step by step in at most 8 short lines, then end with exactly one line:
VERDICT: VULNERABLE  or  VERDICT: SAFE"""

# v2：在 dev split（偶數題號）看到的兩種通用錯誤 → 補兩條通用原則；成效以 held-out（奇數題號）報告
PROMPT_V2 = """Decide whether the following Java code is vulnerable to {desc}.

Untrusted data = anything derived from the HTTP request (parameters, headers, cookies, query string, body).
Trace precisely what value finally reaches the sink on the path that ACTUALLY executes:
- Evaluate constant expressions and conditions exactly (e.g. arithmetic on constants, switch on a fixed character).
  Branches that cannot execute are dead code: ignore them completely. Do not reason about "what if" another branch ran.
- Track collections exactly. Indexes are 0-based. Write out the full contents of the collection after every
  add / remove / put, then determine which element is retrieved.
- A value replaced by a constant or a safe value before the sink is NOT vulnerable.
- Proper sanitization for this sink (PreparedStatement parameters, HTML encoding, etc.) is NOT vulnerable.
Only the flow into this kind of sink matters; ignore other issues.

```java
{code}
```

Think step by step in at most 12 short lines, then end with exactly one line:
VERDICT: VULNERABLE  or  VERDICT: SAFE"""
PROMPTS = {"v1": PROMPT, "v2": PROMPT_V2}


# ── 通用版（PR 審查 / 整個 repo 用）：任意語言、依 CWE 選 sink 描述；prompt 與 v2 相同的推理原則 ──
CWE_DESC = {
    "CWE-89": "SQL injection (untrusted data is concatenated into a SQL statement that is executed)",
    "CWE-78": "OS command injection (untrusted data reaches a shell / process execution call)",
    "CWE-77": "command injection (untrusted data reaches a command that is executed)",
    "CWE-22": "path traversal (untrusted data reaches a file system path that is opened, read or written)",
    "CWE-79": "cross-site scripting (untrusted data is written to an HTML response without encoding)",
    "CWE-918": "server-side request forgery (untrusted data controls the URL or host of an outgoing request)",
    "CWE-90": "LDAP injection (untrusted data reaches an LDAP search filter)",
    "CWE-643": "XPath injection (untrusted data reaches an XPath expression that is evaluated)",
    "CWE-94": "code injection (untrusted data reaches eval / dynamic code execution)",
    "CWE-95": "code injection (untrusted data reaches eval / dynamic code execution)",
    "CWE-502": "insecure deserialization (untrusted data is deserialized with an unsafe deserializer)",
    "CWE-601": "open redirect (untrusted data controls a redirect target)",
    "CWE-611": "XML external entity injection (untrusted XML is parsed with external entities enabled)",
    "CWE-330": "insecure randomness (a non-cryptographic PRNG such as Python's random module is used for a session value, cookie, token or other security-sensitive value)",
    "CWE-501": "trust boundary violation (untrusted data is stored into a trusted store such as the server-side session)",
    "CWE-1321": "prototype pollution (untrusted keys are merged into objects without filtering __proto__ / constructor)",
}
GENERIC_PROMPT = """Decide whether the following {lang} code is vulnerable to {desc}.

Untrusted data = anything derived from an incoming request or other external input (HTTP parameters, headers, cookies,
body, CLI args, environment, files or messages from users).
Trace precisely what value finally reaches the sink on the path that ACTUALLY executes:
- Evaluate constant expressions and conditions exactly. Branches that cannot execute are dead code: ignore them.
- Track collections exactly (0-based indexes; write out contents after each add / remove / put).
- A value replaced by a constant, validated against an allow-list, or properly sanitized for this sink is NOT vulnerable.
Only the flow into this kind of sink matters; ignore other issues.

```
{code}
```

Think step by step in at most 12 short lines, then end with exactly one line:
VERDICT: VULNERABLE  or  VERDICT: SAFE"""


# v3：真實專案抽查（funnel 16 筆人工核對）看到的兩種通用錯誤 → 補兩條通用資安知識：
#   模板引擎預設會跳脫（Blade / Twig / Jinja {{ }}、Vue / JSX 綁定）；伺服器設定 / 常數 / 管理者設定不是外部輸入
GENERIC_PROMPT_V3 = """Decide whether the following {lang} code is vulnerable to {desc}.

Untrusted data = anything derived from an incoming request or other external input (HTTP parameters, headers, cookies,
body, uploaded files, messages from users). A parameter of the function shown whose caller is not shown may be untrusted.
NOT untrusted: constants, server-side configuration files and settings, values set by administrators, environment of the
server, and values computed only from those.
Trace precisely what value finally reaches the sink on the path that ACTUALLY executes:
- Evaluate constant expressions and conditions exactly. Branches that cannot execute are dead code: ignore them.
- Track collections exactly (0-based indexes; write out contents after each add / remove / put).
- A value replaced by a constant, validated against an allow-list, or properly sanitized for this sink is NOT vulnerable.
- Template engines escape output by default: Blade / Twig / Jinja2 / Django `{{{{ }}}}`, Vue `{{{{ }}}}` and `:attr` bindings,
  React JSX expressions. Only raw output is an XSS sink: `{{!! !!}}`, `|raw`, `|safe`, `mark_safe`, `v-html`,
  `dangerouslySetInnerHTML`, `innerHTML`, `document.write`, or echo / print / response writes without HTML encoding.
Only the flow into this kind of sink matters; ignore other issues.

```
{code}
```

Think step by step in at most 12 short lines, then end with exactly one line:
VERDICT: VULNERABLE  or  VERDICT: SAFE"""
GENERIC_PROMPTS = {"v2": GENERIC_PROMPT, "v3": GENERIC_PROMPT_V3}


def generic_prompt(code, lang, cwes, version=None):
    """回傳 prompt；CWE 不是資料流類（weak crypto 等）時回傳 None。version 預設讀環境變數 TRIAGE_GENERIC（v2；v3 實測未採用，見 NOTES）。"""
    tpl = GENERIC_PROMPTS[version or os.environ.get("TRIAGE_GENERIC", "v2")]
    for c in cwes:
        if c in CWE_DESC:
            return tpl.format(lang=lang, desc=CWE_DESC[c], code=code)
    return None


def strip_header(src):
    # 去掉檔頭授權註解（不含資訊，省 token）
    return re.sub(r"\A/\*\*.*?\*/\s*", "", src, flags=re.S)


def file_cats(r):
    cats = set()
    for k in ("confirmed", "disputed", "filtered", "engine_only"):
        for h in r[k]:
            cw = set(h.get("semgrep_cwes") or []) | {h.get("engine_cwe") or h.get("cwe")} | set(h.get("cwes") or [])
            for c, s in CAT_CWES.items():
                if cw & s:
                    cats.add(c)
    return cats


def load_truth(path):
    truth = {}
    for row in csv.reader(open(path)):
        if row and not row[0].startswith("#"):
            truth[row[0].strip()] = (row[1].strip(), row[2].strip() == "true")
    return truth


def collect(scan, only_cat=None):
    """only_cat：{test: 該題類別}。官方計分只看每題自己類別有沒有被回報，其他類別的判斷不影響分數，
    所以只問 (題目, 該題類別) 與全部都問的分數完全相同，只是省計算。不使用答案的 true/false。"""
    jobs = []
    for r in json.load(open(scan, encoding="utf-8"))["results"]:
        m = re.search(r"(BenchmarkTest\d{5})\.java$", r["file"])
        if not m:
            continue
        for c in sorted(file_cats(r) & TAINT_CATS):
            if only_cat is not None and only_cat.get(m.group(1)) != c:
                continue
            jobs.append({"test": m.group(1), "cat": c, "file": r["file"]})
    return jobs


def parse(text):
    m = re.findall(r"VERDICT:\s*\**\s*(VULNERABLE|SAFE)", text, flags=re.I)
    return m[-1].upper() if m else None


def worker(device, model, draft, jobs, out_path, max_new, batch):
    os.environ.setdefault("OV_CACHE", os.path.expanduser("~/work/ov_cache"))
    import openvino_genai as ov_genai
    sc = ov_genai.SchedulerConfig()
    sc.cache_size = int(os.environ.get("KV_CACHE_GB", "10"))
    props = {"DYNAMIC_QUANTIZATION_GROUP_SIZE": "0", "CACHE_DIR": os.environ["OV_CACHE"]}
    if draft:
        props["draft_model"] = ov_genai.draft_model(draft, device, **props)
    pipe = ov_genai.ContinuousBatchingPipeline(model, sc, device, props)
    tok = pipe.get_tokenizer()
    cfg = ov_genai.GenerationConfig()
    cfg.max_new_tokens = max_new
    cfg.do_sample = False
    cfg.apply_chat_template = False
    # 同步暖機（xe driver 新 context 的頭幾個 job 偶爾 timeout）
    pipe.generate([tok.apply_chat_template([{"role": "user", "content": "hi"}], add_generation_prompt=True)], [cfg])
    with open(out_path, "a", encoding="utf-8") as fo:
        for i in range(0, len(jobs), batch):
            chunk = jobs[i:i + batch]
            prompts = [tok.apply_chat_template(
                [{"role": "system", "content": SYSTEM},
                 {"role": "user", "content": j["prompt"] if "prompt" in j else
                  GENERIC_PROMPTS["v3" if os.environ.get("TRIAGE_PROMPT") == "v3" else "v2"].format(
                      lang="Java", desc=CAT_DESC[j["cat"]], code=strip_header(open(j["file"], encoding="utf-8").read()))
                  if os.environ.get("TRIAGE_PROMPT") in ("v3", "gv2") else PROMPTS[os.environ.get("TRIAGE_PROMPT", "v1")].format(desc=CAT_DESC[j["cat"]],
                                                           code=strip_header(open(j["file"], encoding="utf-8").read()))}],
                add_generation_prompt=True) for j in chunk]
            t = time.perf_counter()
            res = pipe.generate(prompts, [cfg] * len(prompts))
            texts = [r.m_generation_ids[0] if hasattr(r, "m_generation_ids") else r.texts[0] for r in res]
            # B70 + CB 批次偶爾整串輸出 "!!!!"（約 2–7%）；單獨重跑就正常 → 自動重試一次
            for k, txt in enumerate(texts):
                if parse(txt) is None and txt.count("!") > 50:
                    r1 = pipe.generate([prompts[k]], [cfg])[0]
                    texts[k] = r1.m_generation_ids[0] if hasattr(r1, "m_generation_ids") else r1.texts[0]
            dt = time.perf_counter() - t
            for j, txt in zip(chunk, texts):
                fo.write(json.dumps({**{k: v for k, v in j.items() if k not in ("prompt", "file")},
                                     "verdict": parse(txt), "text": txt, "device": device}, ensure_ascii=False) + "\n")
            fo.flush()
            print(f"[{device}] {i + len(chunk)}/{len(jobs)}  batch {dt:.1f}s", flush=True)


def cmd_run(a):
    only = {t: c for t, (c, _) in load_truth(a.expected).items()} if a.expected else None
    jobs = collect(a.scan, only)
    if a.limit:
        jobs = jobs[::max(1, len(jobs) // a.limit)][:a.limit]
    done = set()
    if os.path.exists(a.out):
        done = {(d["test"], d["cat"]) for d in map(json.loads, open(a.out, encoding="utf-8"))}
    jobs = [j for j in jobs if (j["test"], j["cat"]) not in done]
    devs = a.devices.split(",")
    print(f"{len(jobs)} jobs ({len(done)} already done) on {devs}", flush=True)
    t = time.perf_counter()
    ps = []
    for k, d in enumerate(devs):
        part = a.out + f".{d}"
        p = mp.Process(target=worker, args=(d, a.model, a.draft, jobs[k::len(devs)], part, a.max_new_tokens, a.batch))
        p.start()
        ps.append((p, part))
    for p, part in ps:
        p.join()
    with open(a.out, "a", encoding="utf-8") as fo:
        for p, part in ps:
            if os.path.exists(part):
                fo.write(open(part, encoding="utf-8").read())
                os.remove(part)
    print(f"done in {time.perf_counter() - t:.0f}s; exit codes {[p.exitcode for p, _ in ps]}")


def cmd_score(a):
    truth = load_truth(a.expected)
    flagged = {}
    for r in json.load(open(a.scan, encoding="utf-8"))["results"]:
        m = re.search(r"(BenchmarkTest\d{5})\.java$", r["file"])
        if m:
            flagged[m.group(1)] = file_cats(r)
    verdict = {(d["test"], d["cat"]): d["verdict"] for d in map(json.loads, open(a.verdicts, encoding="utf-8"))}
    if a.split in ("odd", "even"):
        keep = 1 if a.split == "odd" else 0
        truth = {t: v for t, v in truth.items() if int(t[-5:]) % 2 == keep}
    unparsed = sum(v is None for v in verdict.values())

    def hit(system, t, cat):
        if cat not in flagged.get(t, set()):
            return False
        if system == "semgrep" or cat not in TAINT_CATS:
            return True
        v = verdict.get((t, cat))
        return v != "SAFE"  # 缺 / 解析失敗 → 保守當成有洞

    out = {"verdicts": len(verdict), "unparsed": unparsed, "systems": {}}
    for system in ("semgrep", "semgrep+llm"):
        cats = {}
        for cat in sorted(CAT_CWES):
            tp = fn = fp = tn = 0
            for t, (c, vuln) in truth.items():
                if c != cat:
                    continue
                h = hit(system, t, cat)
                if vuln:
                    tp += h
                    fn += not h
                else:
                    fp += h
                    tn += not h
            tpr, fpr = tp / (tp + fn), fp / (fp + tn)
            cats[cat] = {"TP": tp, "FN": fn, "FP": fp, "TN": tn, "TPR": round(tpr, 3), "FPR": round(fpr, 3),
                         "Youden": round(tpr - fpr, 3)}
        avg = {k: round(sum(c[k] for c in cats.values()) / len(cats), 3) for k in ("TPR", "FPR", "Youden")}
        out["systems"][system] = {"average": avg, "categories": cats}
    if a.out:
        json.dump(out, open(a.out, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    print(f"verdicts {len(verdict)}, unparsed {unparsed}")
    print(f"{'category':12s}{'semgrep TPR/FPR/Y':>24s}{'semgrep+LLM TPR/FPR/Y':>28s}")
    for cat in sorted(CAT_CWES):
        s, l = out["systems"]["semgrep"]["categories"][cat], out["systems"]["semgrep+llm"]["categories"][cat]
        print(f"{cat:12s}{s['TPR']:>8.2f}{s['FPR']:>7.2f}{s['Youden']:>8.2f}   {l['TPR']:>8.2f}{l['FPR']:>7.2f}{l['Youden']:>8.2f}")
    for sname in out["systems"]:
        print(sname, out["systems"][sname]["average"])


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--scan", required=True)
    r.add_argument("--model", required=True)
    r.add_argument("--draft", default="")
    r.add_argument("--expected", default="", help="只問每題自己的類別（分數不變、省計算；只讀類別欄）")
    r.add_argument("--devices", default="GPU.0,GPU.1")
    r.add_argument("--out", required=True)
    r.add_argument("--max-new-tokens", type=int, default=320)
    r.add_argument("--batch", type=int, default=48)
    r.add_argument("--limit", type=int, default=0, help="只跑均勻抽樣的 N 題（檢查格式用）")
    s = sub.add_parser("score")
    s.add_argument("--scan", required=True)
    s.add_argument("--verdicts", required=True)
    s.add_argument("--expected", required=True)
    s.add_argument("--out", default="")
    s.add_argument("--split", default="all", choices=["all", "odd", "even"], help="odd = held-out（v2 prompt 只看過 even 的錯誤）")
    a = ap.parse_args()
    (cmd_run if a.cmd == "run" else cmd_score)(a)


if __name__ == "__main__":
    mp.set_start_method("spawn")
    main()
