# -*- coding: utf-8 -*-
"""
相容性規則測試：每條規則至少 1 個正例（positive.*）與 1 個反例（negative.*）

  cd reviewer && python tests/compat/run_rule_tests.py [php|nodejs|python ...]

正例中，註解「ruleid: <rule_id>」的下一行必須被該規則命中，且不能有多餘命中；
反例中不能有任何該規則的命中；Semgrep 不能有 errors（語法錯誤的規則會靜默失效）。
套用與正式掃描相同的 postfilter。
"""
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REVIEWER = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, REVIEWER)

from version_check import COMPAT_RULES_DIR  # noqa: E402
from version_check.compat import POSTFILTERS, run_semgrep  # noqa: E402

ANN = re.compile(r"(?://|#)\s*ruleid:\s*([\w-]+)")


def expected_lines(path, rid):
    lines = open(path, encoding="utf-8").read().split("\n")
    return {i + 2 for i, l in enumerate(lines) if (m := ANN.search(l)) and m.group(1) == rid}


def run_lang(lang):
    rules_dir = os.path.join(COMPAT_RULES_DIR, lang)
    tests_dir = os.path.join(HERE, lang)
    rules = sorted(f[:-4] for f in os.listdir(rules_dir) if f.endswith(".yml"))
    data = run_semgrep([os.path.join(rules_dir, r + ".yml") for r in rules], tests_dir)
    errs = data.get("errors", [])
    got = {}
    texts = {}
    for r in data["results"]:
        rid = r["check_id"].rsplit(".", 1)[-1]
        path = os.path.normcase(os.path.abspath(r["path"]))
        line = r["start"]["line"]
        pf = POSTFILTERS.get(r.get("extra", {}).get("metadata", {}).get("postfilter"))
        if pf:
            if path not in texts:
                texts[path] = open(path, encoding="utf-8").read()
            mv = {k: v.get("abstract_content", "") for k, v in r["extra"].get("metavars", {}).items()}
            if not pf(texts[path], line, mv):
                continue
        got.setdefault((rid, path), set()).add(line)

    ok = fail = 0
    for rid in rules:
        d = os.path.join(tests_dir, rid)
        if not os.path.isdir(d):
            print(f"  ✗ {rid}: 缺少測試目錄")
            fail += 1
            continue
        files = os.listdir(d)
        pos = [f for f in files if f.startswith("positive")]
        neg = [f for f in files if f.startswith("negative")]
        problems = []
        if not pos or not neg:
            problems.append("正例或反例缺檔")
        for f in pos:
            p = os.path.normcase(os.path.abspath(os.path.join(d, f)))
            exp = expected_lines(p, rid)
            act = got.get((rid, p), set())
            if not exp:
                problems.append(f"{f} 沒有 ruleid 標註")
            if exp - act:
                problems.append(f"{f} 漏抓第 {sorted(exp - act)} 行")
            if act - exp:
                problems.append(f"{f} 多抓第 {sorted(act - exp)} 行")
        for f in neg:
            p = os.path.normcase(os.path.abspath(os.path.join(d, f)))
            act = got.get((rid, p), set())
            if act:
                problems.append(f"{f} 誤報第 {sorted(act)} 行")
        if problems:
            fail += 1
            print(f"  ✗ {rid}: " + "；".join(problems))
        else:
            ok += 1
            print(f"  ✓ {rid}")
    for e in errs:
        fail += 1
        print(f"  ✗ Semgrep error: {e.get('type')} {str(e.get('message'))[:300]}")
    return ok, fail


def main():
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8")
        except (AttributeError, ValueError):
            pass
    langs = sys.argv[1:] or [l for l in ("php", "nodejs", "python")
                             if os.path.isdir(os.path.join(COMPAT_RULES_DIR, l))]
    tot_ok = tot_fail = 0
    for lang in langs:
        print(f"[{lang}]")
        ok, fail = run_lang(lang)
        tot_ok += ok
        tot_fail += fail
    print(f"\n通過 {tot_ok}，失敗 {tot_fail}")
    return 1 if tot_fail else 0


if __name__ == "__main__":
    sys.exit(main())
