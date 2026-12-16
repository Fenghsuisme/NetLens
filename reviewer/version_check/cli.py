# -*- coding: utf-8 -*-
"""
cli.py — 版本檢查獨立執行入口

  cd reviewer
  python -m version_check.cli <專案路徑> [--mode manual|ai|agent] [--llm local_vllm|local_openvino|cloud]
                              [--target minimal|steady|latest|<版本>]
                              [--db <快照路徑>] [--out result.json] [--no-runtime]
  （從 repo 根目錄：python -m reviewer.version_check.cli ...）

預設 --mode manual（不呼叫任何 LLM）。--mode ai 預設使用本地模型（local_vllm）；
雲端必須明確指定 --llm cloud。掃描時不連網（只有 --llm cloud 會連到外部服務）。
--mode agent：不呼叫任何 LLM，輸出給使用者自己的 AI 助理（例如 Claude Code）判斷用的 JSON。

相容性檢查只跑一次：從目前版本跑到最遠的候選版本，再依每個命中位置的 introduced_in
算出「升到各候選版本要處理幾處」，讓使用者自己選。
"""
import argparse
import functools
import json
import os
import sys
import time

from . import LANGUAGES
from . import assess as A
from . import compat as C
from . import detect as D
from . import report as R
from . import versions as V
from .db import SnapshotNotFound, VersionDB


def run(project, mode="manual", llm=None, db_path=None, use_runtime=True, target=None,
        languages=LANGUAGES, llm_base_url=None, llm_model=None, progress=None, compat_range=None):
    """
    執行完整版本檢查，回傳結果 dict（JSON 可序列化）。
    target：None（預設建議）| "minimal" | "steady" | "latest" | 版本字串（例如 "8.3"）
    """
    t0 = time.perf_counter()
    project = os.path.abspath(project)
    db = VersionDB(db_path)
    backend = None
    if mode == "ai":
        from .llm_backends import make_backend
        backend = make_backend(llm or "local_vllm", llm_base_url, llm_model)

    result = {
        "tool": "netlens-version-check", "schema": 2,
        "project": project, "mode": mode, "target_request": target,
        "llm": ({"backend": backend.name, "model": backend.model,
                 "base_url": getattr(backend, "base_url", None)} if backend else None),
        "db": {"path": db.path, "generated_at": db.generated_at, "date": db.date,
               "sources": db.snap.get("sources", {})},
        "languages": [],
    }
    t_detect = t_compat = t_llm = 0.0
    for lang in languages:
        t1 = time.perf_counter()
        det = D.detect(project, lang, use_runtime=use_runtime)
        if det is None:
            continue
        ass = A.assess(det, db, target)
        t_detect += time.perf_counter() - t1

        t2 = time.perf_counter()
        changes = db.changes(lang)
        cfrom = det.get("version")
        versions = [o["version"] for o in ass["options"].values()]
        scan_to = max(versions, key=functools.cmp_to_key(V.cmp)) if versions else None
        if compat_range:  # 手動指定相容性檢查區間（量誤報、Demo 用），不影響燈號與建議版本
            cfrom, scan_to = compat_range
        appl = C.applicable_changes(changes, cfrom, scan_to, lang)
        hits, manual, errors = [], [], []
        if appl:
            try:
                hits, manual, errors = C.scan(project, lang, appl)
            except C.SemgrepError as e:
                errors.append(str(e))
                manual = [c for c in appl if not c.get("detectable")]
        intro = {c["id"]: c["introduced_in"] for c in appl}
        for h in hits:
            h["introduced_in"] = intro.get(h["change_id"])
        covered = db.covered_through(lang)
        by_option = {}
        if cfrom:
            for k, o in ass["options"].items():
                by_option[k] = _option_cost(o, cfrom, hits, manual, covered, lang)
        t_compat += time.perf_counter() - t2

        if backend and hits:
            t3 = time.perf_counter()
            from .advisor import advise
            advise(backend, hits, {c["id"]: c for c in appl}, lang, cfrom, scan_to, progress)
            t_llm += time.perf_counter() - t3

        result["languages"].append({
            "detect": det, "assessment": ass,
            "compat": {
                "from": cfrom,
                "target": ass.get("target"),
                "target_key": ass.get("target_key"),
                "scan_to": scan_to,
                "covered_through": covered,
                "range_overridden": bool(compat_range),
                "applicable": [c["id"] for c in appl],
                "changes": appl,
                "hits": hits,
                "manual": manual,
                "errors": errors,
                "by_option": by_option,
                "summary": _summary(hits, appl, manual),
            },
        })
    result["timing"] = {"detect_assess_s": round(t_detect, 2), "compat_s": round(t_compat, 2),
                        "total_s": round(time.perf_counter() - t0, 2)}
    if backend:
        result["timing"]["llm_s"] = round(t_llm, 2)
    return result


def _option_cost(opt, cfrom, hits, manual, covered, lang):
    """升到這個候選版本要處理的位置數（目前版本線 < introduced_in ≤ 候選版本線）。"""
    cur = V.cycle_of(cfrom, lang)
    tgt = V.cycle_of(opt["version"], lang)

    def inr(i):
        return bool(i) and V.cmp(cur, i) < 0 <= V.cmp(tgt, i)

    oh = [h for h in hits if inr(h.get("introduced_in"))]
    return {
        "version": opt["version"],
        "hits": len(oh),
        "changes_hit": len({h["change_id"] for h in oh}),
        "manual_changes": sum(1 for m in manual if inr(m.get("introduced_in"))),
        "covered_through": covered,
        "beyond_coverage": bool(covered) and V.cmp(tgt, covered) > 0,
    }


def _summary(hits, appl, manual):
    s = {"hits": len(hits), "applicable_changes": len(appl),
         "detectable_changes": sum(1 for c in appl if c.get("detectable")),
         "manual_changes": len(manual),
         "changes_hit": len({h["change_id"] for h in hits})}
    if any("ai" in h for h in hits):
        for k in ("breaks", "warning", "none", "unknown"):
            s[f"ai_{k}"] = sum(1 for h in hits if h.get("ai", {}).get("impact") == k)
    return s


def _rerun_cmd(a):
    """agent 模式：取得其他頁或改目標時要執行的指令（不含 --page）。"""
    parts = [sys.executable, "-m", "version_check.cli", os.path.abspath(a.project), "--mode", "agent"]
    if a.no_runtime:
        parts.append("--no-runtime")
    if a.lang:
        parts += ["--lang", a.lang]
    if a.db:
        parts += ["--db", os.path.abspath(a.db)]
    if a.page_size != 20:
        parts += ["--page-size", str(a.page_size)]
    return {"cwd": os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "argv": parts,
            "target": a.target}


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8")
        except (AttributeError, ValueError):
            pass
    ap = argparse.ArgumentParser(description="NetLens 版本檢查（PHP / Node.js / Python 執行環境）")
    ap.add_argument("project", help="專案路徑")
    ap.add_argument("--mode", choices=("manual", "ai", "agent"), default="manual",
                    help="manual：只列出位置與官方連結（預設）；ai：LLM 判斷影響；"
                         "agent：輸出給使用者自己的 AI 助理判斷用的 JSON（不呼叫 LLM）")
    ap.add_argument("--llm", choices=("local_vllm", "local_openvino", "cloud"), default="local_vllm",
                    help="AI 模式的後端（預設本地 local_vllm；雲端必須明確指定 cloud）")
    ap.add_argument("--llm-base-url", help="覆寫 OpenAI 相容 API 位址（例如 Ollama：http://localhost:11434/v1）")
    ap.add_argument("--llm-model", help="覆寫模型名稱（local_openvino 為模型目錄）")
    ap.add_argument("--target",
                    help="升級目標：minimal（最小變動）、steady（穩健）、latest（最新長期），"
                         "或版本（例如 8.3、8.3.37）；不指定時用預設建議")
    ap.add_argument("--db", help="快照路徑（預設 data/version_db/ 下最新的 snapshot_*.json）")
    ap.add_argument("--out", help="輸出 JSON 檔（完整結果）")
    ap.add_argument("--no-runtime", action="store_true",
                    help="不執行 php -v / node -v / python --version，只看設定檔（掃描別台機器的專案時用）")
    ap.add_argument("--lang", help="只檢查指定語言，逗號分隔（php,nodejs,python）")
    ap.add_argument("--snippets", action="store_true", help="終端機報告附上命中位置所在函式")
    ap.add_argument("--compat-range", metavar="FROM:TO",
                    help="手動指定相容性檢查的版本區間（例如 8.1:8.4），不影響燈號；量誤報或 Demo 用")
    ap.add_argument("--page", type=int, default=1, help="agent 模式：第幾頁命中位置（預設 1）")
    ap.add_argument("--page-size", type=int, default=20, help="agent 模式：每頁幾個命中位置（預設 20）")
    a = ap.parse_args(argv)
    crange = None
    if a.compat_range:
        if ":" not in a.compat_range:
            ap.error("--compat-range 格式為 FROM:TO，例如 8.1:8.4")
        crange = tuple(x.strip() for x in a.compat_range.split(":", 1))
    if a.page < 1 or a.page_size < 1:
        ap.error("--page 與 --page-size 必須 ≥ 1")

    if not os.path.isdir(a.project):
        ap.error(f"找不到專案目錄：{a.project}")
    langs = tuple(x.strip() for x in a.lang.split(",")) if a.lang else LANGUAGES

    def progress(i, n, h):
        print(f"  LLM 判斷 {i}/{n}：{h['file']}:{h['line']}", file=sys.stderr)

    try:
        res = run(a.project, a.mode, a.llm, a.db, not a.no_runtime, a.target, langs,
                  a.llm_base_url, a.llm_model, progress, crange)
    except (SnapshotNotFound, A.TargetError) as e:
        print(str(e), file=sys.stderr)
        return 2
    except Exception as e:
        from .llm_backends import LLMError
        if isinstance(e, LLMError):
            print(f"LLM 後端錯誤：{e}", file=sys.stderr)
            return 3
        raise
    if a.mode == "agent":
        from .agent import build_payload
        print(json.dumps(build_payload(res, a.page, a.page_size, _rerun_cmd(a)), ensure_ascii=False, indent=1))
    else:
        print(R.render(res, a.snippets))
    if a.out:
        with open(a.out, "w", encoding="utf-8") as f:
            json.dump(res, f, ensure_ascii=False, indent=1)
        print(f"JSON 已輸出：{a.out}", file=sys.stderr if a.mode == "agent" else sys.stdout)
    return 0


if __name__ == "__main__":
    sys.exit(main())
