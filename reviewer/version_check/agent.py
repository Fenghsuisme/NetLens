# -*- coding: utf-8 -*-
"""
agent.py — agent 模式：把版本檢查結果整理成「給使用者自己的 AI 助理判斷用」的 JSON

原理：規則選點、模型判斷。NetLens 只做偵測、比對快照、Semgrep 選點（不呼叫任何 LLM、不連網），
每個命中位置附上官方變更說明、官方連結與所在函式，再附上判斷指示；
使用者的 AI 助理（例如 Claude Code）讀這份 JSON，在自己的對話裡判斷影響、向使用者說明，
並請使用者選擇升級目標。修改程式碼一律要使用者同意。

命中位置很多時分頁（--page / --page-size），避免一次塞太多內容。
"""
import shlex
import subprocess

from .report import LANG_NAME, LEVEL_LABEL

INSTRUCTIONS = [
    "你是使用者的開發助理。這份 JSON 是 NetLens 版本檢查的結果：NetLens 已用規則找出位置，"
    "影響判斷交給你。所有版本號、CVE、變更內容以這份 JSON 與 official_url 為準，不要用通用知識補充或猜測。",
    "1. 先用使用者看得懂的話說明每個語言的燈號、原因，並註明資料庫快照日期（db_date）。",
    "2. 逐一判斷 hits 中每個位置升級後的影響：breaks（會出錯或結果改變）、warning（仍可執行但有棄用警告）、"
    "none（實際上不受影響，例如規則誤判）。只根據該位置的 change 說明與 snippet 判斷；"
    "資訊不足時說明不確定，不要編造 API。",
    "3. 把 options（候選版本）整理成表格給使用者：版本、官方支援到期日、要處理的位置數（cost.hits）、"
    "需人工確認的變更數、升級後仍受影響的 CVE。標出 default_target（預設建議），請使用者選擇要升到哪一版。"
    "cost.beyond_coverage 為 true 時，要提醒「NetLens 的變更資料只整理到 covered_through，之後的版本變更需人工對照官方遷移指南」。",
    "4. manual_changes 是無法用規則偵測的變更，列出標題與官方連結，請使用者人工確認。",
    "5. 不要自行升級執行環境或修改程式碼。使用者明確同意後才協助修改，並只改與所選目標版本相關的位置"
    "（hit.introduced_in ≤ 目標版本線）。",
    "6. page.has_more 為 true 時，取得其餘位置後再做總結：有 page.next_command 就執行它；"
    "透過 MCP 工具呼叫時，改用 page.next_page 當 page 參數再呼叫一次。"
    "使用者選了不同的目標時，可執行 commands.with_target（把 <TARGET> 換成 minimal / steady / latest 或版本號），"
    "或以 target 參數再呼叫工具。",
    "7. 最後提醒：變更清單不是完整清單，規則也可能漏掉寫法不同的程式，升級後仍需執行測試。",
]

RESPONSE_GUIDE = {
    "impact": ["breaks", "warning", "none"],
    "per_hit": "位置（file:line）、impact、一句話理由（指出第幾行、為什麼）、建議寫法（需人工確認）",
}


def _numbered(snippet, start):
    return "\n".join(f"{start + i:>4}| {l}" for i, l in enumerate((snippet or "").split("\n")))


def _cmd(rerun, extra):
    argv = rerun["argv"] + extra
    joined = subprocess.list2cmdline(argv) if _is_windows() else " ".join(shlex.quote(x) for x in argv)
    return {"cwd": rerun["cwd"], "command": joined}


def _is_windows():
    import os
    return os.name == "nt"


def build_payload(result, page=1, page_size=20, rerun=None):
    langs, all_hits, changes = [], [], {}
    for L in result["languages"]:
        d, a, c = L["detect"], L["assessment"], L.get("compat") or {}
        lang = d["language"]
        chg = {x["id"]: x for x in c.get("changes", [])}
        opts = []
        for k, o in a.get("options", {}).items():
            opts.append({
                "key": k, "label_zh": o["label_zh"], "version": o["version"], "cycle": o["cycle"],
                "eol": o["eol"], "support_days": o["support_days"], "lts": o["lts"],
                "remaining_cves": o["remaining_cves"],
                "remaining_serious_cves": o["remaining_serious_cves"],
                "cost": c.get("by_option", {}).get(k),
                "is_default": k == a.get("target_key"),
            })
        langs.append({
            "language": lang, "language_name": LANG_NAME.get(lang, lang),
            "detected_version": d.get("version"), "evidence": d.get("evidence"), "basis": d.get("basis"),
            "level": a["level"], "level_label": LEVEL_LABEL.get(a["level"]),
            "reasons": a["reasons"], "notes": a.get("notes", []),
            "cves_top": [{k: x.get(k) for k in ("id", "cvss", "kev", "fixed_in", "url", "patched_by_distro")}
                         for x in a.get("cves", [])[:8]],
            "cves_total": len(a.get("cves", [])),
            "options": opts,
            "default_target": a.get("target"),
            "compat_scanned": {"from": c.get("from"), "to": c.get("scan_to"),
                               "covered_through": c.get("covered_through"),
                               "hits": len(c.get("hits", []))},
            "manual_changes": [{"id": m["id"], "title_zh": m["title_zh"], "introduced_in": m["introduced_in"],
                                "official_url": m["official_url"]} for m in c.get("manual", [])],
            "errors": c.get("errors", []),
        })
        for h in c.get("hits", []):
            ch = chg.get(h["change_id"], {})
            changes.setdefault(h["change_id"], {
                "id": h["change_id"], "language": lang, "introduced_in": ch.get("introduced_in"),
                "type": ch.get("type"), "title_zh": ch.get("title_zh"),
                "description_zh": ch.get("description_zh"), "official_url": ch.get("official_url"),
            })
            all_hits.append({
                "language": lang, "file": h["file"], "line": h["line"], "code": h.get("code"),
                "change_id": h["change_id"], "introduced_in": h.get("introduced_in"),
                "snippet": _numbered(h.get("snippet"), h.get("snippet_start", h["line"])),
            })
            if h.get("verified_note"):
                all_hits[-1]["verified_note"] = h["verified_note"]
            if h.get("unverified_note"):
                all_hits[-1]["unverified_note"] = h["unverified_note"]

    total = len(all_hits)
    pages = max(1, -(-total // page_size))
    lo = (page - 1) * page_size
    shown = all_hits[lo:lo + page_size]
    for i, h in enumerate(shown, lo + 1):
        h["id"] = i
    used = {h["change_id"] for h in shown}

    payload = {
        "tool": "netlens-version-check", "mode": "agent",
        "db_date": result["db"]["date"],
        "instructions_for_agent": INSTRUCTIONS,
        "response_guide": RESPONSE_GUIDE,
        "project": result["project"],
        "languages": langs,
        "changes": [changes[k] for k in changes if k in used],
        "hits": shown,
        "page": {"page": page, "pages": pages, "page_size": page_size, "total_hits": total,
                 "has_more": page < pages, "next_page": page + 1 if page < pages else None},
    }
    if rerun:
        base = list(rerun["argv"])
        if rerun.get("target"):
            base += ["--target", rerun["target"]]
        r = dict(rerun, argv=base)
        if page < pages:
            payload["page"]["next_command"] = _cmd(r, ["--page", str(page + 1)])
        payload["commands"] = {"with_target": _cmd(rerun, ["--target", "<TARGET>"])}
    return payload
