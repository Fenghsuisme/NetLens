# -*- coding: utf-8 -*-
"""report.py — 終端機報告（JSON 由 cli.run() 的回傳值直接輸出）"""

LEVEL_LABEL = {"red": "🔴 立即更新", "yellow": "🟡 建議更新", "green": "🟢 正常", "unknown": "⚪ 無法判斷"}
LANG_NAME = {"php": "PHP", "nodejs": "Node.js", "python": "Python"}
IMPACT_LABEL = {"breaks": "breaks ", "warning": "warning", "none": "none   ", "unknown": "unknown"}


def render(result, show_snippets=False):
    out = []
    out.append(f"=== 版本檢查（資料庫日期：{result['db']['date']}）===")
    if not result["languages"]:
        out.append("  找不到 PHP / Node.js / Python 的版本資訊或原始碼。")
    for L in result["languages"]:
        d, a, c = L["detect"], L["assessment"], L.get("compat") or {}
        src = "、".join(d["evidence"]) or "—"
        ver = d.get("version") or "?"
        out.append(f"{LANG_NAME[d['language']]} {ver}（來源：{src}；{d.get('basis', '')}）  {LEVEL_LABEL[a['level']]}")
        if a["reasons"]:
            out.append("  原因：" + "；".join(a["reasons"]))
        for n in a.get("notes", []):
            out.append("  註：" + n)
        opts = a.get("options", {})
        if opts:
            out.append("  候選版本（升級目標由你決定，可用 --target 指定）：")
            seen = set()
            for k, o in opts.items():
                cost = (c.get("by_option") or {}).get(k) or {}
                star = "  ← 預設建議" if k == a.get("target_key") else ""
                dup = "（與上面相同）" if o["version"] in seen else ""
                seen.add(o["version"])
                line = f"    {o['label_zh']:　<4} {o['version']:<9}（{o['cycle']} 線支援到 {o['eol']}）"
                if cost:
                    known = "已整理的變更中" if cost.get("beyond_coverage") else ""
                    line += f" → {known}要處理 {cost['hits']} 處"
                    if cost.get("manual_changes"):
                        line += f"、人工確認 {cost['manual_changes']} 項"
                out.append(line + dup + star)
                if cost.get("beyond_coverage"):
                    out.append(f"           ⚠ 變更資料只整理到 {cost['covered_through']}，之後版本的變更需人工對照官方遷移指南")
                if o.get("remaining_serious_cves"):
                    sc = o["remaining_serious_cves"]
                    out.append(f"           ✗ 仍受 {len(sc)} 個 KEV 或 CVSS ≥ 9.0 的 CVE 影響：{', '.join(sc[:5])}")
                if o.get("remaining_cves"):
                    out.append(f"           ⚠ 仍受 {len(o['remaining_cves'])} 個 CVE 影響：{', '.join(o['remaining_cves'][:5])}")
        elif a["level"] in ("red", "yellow"):
            out.append("  建議版本：快照中找不到仍受支援的版本線")

        if c:
            tgt = c.get("scan_to")
            if not tgt:
                out.append("  相容性檢查：不需要（沒有可升級的版本）")
            else:
                hits = c.get("hits", [])
                note = "，手動指定區間" if c.get("range_overridden") else ""
                unv = sum(1 for h in hits if h.get("unverified_note"))
                unv_s = f"（其中 {unv} 個無法確認，標 ?，需人工確認）" if unv else ""
                out.append(f"  相容性檢查（{c.get('from') or ver} → {tgt}，{len(c.get('applicable', []))} 項變更{note}）："
                           f"{len(hits)} 個位置受影響{unv_s}")
                chg = {x["id"]: x for x in c.get("changes", [])}
                for h in hits:
                    ch = chg.get(h["change_id"], {})
                    title = f"{ch.get('title_zh', h['change_id'])}（{ch.get('introduced_in', '')}）"
                    ai = h.get("ai")
                    if ai:
                        tag = IMPACT_LABEL.get(ai["impact"], ai["impact"])
                        line = f"    [{tag}] {h['file']}:{h['line']}  {title}"
                        if ai.get("suggested_fix"):
                            line += f"  → 建議：{_one_line(ai['suggested_fix'])}"
                        out.append(line)
                        if ai.get("explanation_zh"):
                            out.append(f"              {_one_line(ai['explanation_zh'], 160)}")
                    else:
                        mark = "? " if h.get("unverified_note") else ""
                        out.append(f"    {mark}{h['file']}:{h['line']}  {title}")
                        out.append(f"        {h.get('code', '')}")
                        out.append(f"        官方說明：{ch.get('official_url', '')}")
                    if show_snippets and h.get("snippet"):
                        for i, s in enumerate(h["snippet"].split("\n")):
                            out.append(f"        {h['snippet_start'] + i:>4}| {s}")
                manual = c.get("manual", [])
                if manual:
                    out.append(f"  需人工確認的變更：{len(manual)} 項（無法用規則偵測，請對照官方連結）")
                    for m in manual:
                        out.append(f"    - {m['title_zh']}（{m['introduced_in']}）{m['official_url']}")
                for e in c.get("errors", []):
                    out.append(f"  ✗ {e}")
    t = result.get("timing", {})
    if t:
        parts = [f"偵測＋比對 {t.get('detect_assess_s', 0)}s", f"相容性檢查 {t.get('compat_s', 0)}s"]
        if "llm_s" in t:
            parts.append(f"LLM {t['llm_s']}s")
        out.append(f"--- 耗時：{'、'.join(parts)}，合計 {t.get('total_s', 0)}s")
    out.append(f"--- 資料來源：endoflife.date、NVD、CISA KEV（快照 {result['db']['generated_at']}）")
    return "\n".join(out)


def _one_line(s, n=120):
    s = " ".join(str(s).split())
    return s if len(s) <= n else s[:n - 1] + "…"
