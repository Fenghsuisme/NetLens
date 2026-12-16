# -*- coding: utf-8 -*-
"""
netlens_client.py — 把專案送到 NetLens 服務（地端或雲端 B70），即時顯示三條線進度，最後印報告。

  python scripts/ov/b70/netlens_client.py <專案> [--server http://127.0.0.1:8787] [--fix 5] [--json out.json]
  雲端：NETLENS_TOKEN=... python scripts/ov/b70/netlens_client.py <專案> --server https://<我們的 B70 服務>

只需要 Python 標準函式庫（使用者端不必裝模型、不必有 GPU）。
會略過 .git、node_modules、vendor、venv 等目錄；上傳前顯示大小。
"""
import argparse
import io
import json
import os
import sys
import tarfile
import time
import urllib.request

SKIP = {".git", "node_modules", "vendor", "venv", ".venv", "__pycache__", "dist", "build", ".idea", ".vscode"}
C = {"r": "\033[91m", "y": "\033[93m", "g": "\033[92m", "c": "\033[96m", "b": "\033[1m", "d": "\033[2m", "x": "\033[0m"}
LANE_ZH = {"env": "① 環境檢測", "code": "② 程式碼檢測", "supply": "③ 惡意套件檢測", "fix": "→ AI 修復建議"}


def pack(root):
    buf = io.BytesIO()
    n = 0
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for d, dirs, files in os.walk(root):
            dirs[:] = [x for x in dirs if x not in SKIP]
            for f in files:
                p = os.path.join(d, f)
                if os.path.islink(p) or os.path.getsize(p) > 2 * 2 ** 20:
                    continue
                tf.add(p, arcname=os.path.relpath(p, root))
                n += 1
    return buf.getvalue(), n


def call(server, path, data=None, token=""):
    req = urllib.request.Request(server.rstrip("/") + path, data=data, method="POST" if data is not None else "GET")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    if data is not None:
        req.add_header("Content-Type", "application/gzip")
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.loads(r.read())


def lane_line(name, L, now):
    st = L.get("state")
    icon = {"waiting": "·", "running": "»", "done": "✔", "error": "✘", "skipped": "–"}.get(st, "?")
    t = f"{L['elapsed_s']:.1f} s" if "elapsed_s" in L else ""
    return f"  {icon} {LANE_ZH[name]:<10s} {st:<8s} {t}"


def report(j, brief=False):
    L = j["lanes"]
    print(f"\n{C['b']}══ NetLens 報告：{j.get('name') or j['job']} ══{C['x']}  "
          f"總時間 {j.get('total_s')} s（排隊 {j.get('wait_s')} s）")
    # ① 環境
    print(f"\n{C['b']}① 環境檢測（執行環境版本）{C['x']}")
    for rt in [r for r in (L["env"].get("result") or {}).get("runtimes", []) if r.get("version")]:
        col = {"red": "r", "yellow": "y", "green": "g"}.get(rt["level"], "d")
        print(f"  {C[col]}● {rt['language']} {rt['version']}{C['x']}（{', '.join(rt.get('evidence') or [])}）")
        for r in rt["reasons"]:
            print(f"     - {r}")
        for k, o in (rt.get("upgrade_options") or {}).items():
            print(f"     升級選項 {k}: {o['version']}（需改程式 {o['code_changes_needed']} 處、人工確認 {o['manual_review_items']} 項）")
    if not (L["env"].get("result") or {}).get("runtimes"):
        print("  未偵測到 PHP / Node.js / Python 版本宣告")
    # ② 程式碼
    cr = L["code"].get("result") or {}
    print(f"\n{C['b']}② 程式碼檢測（Semgrep 選點 → CodeBERT 判斷）{C['x']}")
    if cr:
        c = cr["counts"]
        print(f"  {cr['files']} 檔 · {cr['loc']:,} 行 · CodeBERT 判 {cr['functions_to_codebert']} 個函式（{cr['codebert_s']} s）"
              f" · 判為誤報略過 {cr['filtered_by_codebert']}")
        print(f"  {C['r']}確認 {c['confirmed']}{C['x']} · {C['y']}待確認 {c['disputed']}{C['x']} · 規則提示 {c['engine_only']}")
        for f in cr["findings"][:12]:
            col = {"confirmed": "r", "disputed": "y"}.get(f["verdict"], "d")
            conf = f" {f['confidence']:.2f}" if f.get("confidence") else ""
            print(f"   {C[col]}■{C['x']} {f['file']}:{f['line']}  {f['category']}（{f['cwe']}）{conf}")
        if len(cr["findings"]) > 12:
            print(f"   … 另 {len(cr['findings']) - 12} 筆（--json 看全部）")
    # ③ 套件
    sr = L["supply"].get("result") or {}
    print(f"\n{C['b']}③ 惡意套件檢測（惡意 / 仿冒 / 已知漏洞）{C['x']}")
    if sr:
        k = sr["counts"]
        ms = sr.get("manifests") or []
        mtxt = ", ".join(ms[:3]) + (f" 等 {len(ms)} 個設定檔" if len(ms) > 3 else "")
        print(f"  {mtxt} · 套件 {sr.get('packages')}")
        print(f"  {C['r']}惡意 {k['malicious']}{C['x']} · {C['y']}仿冒 {k['typosquat']}{C['x']} · 已知漏洞 {k['vulnerable']}")
        for f in sr["findings"][:10]:
            if f["kind"] == "malicious":
                print(f"   {C['r']}✘ 惡意{C['x']} {f['ecosystem']} {f['package']} {f['version']}（{f['file']}:{f.get('line')}，{', '.join(f.get('osv_ids', []))}）")
            elif f["kind"] == "typosquat":
                print(f"   {C['y']}! 仿冒{C['x']} {f['package']} ≈ {f['similar_to']}（{f['file']}:{f.get('line')}）")
            else:
                up = f.get("upgrade_to") or f.get("fixed") or ""
                print(f"   {C['y']}▲ {f.get('severity', '')}{C['x']} {f['package']} {f['version']}" + (f" → {up}" if up else ""))
    # 修復
    fx = (L["fix"].get("result") or {}).get("fixes", [])
    snip_of = {(f["file"], f["line"]): f.get("snippet") for f in (cr.get("findings") or [])} if cr else {}
    if fx:
        print(f"\n{C['b']}→ AI 修復建議（B70 上的 LLM，{len(fx)} 題）{C['x']}")
        for f in fx:
            print(f"  {C['c']}{f['file']}:{f['line']} {f['category']}（{f['cwe']}）{C['x']}  {f['latency_s']} s")
            exp = f["explanation"].split(". ")[0] + "." if brief else f["explanation"]
            print("   " + exp.replace("\n", "\n   ")[:600])
            if f.get("fixed_code"):
                lines = f["fixed_code"].splitlines()
                if brief:  # 只顯示修復後新增 / 改動的行（與原本的函式片段比對）
                    orig = {ln.strip() for ln in (snip_of.get((f["file"], f["line"])) or "").splitlines()}
                    lines = [ln for ln in lines if ln.strip() and ln.strip() not in orig][:5]
                print(f"{C['d']}" + "\n".join("   │ " + ln for ln in lines[:25]) + f"{C['x']}")
    # 一行總結（錄影最後一個畫面）
    env = [r for r in (L["env"].get("result") or {}).get("runtimes", []) if r.get("version")]
    lv = {"red": "紅燈", "yellow": "黃燈", "green": "綠燈"}
    e_txt = "、".join(f"{r['language']} {r['version']} {lv.get(r['level'], r['level'])}" for r in env) or "無版本宣告"
    c = cr.get("counts", {}) if cr else {}
    k = sr.get("counts", {}) if sr else {}
    print(f"\n{C['b']}總結{C['x']}  ① 環境：{e_txt}  │  ② 程式碼：確認 {c.get('confirmed', 0)}、待確認 {c.get('disputed', 0)}"
          f"  │  ③ 套件：惡意 {k.get('malicious', 0)}、仿冒 {k.get('typosquat', 0)}、漏洞 {k.get('vulnerable', 0)}  │  AI 修復 {len(fx)} 題")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("project")
    ap.add_argument("--server", default=os.environ.get("NETLENS_SERVER", "http://127.0.0.1:8787"))
    ap.add_argument("--fix", type=int, default=5, help="最多幾題產生 AI 修復建議（0 = 不修）")
    ap.add_argument("--json", help="完整結果存檔")
    ap.add_argument("--quiet", action="store_true", help="不顯示進度與報告（壓力測試用）")
    ap.add_argument("--brief", action="store_true", help="修復建議只顯示一句說明與關鍵幾行（錄影用）")
    a = ap.parse_args()
    token = os.environ.get("NETLENS_TOKEN", "")
    t0 = time.time()
    data, n = pack(a.project)
    name = os.path.basename(os.path.abspath(a.project))
    if not a.quiet:
        print(f"{C['c']}$ netlens scan {name}  →  {a.server}{C['x']}")
        print(f"  打包 {n} 個檔（{len(data) / 1024:.0f} KB），上傳…")
    jid = call(a.server, f"/api/scan?fix={a.fix}&name={name}", data, token)["job"]
    last = None
    while True:
        j = call(a.server, f"/api/jobs/{jid}", token=token)
        if not a.quiet:
            now = time.time() - t0
            lines = [f"  [{now:5.1f} s] 工作 {jid}：{j['status']}"] + [lane_line(k, j["lanes"][k], now) for k in ("env", "code", "supply", "fix")]
            if lines != last:
                if last:
                    sys.stdout.write(f"\033[{len(last)}A")
                sys.stdout.write("\n".join(ln + "\033[K" for ln in lines) + "\n")
                sys.stdout.flush()
                last = lines
        if j["status"] in ("done", "error"):
            break
        time.sleep(0.3)
    j["client_total_s"] = round(time.time() - t0, 2)
    if a.json:
        json.dump(j, open(a.json, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    if j["status"] == "error":
        print(j.get("error"), j.get("trace", ""), file=sys.stderr)
        sys.exit(1)
    if not a.quiet:
        report(j, a.brief)
        print(f"\n{C['d']}用戶端總時間 {j['client_total_s']} s（含上傳）{C['x']}")


if __name__ == "__main__":
    main()
