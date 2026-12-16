# -*- coding: utf-8 -*-
"""
db_sync.py — 在能上網的電腦執行，下載資料並產生本地快照

  python -m version_check.db_sync --out data/version_db/

資料來源：
  - endoflife.date API v1  https://endoflife.date/api/v1/products/{php,nodejs,python}
  - NVD CVE API 2.0        https://services.nvd.nist.gov/rest/json/cves/2.0
                           以 virtualMatchString=<產品 CPE> 查詢，只抓三個產品
  - CISA KEV               https://www.cisa.gov/.../known_exploited_vulnerabilities.json
                           與 NVD 回應中的 cisaExploitAdd 欄位取聯集

NVD 速率限制：無 key 每 30 秒 5 次（每次間隔 6.5 秒）；有 key 每 30 秒 50 次。
API key 從環境變數 NVD_API_KEY 讀取，不寫進程式碼。遇到 429/503 指數退避重試。
"""
import argparse
import datetime as dt
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

from . import DATA_DIR

EOL_URL = "https://endoflife.date/api/v1/products/{product}"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

# CPE 已用 NVD CPE API 確認（2026-11-25）：
#   cpe:2.3:a:php:php        → 760 筆 CVE
#   cpe:2.3:a:nodejs:node.js → 189 筆
#   cpe:2.3:a:python:python  → 146 筆
PRODUCTS = {
    "php": {"eol": "php", "cpe": "cpe:2.3:a:php:php"},
    "nodejs": {"eol": "nodejs", "cpe": "cpe:2.3:a:nodejs:node.js"},
    "python": {"eol": "python", "cpe": "cpe:2.3:a:python:python"},
}

UA = "NetLens-version-check/1.0"


def _get_json(url, headers=None, retries=5, wait=6.5):
    h = {"User-Agent": UA}
    h.update(headers or {})
    delay = wait
    for attempt in range(retries):
        try:
            req = urllib.request.Request(url, headers=h)
            with urllib.request.urlopen(req, timeout=120) as r:
                return json.load(r)
        except urllib.error.HTTPError as e:
            if e.code in (403, 429, 500, 502, 503, 504) and attempt < retries - 1:
                print(f"  HTTP {e.code}，{delay:.0f} 秒後重試…", file=sys.stderr)
                time.sleep(delay)
                delay *= 2
                continue
            raise
        except (urllib.error.URLError, TimeoutError) as e:
            if attempt < retries - 1:
                print(f"  連線錯誤（{e}），{delay:.0f} 秒後重試…", file=sys.stderr)
                time.sleep(delay)
                delay *= 2
                continue
            raise


# ══════════════════════════════════════════════════
#  endoflife.date
# ══════════════════════════════════════════════════
def fetch_cycles(product):
    d = _get_json(EOL_URL.format(product=product))
    cycles = []
    for r in d["result"]["releases"]:
        latest = r.get("latest") or {}
        cycles.append({
            "cycle": r["name"],
            "release_date": r.get("releaseDate"),
            "eoas": r.get("eoasFrom"),          # 一般（主動）支援結束
            "eol": r.get("eolFrom"),            # 安全性支援結束
            "supported": not r.get("isEol", False),
            "lts": bool(r.get("isLts")),
            "latest": latest.get("name"),
            "latest_date": latest.get("date"),
        })
    return cycles, d.get("last_modified") or d.get("generated_at")


# ══════════════════════════════════════════════════
#  NVD
# ══════════════════════════════════════════════════
def fetch_cves(cpe, api_key=None):
    headers = {"apiKey": api_key} if api_key else {}
    wait = 0.7 if api_key else 6.5
    out, start = [], 0
    while True:
        q = urllib.parse.urlencode({"virtualMatchString": cpe, "resultsPerPage": 2000, "startIndex": start})
        d = _get_json(f"{NVD_URL}?{q}", headers, wait=wait)
        vulns = d.get("vulnerabilities", [])
        out += vulns
        total = d.get("totalResults", 0)
        start += len(vulns)
        print(f"  {cpe}: {start}/{total}", file=sys.stderr)
        if not vulns or start >= total:
            break
        time.sleep(wait)
    time.sleep(wait)
    return out


def _best_cvss(metrics):
    """取 CVSS v4.0 / v3.1 / v3.0 中最高的 baseScore；都沒有才用 v2。"""
    best = None
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
        for m in metrics.get(key, []):
            d = m.get("cvssData", {})
            s = d.get("baseScore")
            if s is not None and (best is None or s > best[0]):
                best = (s, d.get("version"), d.get("baseSeverity") or m.get("baseSeverity"))
    if best is None:
        for m in metrics.get("cvssMetricV2", []):
            s = m.get("cvssData", {}).get("baseScore")
            if s is not None and (best is None or s > best[0]):
                best = (s, "2.0", m.get("baseSeverity"))
    return best or (None, None, None)


def _walk_matches(nodes):
    for n in nodes or []:
        for cm in n.get("cpeMatch", []) or []:
            yield cm
        yield from _walk_matches(n.get("children"))


def parse_cve(v, cpe, kev_ids):
    c = v["cve"]
    prefix = cpe + ":"
    affected = []
    for cfg in c.get("configurations", []) or []:
        for cm in _walk_matches(cfg.get("nodes")):
            crit = cm.get("criteria", "")
            if not cm.get("vulnerable") or not crit.startswith(prefix):
                continue
            parts = crit.split(":")
            ver, upd = parts[5], parts[6] if len(parts) > 6 else "*"
            rng = {}
            if ver not in ("*", "-", ""):
                if upd not in ("*", "-", ""):
                    continue  # 預發行版（alpha/rc），不納入
                rng["exact"] = ver
            else:
                for src, dst in (("versionStartIncluding", "start"), ("versionStartExcluding", "start_excl"),
                                 ("versionEndExcluding", "end_excl"), ("versionEndIncluding", "end_incl")):
                    if cm.get(src):
                        rng[dst] = cm[src]
                if not rng:
                    continue
            if rng not in affected:
                affected.append(rng)
    if not affected:
        return None
    score, cvss_ver, sev = _best_cvss(c.get("metrics", {}))
    desc = next((d["value"] for d in c.get("descriptions", []) if d.get("lang") == "en"), "")
    kev = bool(c.get("cisaExploitAdd")) or c["id"] in kev_ids
    fixed = sorted({a["end_excl"] for a in affected if a.get("end_excl")})
    return {
        "id": c["id"],
        "published": (c.get("published") or "")[:10],
        "cvss": score,
        "cvss_version": cvss_ver,
        "severity": sev,
        "kev": kev,
        "kev_date_added": c.get("cisaExploitAdd") or kev_ids.get(c["id"]),
        "description_en": desc[:400],
        "affected": affected,
        "fixed_in": fixed,
        "url": f"https://nvd.nist.gov/vuln/detail/{c['id']}",
    }


def fetch_kev():
    try:
        d = _get_json(KEV_URL)
    except Exception as e:  # KEV 抓不到時仍可用 NVD 的 cisaExploitAdd
        print(f"  KEV 下載失敗：{e}（改用 NVD 的 cisaExploitAdd 欄位）", file=sys.stderr)
        return {}, None
    return ({x["cveID"]: x.get("dateAdded") for x in d.get("vulnerabilities", [])},
            d.get("dateReleased") or d.get("catalogVersion"))


# ══════════════════════════════════════════════════
def build_snapshot(products=None, api_key=None):
    products = products or list(PRODUCTS)
    now = dt.datetime.now(dt.timezone.utc).astimezone()
    print("下載 CISA KEV…", file=sys.stderr)
    kev_ids, kev_ver = fetch_kev()
    snap = {
        "generated_at": now.isoformat(timespec="seconds"),
        "sources": {
            "endoflife": "https://endoflife.date/api/v1/products/{product}",
            "nvd": NVD_URL + "  (virtualMatchString=" + ", ".join(PRODUCTS[p]["cpe"] for p in products) + ")",
            "kev": KEV_URL + (f"  (catalog {kev_ver})" if kev_ver else ""),
        },
        "products": {},
    }
    for p in products:
        print(f"[{p}] endoflife.date…", file=sys.stderr)
        cycles, eol_mod = fetch_cycles(PRODUCTS[p]["eol"])
        print(f"[{p}] NVD…", file=sys.stderr)
        raw = fetch_cves(PRODUCTS[p]["cpe"], api_key)
        cves = [x for x in (parse_cve(v, PRODUCTS[p]["cpe"], kev_ids) for v in raw) if x]
        cves.sort(key=lambda x: x["id"])
        snap["products"][p] = {"cpe": PRODUCTS[p]["cpe"], "endoflife_last_modified": eol_mod,
                               "cycles": cycles, "cves": cves}
        print(f"[{p}] {len(cycles)} 條版本線、{len(cves)} 筆 CVE（KEV {sum(c['kev'] for c in cves)}）",
              file=sys.stderr)
    return snap


def main(argv=None):
    ap = argparse.ArgumentParser(description="下載 endoflife.date / NVD / KEV 並產生版本資料庫快照")
    ap.add_argument("--out", default=DATA_DIR, help="輸出目錄（預設 reviewer/data/version_db/）")
    ap.add_argument("--products", default=",".join(PRODUCTS), help="php,nodejs,python")
    a = ap.parse_args(argv)
    api_key = os.environ.get("NVD_API_KEY") or None
    if not api_key:
        print("未設定 NVD_API_KEY：使用公開速率限制（每 30 秒 5 次），請耐心等候。", file=sys.stderr)
    snap = build_snapshot([p.strip() for p in a.products.split(",") if p.strip()], api_key)
    os.makedirs(a.out, exist_ok=True)
    path = os.path.join(a.out, f"snapshot_{dt.date.today():%Y%m%d}.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(snap, f, ensure_ascii=False, indent=1)
    print(path)


if __name__ == "__main__":
    main()
