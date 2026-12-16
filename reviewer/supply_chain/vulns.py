# -*- coding: utf-8 -*-
"""
vulns.py — 已知漏洞套件（SCA）的離線快照：OSV.dev 的非 MAL 紀錄（GHSA / PYSEC / DRUPAL …）。

和 db.py（惡意套件）分開：惡意 = 整個套件 / 版本是攻擊；有漏洞 = 正常套件的某些版本有 CVE，升級即可。

建立快照（與惡意套件快照共用 OSV bulk zip；只有 sync 會連網）：
  python -m supply_chain.vulns build --from-dir <放 PyPI.zip / npm.zip / Maven.zip / Packagist.zip 的資料夾>
  python -m supply_chain.vulns sync

快照格式（gzip JSON）：
  {"generated_at", "source", "ecosystems": {eco: {正規化名稱: [[id, CVE（沒有時 GHSA）或 "", 嚴重度, 摘要, ranges, versions], …]}}}
  ranges = [[introduced, fixed, last_affected], …]；只有在沒有 ranges 時才保留明確版本清單（省空間）。
"""
import argparse
import glob
import gzip
import io
import json
import os
import sys
import time
import urllib.request
import zipfile

from .db import ECOSYSTEMS, OSV_URL, _affected, _vkey, normalize

HERE = os.path.dirname(os.path.abspath(__file__))
DB_DIR = os.path.join(HERE, "..", "data", "vuln_db")
SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MODERATE": 2, "MEDIUM": 2, "LOW": 3, "": 4}


def _severity(d):
    s = ((d.get("database_specific") or {}).get("severity") or "").upper()
    if s:
        return "MODERATE" if s == "MEDIUM" else s
    for a in d.get("affected", []):
        s = ((a.get("ecosystem_specific") or {}).get("severity") or "").upper()
        if s:
            return "MODERATE" if s == "MEDIUM" else s
    return ""


def _entries_from_zip(data, eco_key):
    out = {}
    with zipfile.ZipFile(io.BytesIO(data) if isinstance(data, bytes) else data) as z:
        for info in z.infolist():
            base = os.path.basename(info.filename)
            if base.startswith("MAL-") or not base.endswith(".json"):
                continue
            d = json.loads(z.read(info))
            if d.get("withdrawn"):
                continue
            ids = [d["id"]] + list(d.get("aliases") or [])
            # 合併用的鍵：CVE；沒有 CVE 時用 GHSA（Go 的 GO-* / Rust 的 RUSTSEC-* 常和 GHSA 是同一則公告）
            cve = next((a for a in ids if a.startswith("CVE-")), "") or next((a for a in ids if a.startswith("GHSA-")), "")
            summ = (d.get("summary") or (d.get("details") or "").split("\n")[0])[:120]
            sev = _severity(d)
            for a in d.get("affected", []):
                pkg = a.get("package", {})
                if ECOSYSTEMS.get(pkg.get("ecosystem")) != eco_key:
                    continue
                ranges = []
                for r in a.get("ranges", []):
                    if r.get("type") not in ("SEMVER", "ECOSYSTEM"):
                        continue
                    cur = None
                    for ev in r.get("events", []):
                        if "introduced" in ev:
                            cur = [ev["introduced"], None, None]
                            ranges.append(cur)
                        elif cur is not None and "fixed" in ev:
                            cur[1] = ev["fixed"]
                        elif cur is not None and "last_affected" in ev:
                            cur[2] = ev["last_affected"]
                vers = [] if ranges else sorted(set(a.get("versions") or []))
                if not ranges and not vers:
                    continue
                out.setdefault(normalize(eco_key, pkg.get("name")), []).append([d["id"], cve, sev, summ, ranges, vers])
    return out


def build(sources, out=None):
    snap = {"generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "source": "OSV.dev (GHSA / PYSEC / DRUPAL …, excluding MAL-*)", "ecosystems": {}}
    for eco, src in sources.items():
        snap["ecosystems"][ECOSYSTEMS[eco]] = _entries_from_zip(src, ECOSYSTEMS[eco])
    os.makedirs(DB_DIR, exist_ok=True)
    out = out or os.path.join(DB_DIR, f"vulns_{snap['generated_at'][:10].replace('-', '')}.json.gz")
    with gzip.open(out, "wt", encoding="utf-8") as f:
        json.dump(snap, f, separators=(",", ":"))
    return out, {k: len(v) for k, v in snap["ecosystems"].items()}


def latest_path():
    c = sorted(glob.glob(os.path.join(DB_DIR, "vulns_*.json.gz")))
    return c[-1] if c else None


class VulnDB:
    def __init__(self, path=None):
        self.path = path or latest_path()
        if not self.path or not os.path.exists(self.path):
            raise FileNotFoundError("找不到漏洞快照：請先執行 python -m supply_chain.vulns sync")
        with gzip.open(self.path, "rt", encoding="utf-8") as f:
            d = json.load(f)
        self.meta = {k: d.get(k) for k in ("generated_at", "source")}
        self.eco = d["ecosystems"]

    def lookup(self, eco, name, version):
        """版本已知時回傳命中的漏洞清單（依嚴重度排序）與建議升級版本；版本未知回傳 None。"""
        if not version:
            return None
        recs = self.eco.get(eco, {}).get(normalize(eco, name))
        if not recs:
            return None
        hits = []
        for vid, cve, sev, summ, ranges, vers in recs:
            spec = {"versions": vers, "ranges": ranges}
            if _affected(spec, version):
                k = _vkey(version)
                fixed = sorted({r[1] for r in ranges if r[1] and _vkey(r[1]) > k}, key=_vkey)
                hits.append({"id": vid, "cve": cve, "severity": sev, "summary": summ, "fixed": fixed[:1]})
        if not hits:
            return None
        hits.sort(key=lambda h: SEV_ORDER.get(h["severity"], 4))
        # 同一個 CVE / GHSA 常同時有 GHSA 與 PYSEC / GO / RUSTSEC 紀錄 → 合併（保留有嚴重度的那筆）
        seen, uniq = set(), []
        for h in hits:
            if h["cve"] and h["cve"] in seen:
                continue
            seen.add(h["cve"])
            uniq.append(h)
        hits = uniq
        # 建議升級：能同時修掉所有已知漏洞的最小版本（有漏洞沒有修正版時為 None）
        fx = [h["fixed"][0] for h in hits if h["fixed"]]
        upgrade = max(fx, key=_vkey) if fx and len(fx) == len(hits) else None
        if eco == "go":  # OSV 的 Go 版本不帶 v；go.mod 要寫 v1.2.3
            upgrade = "v" + upgrade if upgrade and not upgrade.startswith("v") else upgrade
            for h in hits:
                h["fixed"] = ["v" + f if not f.startswith("v") else f for f in h["fixed"]]
        return {"vulns": hits, "upgrade_to": upgrade, "worst": hits[0]["severity"]}


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("sync")
    b = sub.add_parser("build")
    b.add_argument("--from-dir", required=True)
    a = ap.parse_args()
    if a.cmd == "sync":
        src = {}
        for eco in ECOSYSTEMS:
            print(f"下載 {eco} …", file=sys.stderr)
            with urllib.request.urlopen(OSV_URL.format(eco=eco), timeout=600) as r:
                src[eco] = r.read()
    else:
        src = {eco: os.path.join(a.from_dir, f"{eco}.zip") for eco in ECOSYSTEMS
               if os.path.exists(os.path.join(a.from_dir, f"{eco}.zip"))}
    path, counts = build(src)
    print(path, counts, f"{os.path.getsize(path) / 1e6:.1f} MB")


if __name__ == "__main__":
    main()
