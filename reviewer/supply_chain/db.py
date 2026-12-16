# -*- coding: utf-8 -*-
"""
db.py — 已知惡意套件的離線快照（來源：OSV.dev 的 MAL-* 紀錄，內容來自 OpenSSF malicious-packages）。

建立快照（只有這一步會連網；斷網環境把產生的 .json.gz 複製過去即可）：
  python -m supply_chain.db sync [--before 2026-09-01]     # --before：只收錄該日以前公開的紀錄（量「快照過期」用）
  python -m supply_chain.db build --from-dir <放 PyPI.zip / npm.zip … 的資料夾>

快照格式（gzip JSON）：
  {"generated_at", "source", "cutoff", "ecosystems": {"pypi": {正規化名稱: [[MAL id, published, versions 或 "*"], …]}, …}}
  versions = "*" 代表所有版本都是惡意（多數 typosquat / 假套件）；列出版本代表只有那些版本被植入（例：被盜帳號的合法套件）。
"""
import argparse
import glob
import gzip
import io
import json
import os
import re
import sys
import urllib.request
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
DB_DIR = os.path.join(HERE, "..", "data", "malicious_db")
OSV_URL = "https://osv-vulnerabilities.storage.googleapis.com/{eco}/all.zip"
ECOSYSTEMS = {"PyPI": "pypi", "npm": "npm", "Packagist": "packagist", "Maven": "maven",
              "Go": "go", "crates.io": "cargo", "RubyGems": "rubygems"}


def normalize(eco, name):
    n = (name or "").strip().lower()
    if eco == "pypi":
        return re.sub(r"[-_.]+", "-", n)  # PEP 503
    return n


def _entries_from_zip(data, eco_key, cutoff=None):
    out = {}
    with zipfile.ZipFile(io.BytesIO(data) if isinstance(data, bytes) else data) as z:
        for info in z.infolist():
            if not os.path.basename(info.filename).startswith("MAL-"):
                continue
            d = json.loads(z.read(info))
            pub = (d.get("published") or "")[:10]
            if cutoff and pub and pub >= cutoff:
                continue
            if d.get("withdrawn"):
                continue
            for a in d.get("affected", []):
                pkg = a.get("package", {})
                if ECOSYSTEMS.get(pkg.get("ecosystem")) != eco_key:
                    continue
                vers = sorted(set(a.get("versions") or []))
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
                # 沒有版本也沒有範圍、或範圍是 0 起且無上限 → 所有版本都惡意
                all_versions = (not vers and not ranges) or any(
                    r[0] in ("0", "0.0.0") and r[1] is None and r[2] is None for r in ranges)
                out.setdefault(normalize(eco_key, pkg.get("name")), []).append(
                    [d["id"], pub, "*" if all_versions else {"versions": vers, "ranges": ranges}])
    return out


def build(sources, cutoff=None, out=None):
    """sources：{"PyPI": bytes 或 檔案路徑, …}"""
    snap = {"generated_at": __import__("time").strftime("%Y-%m-%dT%H:%M:%SZ", __import__("time").gmtime()),
            "source": "OSV.dev MAL-* (OpenSSF malicious-packages)", "cutoff": cutoff, "ecosystems": {}}
    for eco, src in sources.items():
        snap["ecosystems"][ECOSYSTEMS[eco]] = _entries_from_zip(src, ECOSYSTEMS[eco], cutoff)
    os.makedirs(DB_DIR, exist_ok=True)
    tag = ("before_" + cutoff.replace("-", "")) if cutoff else snap["generated_at"][:10].replace("-", "")
    out = out or os.path.join(DB_DIR, f"malicious_{tag}.json.gz")
    with gzip.open(out, "wt", encoding="utf-8") as f:
        json.dump(snap, f, separators=(",", ":"))
    return out, {k: len(v) for k, v in snap["ecosystems"].items()}


def latest_path():
    c = sorted(p for p in glob.glob(os.path.join(DB_DIR, "malicious_*.json.gz")) if "before_" not in p)
    return c[-1] if c else None


_PRE_RANK = {"dev": 0, "a": 1, "alpha": 1, "b": 2, "beta": 2, "c": 3, "rc": 3, "pre": 3, "preview": 3}


def _vkey(v):
    """版本比較鍵（SemVer / PEP 440 常見情況）：
    數字段比大小 → 同號時 dev < alpha < beta < rc < 正式版 < post；預發行編號也比大小（rc.1 < rc.2）；+build 忽略。"""
    v = (v or "").strip().lstrip("vV=").split("+")[0].lower()
    m = re.match(r"(\d+(?:\.\d+)*)(.*)", v)
    if not m:
        return (0, 0, 0, 0, 1, 0)
    nums = [int(x) for x in m.group(1).split(".")[:4]]
    nums += [0] * (4 - len(nums))
    rest = m.group(2).lstrip("-_.")
    if re.fullmatch(r"(final|ga|release)", rest):  # Maven：3.6.10.Final / 5.3.0.RELEASE = 正式版
        rest = ""
    if not rest:
        return tuple(nums) + (2, 0)
    t = re.match(r"(post|rev|dev|alpha|beta|preview|pre|rc|r|a|b|c)[-_.]?(\d*)", rest)
    if not t:
        n = re.match(r"(\d+)", rest)  # 純數字預發行（2.0.0-1 < 2.0.0-5）；其他不認得的標記排在正式版前
        return tuple(nums) + (1, int(n.group(1)) if n else 0)
    tag, n = t.group(1), int(t.group(2) or 0)
    if tag in ("post", "rev", "r"):
        return tuple(nums) + (3, n)
    return tuple(nums) + (1, _PRE_RANK[tag] * 10000 + n) if tag != "dev" else tuple(nums) + (0, n)


def _affected(spec, version):
    if version in spec["versions"]:
        return True
    k = _vkey(version)
    for intro, fixed, last in spec["ranges"]:
        if k < _vkey(intro):
            continue
        if fixed and k >= _vkey(fixed):
            continue
        if last and k > _vkey(last):
            continue
        return True
    return False


def _describe(spec):
    parts = list(spec["versions"][:6]) + (["…"] if len(spec["versions"]) > 6 else [])
    for intro, fixed, last in spec["ranges"]:
        parts.append(f">={intro}" + (f" <{fixed}" if fixed else "") + (f" <={last}" if last else ""))
    return parts


class MaliciousDB:
    def __init__(self, path=None):
        self.path = path or latest_path()
        if not self.path or not os.path.exists(self.path):
            raise FileNotFoundError("找不到惡意套件快照：請先執行 python -m supply_chain.db sync")
        with gzip.open(self.path, "rt", encoding="utf-8") as f:
            d = json.load(f)
        self.meta = {k: d.get(k) for k in ("generated_at", "source", "cutoff")}
        self.eco = d["ecosystems"]

    def lookup(self, eco, name, version=None):
        """回傳 None 或 {"ids", "match": "all_versions" | "version" | "other_versions", "bad_versions"}。"""
        recs = self.eco.get(eco, {}).get(normalize(eco, name))
        if not recs:
            return None
        ids = [r[0] for r in recs]
        if any(r[2] == "*" for r in recs):
            return {"ids": ids, "match": "all_versions", "bad_versions": "*"}
        bad = [x for r in recs for x in _describe(r[2])]
        if version is None:
            return {"ids": ids, "match": "unknown_version", "bad_versions": bad}
        hit = [r[0] for r in recs if _affected(r[2], version)]
        if hit:
            return {"ids": hit, "match": "version", "bad_versions": bad}
        return {"ids": ids, "match": "other_versions", "bad_versions": bad}


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("sync")
    s.add_argument("--before", default=None)
    b = sub.add_parser("build")
    b.add_argument("--from-dir", required=True)
    b.add_argument("--before", default=None)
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
    path, counts = build(src, a.before)
    print(path, counts, f"{os.path.getsize(path) / 1e6:.1f} MB")


if __name__ == "__main__":
    main()
