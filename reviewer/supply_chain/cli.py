# -*- coding: utf-8 -*-
"""
supply_chain.cli — 套件 / 供應鏈掃描（讀相依清單與 lock 檔，不看 import）。

  python -m supply_chain.cli <專案路徑> [--json out.json] [--db 快照] [--no-typosquat]

判斷（全部離線）：
  🔴 已知惡意     名稱在惡意套件快照中，且（所有版本都惡意 / 安裝的版本在惡意版本清單中）
  🟠 未鎖定版本   名稱在快照中、只有部分版本惡意，但專案沒有 lock 檔鎖定版本（不知道實際會裝哪一版）→ 請確認
  ⚪ 曾有惡意版本  名稱在快照中、lock 檔鎖定的版本不在惡意範圍（例：帳號被盜過的合法套件）→ 只計數
  🟡 疑似仿冒     直接相依、不在熱門清單，與熱門套件只差 1 個字（插入 / 刪除 / 替換 / 相鄰對調）
                 排除：scoped 套件與非 scoped 比較、同 scope（組織自有命名空間）、連字號複合名只差一整段
"""
import argparse
import json
import os
import re
import sys
import time

from . import db as DB
from . import manifests as M
from . import vulns as V

HERE = os.path.dirname(os.path.abspath(__file__))
POPULAR_FILE = os.path.join(HERE, "..", "data", "malicious_db", "popular_packages.json")
LEVEL = {"vulnerable": "🔵 已知漏洞", "malicious": "🔴 已知惡意", "maybe_malicious": "🟠 未鎖定版本", "had_malicious_versions": "⚪ 曾有惡意版本",
         "typosquat": "🟡 疑似仿冒"}


def damerau(a, b, cap=3):
    """Damerau-Levenshtein（相鄰字元對調算 1）；超過 cap 提早結束。"""
    if abs(len(a) - len(b)) > cap:
        return cap + 1
    prev2, prev = None, list(range(len(b) + 1))
    for i in range(1, len(a) + 1):
        cur = [i] + [0] * len(b)
        for j in range(1, len(b) + 1):
            cost = a[i - 1] != b[j - 1]
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if prev2 is not None and i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                cur[j] = min(cur[j], prev2[j - 2] + 1)
        if min(cur) > cap:
            return cap + 1
        prev2, prev = prev, cur
    return prev[-1]


class Popular:
    def __init__(self, path=POPULAR_FILE):
        d = json.load(open(path, encoding="utf-8"))
        self.lists = {eco: [DB.normalize(eco, n) for n in d.get(eco, [])] for eco in ("pypi", "npm")}
        self.sets = {eco: set(v) for eco, v in self.lists.items()}
        self.sources = d.get("sources", {})

        self.scopes = {eco: {p.split("/")[0] for p in v if p.startswith("@")} for eco, v in self.lists.items()}

    @staticmethod
    def _segment_variant(a, b):
        """連字號複合名只差一整段（postcss-less / postcss-scss、jasmine-node / jasmine-core）→ 不是拼錯。"""
        sa, sb = re.split(r"[-_.]", a), re.split(r"[-_.]", b)
        if len(sa) != len(sb) or len(sa) < 2:
            return False
        diff = [i for i in range(len(sa)) if sa[i] != sb[i]]
        return len(diff) == 1 and min(len(sa[diff[0]]), len(sb[diff[0]])) >= 3

    def near(self, eco, name):
        n = DB.normalize(eco, name)
        if eco not in self.sets or n in self.sets[eco] or len(n) < 5:
            return None
        scoped = n.startswith("@")
        if scoped and n.split("/")[0] in self.scopes.get(eco, set()):
            return None  # 熱門組織自己的 scope（@storybook/xxx、@angular/xxx）不是仿冒
        for rank, p in enumerate(self.lists[eco]):
            if p.startswith("@") != scoped or abs(len(p) - len(n)) > 1:
                continue
            if damerau(n, p, 1) == 1 and not self._segment_variant(n, p):
                return (p, 1, rank + 1)
        return None


def scan(project, db_path=None, typosquat=True, vulns=True, vuln_db_path=None, experimental=False):
    t0 = time.perf_counter()
    deps, files = M.collect(project, experimental)
    locked = {(d.ecosystem, DB.normalize(d.ecosystem, d.name)) for d in deps if d.version and not d.direct}
    # lock 檔中的套件若同目錄的清單有直接宣告 → 標成直接相依
    direct = {(d.ecosystem, os.path.dirname(d.file), DB.normalize(d.ecosystem, d.name)) for d in deps if d.direct}
    deps = [d._replace(direct=True) if not d.direct and
            (d.ecosystem, os.path.dirname(d.file), DB.normalize(d.ecosystem, d.name)) in direct else d for d in deps]
    mdb = DB.MaliciousDB(db_path)
    pop = Popular() if typosquat else None
    vdb = None
    if vulns:
        try:
            vdb = V.VulnDB(vuln_db_path)
        except FileNotFoundError:
            vdb = None  # 沒有漏洞快照 → 只做惡意 / 仿冒檢查
    vuln_seen = set()
    findings, seen, typo_seen = [], set(), set()
    for d in deps:
        key = (d.ecosystem, DB.normalize(d.ecosystem, d.name), d.version)
        if key in seen:
            continue
        seen.add(key)
        hit = mdb.lookup(d.ecosystem, d.name, d.version)
        if vdb and d.version and key not in vuln_seen and not (hit and hit["match"] in ("all_versions", "version")):
            vuln_seen.add(key)  # 已判定惡意的版本不再重複列「已知漏洞」
            vh = vdb.lookup(d.ecosystem, d.name, d.version)
            if vh:
                findings.append({"kind": "vulnerable", "ecosystem": d.ecosystem, "package": d.name, "version": d.version,
                                 "file": d.file, "line": d.line, "direct": d.direct, "severity": vh["worst"],
                                 "vulns": vh["vulns"][:8], "n_vulns": len(vh["vulns"]), "upgrade_to": vh["upgrade_to"]})
        if hit and hit["match"] == "unknown_version" and (key[0], key[1]) in locked:
            hit = None  # 同專案 lock 檔已鎖定版本 → 以 lock 檔的判斷為準
        if hit:
            kind = {"all_versions": "malicious", "version": "malicious", "unknown_version": "maybe_malicious",
                    "other_versions": "had_malicious_versions"}[hit["match"]]
            findings.append({"kind": kind, "ecosystem": d.ecosystem, "package": d.name, "version": d.version,
                             "file": d.file, "line": d.line, "direct": d.direct, "osv_ids": hit["ids"][:5],
                             "bad_versions": hit["bad_versions"] if hit["bad_versions"] == "*" else hit["bad_versions"][:10]})
            continue
        if pop and d.direct and (key[0], key[1]) not in typo_seen:
            near = pop.near(d.ecosystem, d.name)
            if near:
                typo_seen.add((key[0], key[1]))
                findings.append({"kind": "typosquat", "ecosystem": d.ecosystem, "package": d.name, "version": d.version,
                                 "file": d.file, "line": d.line, "direct": d.direct, "similar_to": near[0],
                                 "distance": near[1], "popular_rank": near[2]})
    order = {"malicious": 0, "maybe_malicious": 1, "typosquat": 2, "vulnerable": 3, "had_malicious_versions": 4}
    findings.sort(key=lambda f: (order[f["kind"]], V.SEV_ORDER.get(f.get("severity", ""), 4), f["file"], f["line"]))
    eco_counts = {}
    for e, n, _ in seen:
        eco_counts[e] = eco_counts.get(e, 0) + 1
    return {"tool": "netlens-supply-chain", "project": os.path.abspath(project), "db": mdb.meta,
            "vuln_db": vdb.meta if vdb else None,
            "manifests": files, "packages": eco_counts, "findings": findings,
            "elapsed_s": round(time.perf_counter() - t0, 2)}


# 英文報告用 ANSI 顏色 + 純文字（錄影用的終端機字型沒有 emoji）
_C = {"r": "\033[91m", "o": "\033[38;5;208m", "y": "\033[93m", "g": "\033[92m", "d": "\033[90m", "b": "\033[1m", "0": "\033[0m"}
EN = {"vulnerable": f"{_C['b']}[VULN]{_C['0']}", "malicious": f"{_C['r']}{_C['b']}[MALICIOUS]{_C['0']}", "maybe_malicious": f"{_C['o']}[NOT LOCKED]{_C['0']}",
      "had_malicious_versions": "[info]", "typosquat": f"{_C['y']}[TYPOSQUAT?]{_C['0']}"}


def report_en(res):
    out = [f"=== NetLens supply-chain check (offline malicious-package snapshot {res['db']['generated_at'][:10]}: "
           f"OSV / OpenSSF) ==="]
    out.append(f"Read {len(res['manifests'])} manifest / lock file(s); "
               + ", ".join(f"{v:,} {k}" for k, v in sorted(res["packages"].items())) + f" package versions; {res['elapsed_s']} s")
    shown = [f for f in res["findings"] if f["kind"] not in ("had_malicious_versions", "vulnerable")]
    info = {f["package"] for f in res["findings"] if f["kind"] == "had_malicious_versions"}
    if not shown:
        out.append(f"{_C['g']}[OK] No known-malicious or look-alike packages{_C['0']}")
    for f in shown:
        ver = f" {f['version']}" if f.get("version") else ""
        where = f"{f['file']}:{f['line']}" + ("" if f["direct"] else " (transitive)")
        if f["kind"] == "typosquat":
            out.append(f"  {EN[f['kind']]}  {f['ecosystem']}:{f['package']}{ver}  looks like {f['similar_to']} "
                       f"(#{f['popular_rank']} most downloaded, 1 char off)  {where}")
        else:
            bad = "all versions" if f["bad_versions"] == "*" else "bad: " + ", ".join(f["bad_versions"][:4])
            out.append(f"  {EN[f['kind']]}  {f['ecosystem']}:{f['package']}{ver}  ({bad}; {', '.join(f['osv_ids'][:2])})  {where}")
    if info:
        out.append(f"{_C['d']}  [info] {len(info)} package(s) had malicious releases in the past; the locked versions are clean{_C['0']}")
    out += _vuln_lines(res, "en")
    return "\n".join(out)


def report(res):
    out = [f"=== 套件 / 供應鏈檢查（惡意套件快照：{res['db']['generated_at'][:10]}"
           + (f"，只含 {res['db']['cutoff']} 前公開的紀錄" if res['db'].get('cutoff') else "") + "）==="]
    out.append(f"讀取 {len(res['manifests'])} 個相依清單 / lock 檔；套件（名稱+版本）"
               + "、".join(f"{k} {v}" for k, v in sorted(res["packages"].items())) + f"；{res['elapsed_s']} s")
    if not [f for f in res["findings"] if f["kind"] not in ("had_malicious_versions", "vulnerable")]:
        out.append("✅ 沒有發現已知惡意或疑似仿冒的套件")
    info = [f for f in res["findings"] if f["kind"] == "had_malicious_versions"]
    if info:
        names = sorted({f["package"] for f in info})
        out.append(f"  ⚪ 曾有惡意版本（目前鎖定的版本安全，只提示）：{len(names)} 個套件，例如 " + "、".join(names[:6]))
    for f in res["findings"]:
        if f["kind"] in ("had_malicious_versions", "vulnerable"):
            continue
        ver = f" {f['version']}" if f.get("version") else ""
        where = f"{f['file']}:{f['line']}" + ("" if f["direct"] else "（間接相依）")
        if f["kind"] == "typosquat":
            out.append(f"  {LEVEL[f['kind']]}  {f['ecosystem']}:{f['package']}{ver}  ← 像熱門套件 {f['similar_to']}"
                       f"（第 {f['popular_rank']} 名，差 {f['distance']} 字）  {where}")
        else:
            bad = "所有版本" if f["bad_versions"] == "*" else "惡意版本 " + ", ".join(f["bad_versions"][:4])
            out.append(f"  {LEVEL[f['kind']]}  {f['ecosystem']}:{f['package']}{ver}（{bad}；{', '.join(f['osv_ids'][:2])}）  {where}")
    out += _vuln_lines(res, "zh")
    return "\n".join(out)


SEV_ZH = {"CRITICAL": "嚴重", "HIGH": "高", "MODERATE": "中", "LOW": "低", "": "未分級"}


def _vuln_lines(res, lang, limit=15):
    """已知漏洞（SCA）段落：依嚴重度排序，每個套件一行，附建議升級版本。"""
    vs = [f for f in res["findings"] if f["kind"] == "vulnerable"]
    if res.get("vuln_db") is None:
        return [] if lang == "en" else ["  （沒有漏洞快照，略過已知漏洞檢查：python -m supply_chain.vulns sync）"]
    cnt = {}
    for f in vs:
        cnt[f["severity"]] = cnt.get(f["severity"], 0) + 1
    order = sorted(cnt, key=lambda k: V.SEV_ORDER.get(k, 4))
    if lang == "en":
        head = (f"Known vulnerabilities (OSV advisories {res['vuln_db']['generated_at'][:10]}): "
                + (", ".join(f"{cnt[k]} {k.lower() or 'unrated'}" for k in order) + " package version(s)" if vs else "none"))
    else:
        head = (f"已知漏洞（OSV 公告快照 {res['vuln_db']['generated_at'][:10]}）："
                + ("、".join(f"{SEV_ZH.get(k, k)} {cnt[k]}" for k in order) + " 個套件版本" if vs else "無"))
    out = ["", head]
    for f in vs[:limit]:
        ids = ", ".join((v["cve"] or v["id"]) for v in f["vulns"][:2]) + (f" +{f['n_vulns'] - 2}" if f["n_vulns"] > 2 else "")
        where = f"{f['file']}:{f['line']}" + ("" if f["direct"] else (" (transitive)" if lang == "en" else "（間接）"))
        if lang == "en":
            up = f" -> upgrade to {f['upgrade_to']}" if f["upgrade_to"] else " -> no single fixed version (major upgrade or review)"
            out.append(f"  {EN['vulnerable']} {f['severity'] or 'UNRATED':8} {f['ecosystem']}:{f['package']} {f['version']}  ({ids}){up}  {where}")
        else:
            up = f" → 升級到 {f['upgrade_to']}" if f["upgrade_to"] else " → 沒有能修掉全部的版本（需跨大版本升級或個別評估）"
            out.append(f"  🔵 {SEV_ZH.get(f['severity'], f['severity'])}  {f['ecosystem']}:{f['package']} {f['version']}（{ids}）{up}  {where}")
    if len(vs) > limit:
        out.append(f"  … +{len(vs) - limit}" + (" more (see --json)" if lang == "en" else " 個（完整清單見 --json）"))
    return out


def main():
    ap = argparse.ArgumentParser(description="NetLens 套件 / 供應鏈檢查（離線）")
    ap.add_argument("project")
    ap.add_argument("--json", default="")
    ap.add_argument("--db", default=None)
    ap.add_argument("--no-typosquat", action="store_true")
    ap.add_argument("--no-vulns", action="store_true", help="不做已知漏洞（SCA）檢查")
    ap.add_argument("--vuln-db", default=None)
    ap.add_argument("--lang", choices=["zh", "en"], default="zh")
    ap.add_argument("--experimental-ecosystems", action="store_true",
                    help="實驗中：也讀 Go / Rust / Ruby 的相依清單（程式碼審查尚不支援這些語言，預設關閉）")
    a = ap.parse_args()
    if not os.path.isdir(a.project):
        print(f"❌ 找不到專案資料夾：{a.project}")
        sys.exit(2)
    res = scan(a.project, a.db, not a.no_typosquat, not a.no_vulns, a.vuln_db, a.experimental_ecosystems)
    if a.json:
        json.dump(res, open(a.json, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    text = report_en(res) if a.lang == "en" else report(res)
    try:
        print(text)
    except UnicodeEncodeError:
        print(text.encode(sys.stdout.encoding or "utf-8", "replace").decode(sys.stdout.encoding or "utf-8"))
    sys.exit(1 if any(f["kind"] in ("malicious", "maybe_malicious") for f in res["findings"]) else 0)


if __name__ == "__main__":
    main()
