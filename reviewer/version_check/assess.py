# -*- coding: utf-8 -*-
"""
assess.py — 比對快照、分級、決定建議版本

分級：
  red    立即更新：有 KEV 收錄的 CVE，或 CVSS ≥ 9.0，或版本線已停止維護
  yellow 建議更新：有其他 CVE
  green  正常：版本線仍受支援，且沒有已知 CVE
  unknown 無法判斷：偵測不到版本，或快照裡沒有這條版本線

候選版本（列出來讓使用者選，不替使用者決定）：
  minimal 最小變動：同一版本線的最新修補版（版本線已停止維護則無）
  steady  穩健：版本線 ≥ 目前、剩餘官方支援 ≥ 12 個月的版本線中，最接近目前版本的一條
  latest  最新長期：仍受支援、官方支援到期日最晚的版本線
  custom  指定版本：使用者用 --target 8.3 / 8.3.37 指定
  - 有 LTS 標記的語言（Node.js）只考慮 LTS 版本線（minimal 除外）。
  - 盡量避開最新修補版仍受 KEV / CVSS ≥ 9.0 漏洞影響的版本線。
預設建議（target）：紅燈、黃燈 → 穩健（沒有時依序退回最新長期、最小變動）；綠燈 → 最小變動。
使用者可用 target="minimal|steady|latest|<版本>" 改變。

發行版 backport：偵測到 Debian/RHEL 套件時，到套件 changelog 找 CVE 編號，
  找到的標記 patched_by_distro，不列入燈號判斷。

所有 CVE 編號、修補版本都從快照讀取，程式中不寫死。
"""
import datetime as dt

from . import versions as V

RED_CVSS = 9.0
LEVELS = ("red", "yellow", "green", "unknown")


def _today(db):
    try:
        return dt.date.fromisoformat(db.date)
    except ValueError:
        return dt.date.today()


def _date(s):
    try:
        return dt.date.fromisoformat(str(s)[:10]) if s else None
    except ValueError:
        return None


def is_supported(cycle, today):
    eol = _date(cycle.get("eol"))
    if eol:
        return today < eol
    return bool(cycle.get("supported"))


def is_active(cycle, today):
    eoas = _date(cycle.get("eoas"))
    if eoas:
        return today < eoas
    return is_supported(cycle, today)


def matching_cves(version, cves):
    return [c for c in cves if any(V.in_range(version, r) for r in c["affected"])]


STEADY_MIN_DAYS = 365
OPTION_KEYS = ("minimal", "steady", "latest", "custom")
OPTION_LABEL = {"minimal": "最小變動", "steady": "穩健", "latest": "最新長期", "custom": "指定版本"}


class TargetError(ValueError):
    pass


def _serious(c):
    return c.get("kev") or (c.get("cvss") or 0) >= RED_CVSS


def _option(key, cyc, version, today, cves):
    left = matching_cves(version, cves)
    eol = _date(cyc.get("eol")) if cyc else None
    return {
        "key": key, "label_zh": OPTION_LABEL[key], "version": version,
        "cycle": cyc["cycle"] if cyc else None,
        "eol": cyc.get("eol") if cyc else None, "eoas": cyc.get("eoas") if cyc else None,
        "lts": cyc.get("lts") if cyc else None,
        "supported": bool(cyc) and is_supported(cyc, today),
        "support_days": (eol - today).days if eol else None,
        "remaining_cves": [c["id"] for c in left],
        "remaining_serious_cves": [c["id"] for c in left if _serious(c)],
    }


def candidate_options(language, version, db):
    """回傳 {key: option}，只包含存在的選項（minimal / steady / latest）。"""
    today = _today(db)
    cves = db.cves(language)
    cur_line = V.cycle_of(version, language)
    opts = {}

    cur = db.cycle(language, cur_line)
    if cur and is_supported(cur, today) and cur.get("latest") and V.cmp(cur["latest"], version) > 0:
        opts["minimal"] = _option("minimal", cur, cur["latest"], today, cves)

    lines = [c for c in db.cycles(language)
             if is_supported(c, today) and c.get("latest")
             and V.cmp(c["cycle"], cur_line) >= 0 and V.cmp(c["latest"], version) > 0]
    if any(c.get("lts") for c in lines):
        lines = [c for c in lines if c.get("lts")]
    clean = [c for c in lines
             if not any(_serious(x) for x in matching_cves(c["latest"], cves))] or lines
    clean.sort(key=lambda c: V.pad(V.parse(c["cycle"]), 3))
    if not clean:
        return opts

    def days(c):
        d = _date(c.get("eol"))
        return (d - today).days if d else -1

    steady = next((c for c in clean if days(c) >= STEADY_MIN_DAYS), None)
    latest = max(clean, key=lambda c: (days(c), V.pad(V.parse(c["cycle"]), 3)))
    if steady:
        opts["steady"] = _option("steady", steady, steady["latest"], today, cves)
    opts["latest"] = _option("latest", latest, latest["latest"], today, cves)
    return opts


def resolve_custom(language, version, requested, db):
    """--target 8.3 → 8.3 線最新修補版；--target 8.3.37 → 原樣。不得低於目前版本。"""
    today = _today(db)
    req = requested.strip().lstrip("vV")
    if not V.parse(req):
        raise TargetError(f"看不懂的目標版本：{requested}")
    cyc = db.cycle(language, req) or db.cycle(language, V.cycle_of(req, language))
    if cyc and V.cmp(req, cyc["cycle"]) == 0 and cyc.get("latest"):
        req = cyc["latest"]  # 只給版本線
    if V.cmp(req, version) <= 0:
        raise TargetError(f"目標版本 {req} 沒有高於目前版本 {version}")
    return _option("custom", cyc, req, today, db.cves(language))


def choose_target(level, options, requested=None):
    """回傳選定的選項 key；requested 不存在時退回預設，並在 note 說明。"""
    note = None
    if requested in ("minimal", "steady", "latest"):
        if requested in options:
            return requested, None
        note = f"沒有「{OPTION_LABEL[requested]}」這個選項，改用預設建議"
    if "custom" in options:
        return "custom", None
    order = ("steady", "latest", "minimal") if level in ("red", "yellow") else ("minimal",)
    return next((k for k in order if k in options), None), note


def check_backport(cve_ids, changelog_text):
    """回傳 changelog 中出現過的 CVE 編號集合。changelog 讀不到時回傳 None（無法判斷）。"""
    if changelog_text is None:
        return None
    return {c for c in cve_ids if c in changelog_text}


def assess(det, db, target=None, changelog_reader=None):
    """
    det：detect.detect() 的輸出
    target：None（預設建議）| "minimal" | "steady" | "latest" | 版本字串（例如 "8.3"）
    changelog_reader(language, distro) → str|None；預設用 detect.read_distro_changelog
    """
    lang = det["language"]
    version = det.get("version")
    res = {
        "level": "unknown", "reasons": [], "cves": [], "cycle": None,
        "cycle_info": None, "options": {},
        "target": None, "target_key": None, "notes": [],
    }
    if not version:
        res["reasons"].append("偵測不到版本")
        return res
    if not db.product(lang):
        res["reasons"].append(f"快照中沒有 {lang} 的資料")
        return res

    today = _today(db)
    line = V.cycle_of(version, lang)
    res["cycle"] = line
    cyc = db.cycle(lang, line)
    if cyc:
        res["cycle_info"] = {"cycle": line, "eol": cyc.get("eol"), "eoas": cyc.get("eoas"),
                             "latest": cyc.get("latest"), "supported": is_supported(cyc, today)}

    hits = matching_cves(version, db.cves(lang))
    patched = set()
    if det.get("distro_package") and hits:
        if changelog_reader is None:
            from .detect import read_distro_changelog
            changelog_reader = read_distro_changelog
        found = check_backport([c["id"] for c in hits], changelog_reader(lang, det["distro_package"]))
        if found is None:
            res["notes"].append("偵測到發行版套件但讀不到 changelog：照版本號判斷；"
                                "若為發行版套件，請確認是否已 backport。")
        else:
            patched = found
    elif det.get("source") == "runtime" and hits:
        res["notes"].append("若為發行版套件（Ubuntu/Debian/RHEL），安全修補可能已 backport，請確認。")

    for c in hits:
        res["cves"].append({
            "id": c["id"], "cvss": c.get("cvss"), "kev": c.get("kev"),
            "fixed_in": c.get("fixed_in", []), "url": c.get("url"),
            "patched_by_distro": c["id"] in patched,
        })
    res["cves"].sort(key=lambda c: (not c["kev"], -(c["cvss"] or 0), c["id"]))
    open_cves = [c for c in res["cves"] if not c["patched_by_distro"]]

    eol = cyc is not None and not is_supported(cyc, today)
    kev = [c for c in open_cves if c["kev"]]
    crit = [c for c in open_cves if (c["cvss"] or 0) >= RED_CVSS]

    if cyc is None:
        res["reasons"].append(f"快照中沒有 {line} 版本線的資料")
    if kev:
        res["reasons"].append(f"受 {_ids(kev)} 影響（KEV 收錄，已被實際利用）")
    other_crit = [c for c in crit if not c["kev"]]
    if other_crit:
        res["reasons"].append(f"受 {_ids(other_crit)} 影響（CVSS ≥ {RED_CVSS}）")
    if eol:
        res["reasons"].append(f"{line} 已於 {cyc.get('eol')} 停止官方維護")
    rest = [c for c in open_cves if c not in kev and c not in crit]
    if rest:
        res["reasons"].append(f"另有 {len(rest)} 個已知 CVE")
    if patched:
        res["reasons"].append(f"{len(patched)} 個 CVE 已由發行版修補（{', '.join(sorted(patched))}）")

    if kev or crit or eol:
        res["level"] = "red"
    elif open_cves:
        res["level"] = "yellow"
    elif cyc is not None:
        res["level"] = "green"

    opts = candidate_options(lang, version, db)
    if target and target not in ("minimal", "steady", "latest"):
        opts["custom"] = resolve_custom(lang, version, target, db)
    res["options"] = {k: opts[k] for k in OPTION_KEYS if k in opts}
    key, note = choose_target(res["level"], opts, target)
    if note:
        res["notes"].append(note)
    res["target_key"] = key
    res["target"] = opts[key]["version"] if key else None
    return res


def _ids(cves, n=4):
    ids = [c["id"] for c in cves]
    return "、".join(ids[:n]) + (f" 等 {len(ids)} 個" if len(ids) > n else "")
