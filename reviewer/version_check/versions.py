# -*- coding: utf-8 -*-
"""
versions.py — 版本字串與版本範圍解析（不依賴第三方套件）

支援的範圍寫法：
  composer：^8.1、~8.1.0、>=8.1 <8.4、8.1.*、>=7.4 || ^8.0
  npm engines：16、16.x、>=16.0.0、^16、>=14 <17
  Python：>=3.10、~=3.10、>=3.10,<3.13、==3.10.*、3.10.12、python-3.10.4
"""
import re

_NUM = re.compile(r"\d+(?:\.\d+)*")


def parse(v):
    """'8.1.2' → (8, 1, 2)；無法解析回傳 None。忽略 v 前綴與預發行後綴。"""
    if v is None:
        return None
    m = _NUM.search(str(v).strip().lstrip("vV"))
    if not m:
        return None
    return tuple(int(x) for x in m.group(0).split("."))


def fmt(t):
    return ".".join(str(x) for x in t) if t else ""


def pad(t, n=3):
    t = tuple(t or ())
    return t + (0,) * (n - len(t)) if len(t) < n else t


def cmp(a, b):
    """比較兩個版本（字串或 tuple），長度不同時補 0。"""
    a = pad(parse(a) if isinstance(a, str) else a, 4)
    b = pad(parse(b) if isinstance(b, str) else b, 4)
    return (a > b) - (a < b)


def cycle_of(version, language):
    """版本 → 版本線。PHP / Python 取 major.minor；Node.js 取 major。"""
    t = parse(version) if isinstance(version, str) else version
    if not t:
        return None
    if language == "nodejs":
        return str(t[0])
    return fmt(pad(t, 2)[:2])


def lowest_in_constraint(constraint):
    """
    回傳版本範圍允許的「最低」版本字串（保守評估用）。
    多個選項（|| 或 |）時取各選項下界的最小值；只有上界時回傳 None。
    """
    if not constraint:
        return None
    s = str(constraint).strip()
    s = re.sub(r"^python-", "", s, flags=re.I)
    alts = re.split(r"\s*\|\|?\s*", s)
    lows = []
    for alt in alts:
        low = _alt_lower_bound(alt)
        if low is not None:
            lows.append(low)
    if not lows:
        return None
    return fmt(min(lows, key=lambda t: pad(t, 4)))


def _alt_lower_bound(alt):
    tokens = re.findall(r"(\^|~=|~|>=|>|<=|<|==|=|!=)?\s*v?(\d+(?:\.(?:\d+|[xX*]))*)", alt)
    lows = []
    for op, ver in tokens:
        if op in ("<", "<=", "!="):
            continue
        parts = []
        for p in ver.split("."):
            if p in ("x", "X", "*"):
                break
            parts.append(int(p))
        if not parts:
            continue
        lows.append(tuple(parts))
    if not lows:
        return None
    # 同一選項內的多個下界（>=8.1 >=8.2）取最大值才是真正的下界
    return max(lows, key=lambda t: pad(t, 4))


def in_range(version, rng):
    """
    rng 為快照中的 affected 項目：
      {"exact": "3.12.0"} 或
      {"start": "8.3.0", "start_excl": None, "end_excl": "8.3.36", "end_incl": None}
    缺少的邊界代表不設限。
    """
    v = version
    if rng.get("exact"):
        return cmp(v, rng["exact"]) == 0
    if rng.get("start") and cmp(v, rng["start"]) < 0:
        return False
    if rng.get("start_excl") and cmp(v, rng["start_excl"]) <= 0:
        return False
    if rng.get("end_excl") and cmp(v, rng["end_excl"]) >= 0:
        return False
    if rng.get("end_incl") and cmp(v, rng["end_incl"]) > 0:
        return False
    if not any(rng.get(k) for k in ("start", "start_excl", "end_excl", "end_incl")):
        return False  # 沒有任何邊界的 wildcard CPE：無法判斷，不納入
    return True
