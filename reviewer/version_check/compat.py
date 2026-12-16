# -*- coding: utf-8 -*-
"""
compat.py — 相容性檢查：依版本區間挑出規則，執行 Semgrep，取得命中位置與所在函式

只跑「目前版本線 < introduced_in ≤ 建議版本線」的變更項目規則。
規則放在 rules/compat/<lang>/<rule_id>.yml，metadata.change_id 對應 changes/<lang>.json 的 id。

Semgrep 只負責選點；少數 Semgrep 表達不了的條件（例如「屬性是否已在類別中宣告」）
由規則 metadata.postfilter 指定的 Python 函式再過濾一次。
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

from . import COMPAT_RULES_DIR, REVIEWER_DIR
from . import versions as V
from .detect import SKIP_DIRS

# 給 extract_enclosing_function 用的語言名稱
EXTRACT_LANG = {"php": "php", "nodejs": "javascript", "python": "python"}
MAX_SNIPPET_LINES = 80


class SemgrepError(RuntimeError):
    pass


# ══════════════════════════════════════════════════
#  Semgrep 指令偵測
# ══════════════════════════════════════════════════
_SEMGREP = None


def find_semgrep():
    """
    依序嘗試：環境變數 NETLENS_SEMGREP → PATH 上的 semgrep → python -m semgrep
              → product_demo/.venv 內的 semgrep → WSL 備援（product_demo/semgrep_wsl.py）
    Windows 上資安軟體可能封鎖 semgrep.exe（WinError 4551），所以要多個備援。
    """
    global _SEMGREP
    if _SEMGREP is not None:
        return _SEMGREP
    cands = []
    env = os.environ.get("NETLENS_SEMGREP")
    if env:
        cands.append(env.split())
    if shutil.which("semgrep"):
        cands.append(["semgrep"])
    # 未啟用 venv 時（CI、login shell、錄影），PATH 上沒有 semgrep，但與目前 Python 同一個 bin 目錄裡有
    here = os.path.join(os.path.dirname(sys.executable), "semgrep.exe" if os.name == "nt" else "semgrep")
    if os.path.exists(here):
        cands.append([here])
    cands.append([sys.executable, "-m", "semgrep"])
    for rel in (("product_demo", ".venv", "Scripts", "semgrep.exe"), ("product_demo", ".venv", "bin", "semgrep")):
        p = os.path.join(REVIEWER_DIR, *rel)
        if os.path.exists(p):
            cands.append([p])
    wsl = os.path.join(REVIEWER_DIR, "product_demo", "semgrep_wsl.py")
    if os.path.exists(wsl) and shutil.which("wsl"):
        cands.append([sys.executable, wsl])
    for c in cands:
        try:
            r = subprocess.run(c + ["--version"], capture_output=True, timeout=120)
            if r.returncode == 0 and re.search(rb"\d+\.\d+", r.stdout or b""):
                _SEMGREP = c
                return c
        except (OSError, subprocess.SubprocessError):
            continue
    raise SemgrepError("找不到可用的 semgrep。請 pip install semgrep，或設定環境變數 NETLENS_SEMGREP。")


def run_semgrep(rule_files, target, timeout=600):
    """一次呼叫跑多份規則，回傳 Semgrep JSON。執行失敗拋出 SemgrepError（不當成「沒有命中」）。"""
    cmd = list(find_semgrep())
    for r in rule_files:
        cmd += ["--config", r]
    for d in sorted(SKIP_DIRS):
        cmd += ["--exclude", d]
    fd, out = tempfile.mkstemp(suffix=".json")
    os.close(fd)
    try:
        env = dict(os.environ, PYTHONUTF8="1")
        base = ["--json", "--quiet", "--no-git-ignore", "--metrics=off", "--output", out, target]
        # Semgrep 預設的 .semgrepignore 會靜默略過 tests/、test/ 等目錄（實測掃目錄時 0 個檔案），
        # 使用者程式碼放在這些目錄時會漏掃；需要排除的目錄已用 --exclude 指定。
        p = subprocess.run(cmd + ["--x-ignore-semgrepignore-files"] + base,
                           capture_output=True, timeout=timeout, env=env)
        if p.returncode == 2 and b"no such option" in (p.stderr or b"").lower():
            p = subprocess.run(cmd + base, capture_output=True, timeout=timeout, env=env)
        try:
            with open(out, encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, ValueError):
            err = (p.stderr or b"").decode("utf-8", "ignore")[-400:]
            raise SemgrepError(f"Semgrep 沒有產生輸出（returncode={p.returncode}）：{err}")
        return data
    finally:
        try:
            os.unlink(out)
        except OSError:
            pass


# ══════════════════════════════════════════════════
#  後過濾（Semgrep 表達不了的條件）
# ══════════════════════════════════════════════════
_PHP_CLASS_RE = re.compile(r"^[ \t]*(?:(?:abstract|final|readonly)\s+)*(?:class|trait)\s+\w+[^{;]*\{", re.M)


def _class_blocks(text):
    """回傳 [(class_decl_start, body_start, body_end)]，大括號計數（忽略字串內容的誤差可接受）。"""
    out = []
    for m in re.finditer(_PHP_CLASS_RE, text):
        depth, i = 0, m.end() - 1
        while i < len(text):
            ch = text[i]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    break
            i += 1
        out.append((m.start(), m.end(), i))
    return out


_PHP_DECL = r"\b(?:public|protected|private|var|readonly|static)\b[^;={}()]*?\$"
_PHP_SKIP_DIRS = {".git", "node_modules", "cache", "tmp"}


class PhpClassIndex:
    """專案內所有 PHP class / trait 的索引（短名稱 → [資訊]），供後過濾沿著 extends / use trait 往上找屬性宣告。
    只用 regex + 大括號計數，不做完整解析；找不到的父類別（框架、vendor 未安裝）回報「無法確認」。"""

    def __init__(self, project):
        self.by_name = {}
        for root, dirs, files in os.walk(project):
            dirs[:] = [d for d in dirs if d not in _PHP_SKIP_DIRS]
            for fn in files:
                if fn.endswith(".php"):
                    try:
                        with open(os.path.join(root, fn), encoding="utf-8", errors="replace") as f:
                            self._add(f.read())
                    except OSError:
                        pass

    def _add(self, text):
        ns, uses = _php_ns_uses(text)
        for m in re.finditer(r"^[ \t]*(?:(?:abstract|final|readonly)\s+)*(class|trait)\s+(\w+)([^{;]*)\{", text, flags=re.M):
            depth, i = 0, m.end() - 1
            while i < len(text):
                ch = text[i]
                if ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
                    if depth == 0:
                        break
                i += 1
            fq = (ns + "\\" + m.group(2) if ns else m.group(2)).lower()
            self.by_name.setdefault(fq, []).append(_class_info(text, m.start(), m.end(), i, m.group(3), ns, uses))


def _php_ns_uses(text):
    nm = re.search(r"^\s*namespace\s+([\w\\]+)\s*;", text, flags=re.M)
    uses = {}
    for u in re.finditer(r"^use\s+([\w\\]+)(?:\s+as\s+(\w+))?\s*;", text, flags=re.M):
        full = u.group(1).lstrip("\\")
        uses[(u.group(2) or full.split("\\")[-1]).lower()] = full.lower()
    return (nm.group(1) if nm else ""), uses


def _fqcn(name, ns, uses):
    """依 PHP 名稱解析規則把類別名稱轉成完整名稱（小寫）。"""
    if name.startswith("\\"):
        return name.lstrip("\\").lower()
    first, _, rest = name.partition("\\")
    if first.lower() in uses:
        return (uses[first.lower()] + ("\\" + rest if rest else "")).lower()
    return ((ns + "\\" + name) if ns else name).lower()


def _class_info(text, start, body_s, body_e, header, ns=None, uses=None):
    if ns is None:
        ns, uses = _php_ns_uses(text)
    body = text[body_s:body_e]
    ext = re.search(r"\bextends\s+(\\?[\w\\]+)", header)
    before = text[max(0, start - 300):start].split("}")[-1]
    # 只取類別本體最外層的 use（trait），不含方法內的 closure use(...)
    traits = []
    for t in re.finditer(r"^\s*use\s+([\w\\,\s]+?)\s*[;{]", body, flags=re.M):
        traits += [_fqcn(x.strip(), ns, uses) for x in t.group(1).split(",") if x.strip()]
    return {
        "body": body,
        "parent": _fqcn(ext.group(1), ns, uses) if ext else None,
        "traits": traits,
        "allow": bool(re.search(r"#\[\s*\\?AllowDynamicProperties\b", before)),
        "magic_set": bool(re.search(r"\bfunction\s+__set\s*\(", body)),
    }


def _declares(info, prop):
    if info["allow"] or info["magic_set"]:
        return True
    if re.search(_PHP_DECL + re.escape(prop) + r"\b", info["body"]):
        return True
    # PHP 8 建構子屬性提升：__construct(private $x)
    ctor = re.search(r"function\s+__construct\s*\(([^)]*)\)", info["body"], flags=re.S)
    return bool(ctor and re.search(r"\b(?:public|protected|private|readonly)\b[^,]*\$" + re.escape(prop) + r"\b", ctor.group(1)))


def _resolve(index, info, prop, depth=0, memo=None):
    """回傳 'declared' / 'undeclared' / 'unknown'（繼承鏈上有找不到定義的父類別或 trait）。"""
    memo = {} if memo is None else memo
    key = (id(info), prop)
    if key in memo:
        return memo[key]
    memo[key] = "unknown"  # 循環繼承保護
    memo[key] = r = _resolve_uncached(index, info, prop, depth, memo)
    return r


def _resolve_uncached(index, info, prop, depth, memo):
    if _declares(info, prop):
        return "declared"
    if depth > 12:
        return "unknown"
    unknown = False
    for name in info["traits"] + ([info["parent"]] if info["parent"] else []):
        if name == "stdclass":
            return "declared"  # stdClass 及其子類別不受此棄用影響
        cands = index.by_name.get(name, []) if index else []
        if not cands:
            unknown = True
            continue
        rs = {_resolve(index, c, prop, depth + 1, memo) for c in cands}
        if "declared" in rs:
            return "declared"
        unknown |= "unknown" in rs
    return "unknown" if unknown else "undeclared"


def pf_php_undeclared_property(text, line, mvars, index=None):
    """True = 保留（已確認未宣告）；"unknown" = 保留但標示需人工確認；False = 捨棄。
    所在類別、父類別、trait 任一處已宣告該屬性，或有 #[AllowDynamicProperties] / __set 時捨棄。"""
    lines = text.split("\n")
    prop = (mvars.get("$PROP") or "").lstrip("$")
    if not prop and 0 < line <= len(lines):
        # 未登入的 Semgrep 不輸出 metavars，改從命中行取屬性名稱
        m = re.search(r"\$this\s*->\s*(\w+)\s*=", lines[line - 1])
        prop = m.group(1) if m else ""
    if not prop:
        return True
    off = sum(len(l) + 1 for l in lines[:line - 1])
    if 0 < line <= len(lines):  # 以 $this 的位置為準（單行類別時行首在類別本體之外）
        off += max(0, lines[line - 1].find("$this"))
    blocks = [b for b in _class_blocks(text) if b[1] <= off <= b[2]]
    if not blocks:
        return True
    start, body_s, body_e = max(blocks, key=lambda b: b[0])  # 最內層
    header = text[start:body_s]
    info = _class_info(text, start, body_s, body_e, re.sub(r"^\s*class\s+\w+", "", header))
    r = _resolve(index, info, prop)
    if r == "declared":
        return False
    return True if r == "undeclared" else "unknown"


def pf_php_not_in_enum(text, line, mvars, index=None):
    """True = 保留。PHP 8.1 enum 的 `case NAME;` / `case NAME = 'v';` 是合法語法，不是 switch 的 case → 捨棄。"""
    lines = text.split("\n")
    off = sum(len(l) + 1 for l in lines[:line - 1])
    for m in re.finditer(r"^[ \t]*enum\s+\w+[^{;]*\{", text, flags=re.M):
        depth, i = 0, m.end() - 1
        while i < len(text):
            ch = text[i]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    break
            i += 1
        if m.end() <= off <= i:
            # enum 方法內的 switch 仍要檢查：命中行若在 enum 內某個 function 的大括號裡就保留
            inner = text[m.end():off]
            return inner.count("{") > inner.count("}")
    return True


POSTFILTERS = {"php-undeclared-property": pf_php_undeclared_property, "php-not-in-enum": pf_php_not_in_enum}
POSTFILTER_NEEDS_INDEX = {"php-undeclared-property": PhpClassIndex}
# 通過後過濾的命中位置附上這句說明（片段只含所在函式，判斷者看不到類別宣告）
POSTFILTER_NOTES = {"php-undeclared-property":
                    "NetLens 已確認：此屬性沒有在所在類別、父類別或 trait 中宣告，也沒有 #[\\AllowDynamicProperties] 或 __set。"}
POSTFILTER_UNKNOWN_NOTES = {"php-undeclared-property":
                            "NetLens 無法確認：繼承鏈上有專案外（框架 / 未安裝的 vendor）的父類別或 trait，"
                            "屬性可能宣告在那裡，或該類別有 __set。請人工確認。"}


# ══════════════════════════════════════════════════
#  主流程
# ══════════════════════════════════════════════════
def applicable_changes(changes, current_version, target_version, language):
    """目前版本線 < introduced_in ≤ 建議版本線 的變更項目。"""
    if not current_version or not target_version:
        return []
    cur = V.cycle_of(current_version, language)
    tgt = V.cycle_of(target_version, language)
    return [c for c in changes
            if V.cmp(cur, c["introduced_in"]) < 0 <= V.cmp(tgt, c["introduced_in"])]


def rule_path(language, rule_id):
    return os.path.join(COMPAT_RULES_DIR, language, f"{rule_id}.yml")


def scan(project, language, changes, extract=True):
    """
    對專案跑 changes 中 detectable 項目的規則。
    回傳 (hits, manual, errors)
      hits:   [{change_id, rule_id, file, line, end_line, code, snippet, snippet_start, snippet_end}]
      manual: 不可偵測（需人工確認）的變更項目
    """
    detectable = [c for c in changes if c.get("detectable") and c.get("rule_id")]
    manual = [c for c in changes if not c.get("detectable")]
    rule_files, missing = [], []
    for c in detectable:
        p = rule_path(language, c["rule_id"])
        (rule_files if os.path.exists(p) else missing).append(p if os.path.exists(p) else c["rule_id"])
    errors = [f"缺少規則檔：{m}" for m in missing]
    if not rule_files:
        return [], manual, errors

    data = run_semgrep(rule_files, project)
    for e in data.get("errors", []):
        if e.get("level") == "error" or e.get("type") in ("Rule parse error", "InvalidRuleSchemaError"):
            errors.append(f"Semgrep：{e.get('type')} {str(e.get('message'))[:200]}")

    by_rule = {c["rule_id"]: c for c in detectable}
    cache, indexes = {}, {}
    hits, seen = [], set()
    for r in data.get("results", []):
        rid = r["check_id"].rsplit(".", 1)[-1]
        meta = r.get("extra", {}).get("metadata", {})
        change = by_rule.get(rid) or next((c for c in detectable if c["id"] == meta.get("change_id")), None)
        if not change:
            continue
        path = r["path"]
        line = r["start"]["line"]
        key = (path, line, change["id"])
        if key in seen:
            continue
        if path not in cache:
            try:
                with open(path, encoding="utf-8", errors="replace") as f:
                    cache[path] = f.read()
            except OSError:
                cache[path] = ""
        text = cache[path]
        pf = POSTFILTERS.get(meta.get("postfilter"))
        verdict = True
        if pf:
            mvars = {k: v.get("abstract_content", "") for k, v in r.get("extra", {}).get("metavars", {}).items()}
            kind = meta.get("postfilter")
            if kind in POSTFILTER_NEEDS_INDEX and kind not in indexes:
                indexes[kind] = POSTFILTER_NEEDS_INDEX[kind](project)
            verdict = pf(text, line, mvars, indexes.get(kind)) if kind in POSTFILTER_NEEDS_INDEX else pf(text, line, mvars)
            if not verdict:
                continue
        seen.add(key)
        lines = text.split("\n")
        hit = {
            "change_id": change["id"], "rule_id": rid,
            "file": os.path.relpath(path, project).replace("\\", "/"),
            "line": line, "end_line": r["end"]["line"],
            "code": lines[line - 1].strip() if 0 < line <= len(lines) else "",
        }
        if pf and verdict == "unknown" and meta.get("postfilter") in POSTFILTER_UNKNOWN_NOTES:
            hit["unverified_note"] = POSTFILTER_UNKNOWN_NOTES[meta["postfilter"]]
        elif pf and meta.get("postfilter") in POSTFILTER_NOTES:
            hit["verified_note"] = POSTFILTER_NOTES[meta["postfilter"]]
        if extract:
            hit.update(_snippet(text, line, language))
        hits.append(hit)
    hits.sort(key=lambda h: (h["file"], h["line"]))
    return hits, manual, errors


_CONTROL = r"(if|else|elseif|for|foreach|while|do|switch|try|catch|finally|return)"
_FUNC_START = re.compile(
    r"\bfunction\b"                                             # PHP / JS function
    r"|=>\s*\{?\s*$"                                            # JS arrow function
    r"|^\s*(?:(?:public|private|protected|static|async|get|set)\s+)*"
    r"(?!" + _CONTROL + r"\b)[A-Za-z_$][\w$]*\s*\([^;]*\)\s*\{?\s*$"  # JS 類別方法
)


def _brace_function(lines, hit_idx):
    """
    大括號語言（PHP / JS）：往上找包住命中行的函式，支援 `{` 在下一行（PSR-12）。
    transport_layer.extract_enclosing_function 要求 `{` 與 function 同一行，
    且會把 `if (...) {` 當成函式起點；PSR-12 風格的 PHP 因此常退回「命中行 ±8 行」。
    """
    for i in range(hit_idx, -1, -1):
        if not _FUNC_START.search(lines[i]):
            continue
        j = next((k for k in range(i, min(len(lines), i + 4)) if "{" in lines[k]), None)
        if j is None:
            continue
        depth, started, end = 0, False, None
        for k in range(j, len(lines)):
            depth += lines[k].count("{") - lines[k].count("}")
            started = started or "{" in lines[k]
            if started and depth <= 0:
                end = k
                break
        if end is not None and end >= hit_idx:
            return i, end
    return None


def _snippet(text, line, language):
    try:
        from transport_layer import extract_enclosing_function
        lang = EXTRACT_LANG[language]
        found = _brace_function(text.split("\n"), line - 1) if lang != "python" else None
        if found:
            s, e = found[0] + 1, found[1] + 1
            snip = "\n".join(text.split("\n")[s - 1:e])
        else:  # Python（依縮排）或找不到時，沿用既有的抽取函式
            snip, s, e = extract_enclosing_function(text, line, lang, with_imports=False)
    except Exception:
        lines = text.split("\n")
        s, e = max(1, line - 8), min(len(lines), line + 8)
        snip = "\n".join(lines[s - 1:e])
    sl = snip.split("\n")
    if len(sl) > MAX_SNIPPET_LINES:  # 太長的函式只取命中行前後
        off = line - s
        lo = max(0, off - MAX_SNIPPET_LINES // 2)
        sl = sl[lo:lo + MAX_SNIPPET_LINES]
        s = s + lo
        e = s + len(sl) - 1
    return {"snippet": "\n".join(sl), "snippet_start": s, "snippet_end": e}
