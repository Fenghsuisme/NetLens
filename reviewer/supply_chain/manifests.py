# -*- coding: utf-8 -*-
"""
manifests.py — 讀專案的相依清單與 lock 檔，列出「實際會安裝」的套件（含間接相依）。

回傳 Dep(ecosystem, name, version, file, line, direct)：
  ecosystem  "pypi" / "npm" / "packagist" / "maven" / "go" / "cargo" / "rubygems"
  version    lock 檔解析出的精確版本；只有範圍（package.json、requirements 的 >=）時為 None
  direct     True = 專案直接宣告；False = lock 檔中的間接相依

支援：
  Python  requirements*.txt、pyproject.toml（PEP 621 / Poetry）、poetry.lock、uv.lock、Pipfile.lock
  npm     package.json、package-lock.json（v1–v3）、yarn.lock（v1 / berry）、pnpm-lock.yaml
  PHP     composer.json、composer.lock
  Java    pom.xml（解 ${屬性}）、build.gradle(.kts)、gradle.lockfile、libs.versions.toml（groupId:artifactId）
  （實驗中，預設關閉）Go go.mod；Rust Cargo.lock / Cargo.toml；Ruby Gemfile.lock / Gemfile
只用標準函式庫（tomllib / json / regex），不執行任何套件管理器、不連網。
"""
import json
import os
import re
from collections import namedtuple

try:
    import tomllib
except ImportError:  # Python < 3.11
    tomllib = None

Dep = namedtuple("Dep", "ecosystem name version file line direct")

SKIP_DIRS = {".git", "node_modules", "vendor", ".venv", "venv", "__pycache__", "dist", "build", ".tox", "site-packages"}
_REQ_LINE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(==|===|~=|>=|<=|>|<|!=)?\s*([^\s;,#]*)")


def _line_of(text, needle, start=0):
    i = text.find(needle, start)
    return text.count("\n", 0, i) + 1 if i >= 0 else 0


def _pin(op, ver):
    return ver if op in ("==", "===") and ver and "*" not in ver else None


# ── Python ─────────────────────────────────────────
def parse_requirements(path, text):
    out = []
    for i, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if not s or s.startswith(("#", "-", "git+", "http:", "https:", "./", "../", "/")) or "://" in s:
            continue
        m = _REQ_LINE.match(s)
        if m:
            out.append(Dep("pypi", m.group(1), _pin(m.group(2), m.group(3)), path, i, True))
    return out


def _pep508(spec):
    m = _REQ_LINE.match(spec or "")
    return (m.group(1), _pin(m.group(2), m.group(3))) if m else (None, None)


def parse_pyproject(path, text):
    if not tomllib:
        return []
    try:
        d = tomllib.loads(text)
    except Exception:
        return []
    out = []
    proj = d.get("project", {})
    specs = list(proj.get("dependencies", []))
    for v in proj.get("optional-dependencies", {}).values():
        specs += v
    for v in d.get("dependency-groups", {}).values():
        specs += [x for x in v if isinstance(x, str)]
    for s in specs:
        n, ver = _pep508(s)
        if n:
            out.append(Dep("pypi", n, ver, path, _line_of(text, s), True))
    poetry = d.get("tool", {}).get("poetry", {})
    tables = [poetry.get("dependencies", {}), poetry.get("dev-dependencies", {})]
    tables += [g.get("dependencies", {}) for g in poetry.get("group", {}).values()]
    for t in tables:
        for n, v in t.items():
            if n.lower() == "python":
                continue
            ver = v if isinstance(v, str) and re.fullmatch(r"\d[\w.]*", v) else None
            out.append(Dep("pypi", n, ver, path, _line_of(text, n), True))
    return out


def parse_toml_lock(path, text):
    """poetry.lock / uv.lock：[[package]] name / version。"""
    if not tomllib:
        return []
    try:
        d = tomllib.loads(text)
    except Exception:
        return []
    out = []
    for p in d.get("package", []):
        if p.get("name"):
            src = p.get("source", {})
            if isinstance(src, dict) and (src.get("editable") or src.get("virtual")):
                continue  # 專案自己
            out.append(Dep("pypi", p["name"], p.get("version"), path,
                           _line_of(text, f'name = "{p["name"]}"'), False))
    return out


def parse_pipfile_lock(path, text):
    try:
        d = json.loads(text)
    except Exception:
        return []
    out = []
    for sec in ("default", "develop"):
        for n, v in (d.get(sec) or {}).items():
            ver = ((v.get("version") or "").lstrip("=") or None) if isinstance(v, dict) else None
            out.append(Dep("pypi", n, ver, path, _line_of(text, f'"{n}"'), False))
    return out


# ── npm ────────────────────────────────────────────
def parse_package_json(path, text):
    try:
        d = json.loads(text)
    except Exception:
        return []
    out = []
    for sec in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        for n, v in (d.get(sec) or {}).items():
            if not isinstance(v, str) or v.startswith(("file:", "link:", "workspace:", "git", "http", "github:")):
                continue
            line = _line_of(text, f'"{n}"')
            if v.startswith("npm:"):
                # npm 別名："x": "npm:@real/pkg@^1.2" → 實際安裝的是 @real/pkg，鍵名 x 只是本地名稱
                real = v[4:]
                cut = real.rfind("@")
                n, v = (real[:cut], real[cut + 1:]) if cut > 0 else (real, "")
            ver = v if re.fullmatch(r"\d+\.\d+\.\d+[\w.+-]*", v) else None
            out.append(Dep("npm", n, ver, path, line, True))
    return out


def parse_package_lock(path, text):
    try:
        d = json.loads(text)
    except Exception:
        return []
    out = []
    pk = d.get("packages")
    if isinstance(pk, dict):  # lockfileVersion 2 / 3
        for key, v in pk.items():
            if not key or v.get("link"):
                continue
            n = v.get("name") or key.rsplit("node_modules/", 1)[-1]
            out.append(Dep("npm", n, v.get("version"), path, _line_of(text, f'"{key}"'), False))
        return out

    def walk(deps):  # lockfileVersion 1
        for n, v in (deps or {}).items():
            out.append(Dep("npm", n, v.get("version"), path, _line_of(text, f'"{n}"'), False))
            walk(v.get("dependencies"))
    walk(d.get("dependencies"))
    return out


_YARN_HDR = re.compile(r'^"?((?:@[^@/"\s]+/)?[^@"\s,]+)@[^\n]*:\s*$')


def parse_yarn_lock(path, text):
    out, cur, cur_line = [], None, 0
    for i, line in enumerate(text.splitlines(), 1):
        if line and not line.startswith((" ", "#")):
            m = _YARN_HDR.match(line.split(", ")[0] + (":" if not line.split(", ")[0].endswith(":") else ""))
            cur, cur_line = (m.group(1), i) if m else (None, 0)
        elif cur:
            m = re.match(r'^\s+version:?\s+"?([^"\s]+)"?', line)
            if m:
                if not m.group(1).startswith("0.0.0-use.local"):
                    out.append(Dep("npm", cur, m.group(1), path, cur_line, False))
                cur = None
    return out


_PNPM_KEY = re.compile(r"^  '?/?((?:@[^@/\s']+/)?[^@/\s':(]+)@(\d[^(:'\s]*)")


def parse_pnpm_lock(path, text):
    out, seen = [], set()
    in_pk = False
    for i, line in enumerate(text.splitlines(), 1):
        if re.match(r"^(packages|snapshots):\s*$", line):
            in_pk = True
            continue
        if line and not line.startswith(" "):
            in_pk = False
        if in_pk:
            m = _PNPM_KEY.match(line)
            if m and (m.group(1), m.group(2)) not in seen:
                seen.add((m.group(1), m.group(2)))
                out.append(Dep("npm", m.group(1), m.group(2), path, i, False))
    return out


# ── PHP / Java ─────────────────────────────────────
def parse_composer_json(path, text):
    try:
        d = json.loads(text)
    except Exception:
        return []
    return [Dep("packagist", n, None, path, _line_of(text, f'"{n}"'), True)
            for sec in ("require", "require-dev") for n in (d.get(sec) or {})
            if "/" in n]


def parse_composer_lock(path, text):
    try:
        d = json.loads(text)
    except Exception:
        return []
    return [Dep("packagist", p["name"], (p.get("version") or "").lstrip("v") or None, path,
                _line_of(text, f'"name": "{p["name"]}"'), False)
            for sec in ("packages", "packages-dev") for p in (d.get(sec) or []) if p.get("name")]


def _pom_props(text):
    props = {}
    # 先讀最外層 <properties>（拿掉 <build> / <profiles> / <reporting> 內的 plugin 設定），其餘區塊只補缺
    top = re.sub(r"<(build|profiles|reporting)>.*?</\1>", "", text, flags=re.S)
    for blk in re.findall(r"<properties>(.*?)</properties>", top, flags=re.S) + \
            re.findall(r"<properties>(.*?)</properties>", text, flags=re.S):
        for k, v in re.findall(r"<([A-Za-z0-9_.-]+)>\s*([^<]*?)\s*</\1>", blk):
            props.setdefault(k, v)
    # project.version：<project> 底下、不在 <parent> / <dependencies> 裡的第一個 <version>
    head = re.sub(r"<parent>.*?</parent>", "", text.split("<dependencies>")[0], flags=re.S)
    pv = re.search(r"<version>\s*([^<\s]+)\s*</version>", head)
    if pv:
        props.setdefault("project.version", pv.group(1))
    return props


def _resolve_props(v, props, depth=5):
    while v and "${" in v and depth:
        v = re.sub(r"\$\{([^}]+)\}", lambda m: props.get(m.group(1), m.group(0)), v)
        depth -= 1
    return None if not v or "${" in v or re.search(r"[\[\](),]", v) else v  # 解不開的屬性 / 版本範圍 → 視為未知


def parse_pom(path, text):
    out = []
    props = _pom_props(text)
    for m in re.finditer(r"<dependency>(.*?)</dependency>", text, flags=re.S):
        g = re.search(r"<groupId>\s*([^<\s]+)", m.group(1))
        a = re.search(r"<artifactId>\s*([^<\s]+)", m.group(1))
        v = re.search(r"<version>\s*([^<\s]+)\s*<", m.group(1))
        if g and a:
            out.append(Dep("maven", f"{_resolve_props(g.group(1), props) or g.group(1)}:{a.group(1)}",
                           _resolve_props(v.group(1), props) if v else None, path,
                           text.count("\n", 0, m.start()) + 1, True))
    return out


_GRADLE_CONF = (r"(?:implementation|api|compile|compileOnly|runtimeOnly|runtime|testImplementation|testCompile|"
                r"testRuntimeOnly|testCompileOnly|annotationProcessor|kapt|ksp|classpath|developmentOnly|"
                r"compileOnlyApi|androidTestImplementation|debugImplementation|releaseImplementation)")
_GRADLE_STR = re.compile(_GRADLE_CONF + r"\s*\(?\s*(?:platform\s*\(\s*|enforcedPlatform\s*\(\s*)?"
                         r"[\"']([A-Za-z0-9_.\-]+):([A-Za-z0-9_.\-]+)(?::([^\"'@:]+))?[^\"']*[\"']")
_GRADLE_MAP = re.compile(_GRADLE_CONF + r"\s*\(?\s*group\s*[:=]\s*[\"']([^\"']+)[\"']\s*,\s*name\s*[:=]\s*"
                         r"[\"']([^\"']+)[\"'](?:\s*,\s*version\s*[:=]\s*[\"']([^\"']+)[\"'])?")


def _gradle_vars(text):
    """ext { x = '1.2' } / def x = '1.2' / val x = "1.2" / extra["x"] = "1.2" → 供 $x / ${x} 替換。"""
    v = {}
    for k, val in re.findall(r"(?:^|\s)(?:def\s+|val\s+|var\s+|set\s*\(\s*[\"'])?([A-Za-z_][\w.]*)[\"']?\s*[=,]\s*[\"']([0-9][^\"'\s]*)[\"']",
                             text, flags=re.M):
        v.setdefault(k, val)
    for k, val in re.findall(r"extra\[\s*[\"']([\w.]+)[\"']\s*\]\s*=\s*[\"']([^\"']+)[\"']", text):
        v.setdefault(k, val)
    return v


def parse_gradle(path, text):
    """build.gradle / build.gradle.kts：字串座標 'g:a:v'、map 寫法 group:/name:/version:。"""
    out, gv = [], _gradle_vars(text)
    clean = re.sub(r"/\*.*?\*/", lambda m: "\n" * m.group(0).count("\n"), text, flags=re.S)
    clean = re.sub(r"(?m)//.*$", "", clean)
    for rx in (_GRADLE_STR, _GRADLE_MAP):
        for m in rx.finditer(clean):
            ver = m.group(3)
            if ver:
                ver = re.sub(r"\$\{?([\w.]+)\}?", lambda x: gv.get(x.group(1), x.group(0)), ver)
                if "$" in ver or re.search(r"[+\[\](),]", ver) or ver.startswith("latest"):
                    ver = None  # 動態版本（1.+、latest.release、[1,2)）→ 未知
            out.append(Dep("maven", f"{m.group(1)}:{m.group(2)}", ver or None, path,
                           clean.count("\n", 0, m.start()) + 1, True))
    return out


def parse_gradle_lockfile(path, text):
    """gradle.lockfile（dependency locking）：每行 group:artifact:version=configurations。"""
    out = []
    for i, line in enumerate(text.splitlines(), 1):
        m = re.match(r"^([A-Za-z0-9_.\-]+):([A-Za-z0-9_.\-]+):([^=\s]+)=", line)
        if m:
            out.append(Dep("maven", f"{m.group(1)}:{m.group(2)}", m.group(3), path, i, False))
    return out


def parse_version_catalog(path, text):
    """gradle/libs.versions.toml：[libraries] 的 module / group+name 與 version / version.ref。"""
    if tomllib is None:
        return []
    try:
        d = tomllib.loads(text)
    except Exception:
        return []
    vers = {k: (v if isinstance(v, str) else (v.get("strictly") or v.get("require") or v.get("prefer")))
            for k, v in (d.get("versions") or {}).items()}
    out = []
    for alias, lib in (d.get("libraries") or {}).items():
        ver = None
        if isinstance(lib, str):
            parts = lib.split(":")
            if len(parts) < 2:
                continue
            coord, ver = f"{parts[0]}:{parts[1]}", (parts[2] if len(parts) > 2 else None)
        else:
            coord = lib.get("module") or (f"{lib['group']}:{lib['name']}" if lib.get("group") and lib.get("name") else None)
            if not coord:
                continue
            v = lib.get("version")
            if isinstance(v, str):
                ver = v
            elif isinstance(v, dict):
                ver = vers.get(v["ref"]) if "ref" in v else (v.get("strictly") or v.get("require"))
            elif "version.ref" in lib:
                ver = vers.get(lib["version.ref"])
        if ver and re.search(r"[+\[\](),]", ver):
            ver = None
        out.append(Dep("maven", coord, ver, path, _line_of(text, alias), True))
    return out


# ── Go ─────────────────────────────────────────────
_GO_REQ = re.compile(r"^\s*([^\s()]+)\s+(v[^\s]+)\s*(//\s*indirect)?")


def parse_go_mod(path, text):
    """go.mod：require（單行 / 區塊；// indirect = 間接相依）＋ replace。go.sum 列的是所有曾考慮的版本，不讀（會誤報）。"""
    reqs, repl, block = [], {}, None
    for i, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if block:
            if line.startswith(")"):
                block = None
                continue
            body = line
        elif re.match(r"^(require|replace|exclude)\s*\($", line):
            block = line.split()[0].rstrip("(")
            continue
        elif re.match(r"^(require|replace|exclude)\s", line):
            block_kw, body = line.split(None, 1)
            if block_kw == "require":
                m = _GO_REQ.match(body)
                if m:
                    reqs.append((m.group(1), m.group(2), not m.group(3), i))
            elif block_kw == "replace":
                _go_replace(body, repl)
            continue
        else:
            continue
        if block == "require":
            m = _GO_REQ.match(body)
            if m:
                reqs.append((m.group(1), m.group(2), not m.group(3), i))
        elif block == "replace":
            _go_replace(body, repl)
    out = []
    for mod, ver, direct, ln in reqs:
        r = repl.get((mod, ver)) or repl.get((mod, None))
        if r == "local":
            continue  # 換成本機目錄 → 不是從套件庫下載
        if r:
            mod, ver = r
        out.append(Dep("go", mod, ver, path, ln, direct))
    return out


def _go_replace(body, repl):
    body = body.split("//")[0]
    if "=>" not in body:
        return
    left, right = (x.split() for x in body.split("=>", 1))
    if not left:
        return
    key = (left[0], left[1] if len(left) > 1 else None)
    if len(right) >= 2 and right[1].startswith("v"):
        repl[key] = (right[0], right[1])
    elif right and (right[0].startswith(".") or right[0].startswith("/")):
        repl[key] = "local"


# ── Rust ───────────────────────────────────────────
def parse_cargo_lock(path, text):
    """Cargo.lock：只算 crates.io 來源（沒有 source = 專案自己的 workspace 成員；git 來源沒有發行版號）。"""
    if not tomllib:
        return []
    try:
        d = tomllib.loads(text)
    except Exception:
        return []
    out = []
    for p in d.get("package", []):
        src = p.get("source") or ""
        if p.get("name") and src.startswith("registry+") and "crates.io" in src:
            out.append(Dep("cargo", p["name"], p.get("version"), path,
                           _line_of(text, f'name = "{p["name"]}"'), False))
    return out


def parse_cargo_toml(path, text):
    """Cargo.toml：[dependencies] / [dev-dependencies] / [build-dependencies] / [workspace.dependencies] / [target.*.…]。
    版本需求（"1.2"）不是鎖定版本 → version=None；path / git / workspace = true 的不算。"""
    if not tomllib:
        return []
    try:
        d = tomllib.loads(text)
    except Exception:
        return []
    tables = [d] + [d.get("workspace") or {}] + list((d.get("target") or {}).values())
    out = []
    for t in tables:
        for sec in ("dependencies", "dev-dependencies", "build-dependencies"):
            for n, v in (t.get(sec) or {}).items():
                if isinstance(v, dict):
                    if v.get("path") or v.get("git") or v.get("workspace"):
                        continue
                    n = v.get("package") or n
                ver = v if isinstance(v, str) else (v.get("version") if isinstance(v, dict) else None)
                pinned = ver[1:].strip() if ver and ver.startswith("=") else None
                out.append(Dep("cargo", n, pinned, path, _line_of(text, n), True))
    return out


# ── Ruby ───────────────────────────────────────────
_GEM_SPEC = re.compile(r"^    ([^\s(]+) \(([^)]+)\)\s*$")


def parse_gemfile_lock(path, text):
    """Gemfile.lock：GEM 區段的 specs（4 格縮排）；DEPENDENCIES 列的是直接相依。GIT / PATH 區段是非套件庫來源，不算。
    平台後綴（nokogiri (1.15.4-x86_64-linux)）去掉。"""
    out, sec, direct = [], None, set()
    for ln in text.splitlines():
        if ln and not ln.startswith(" "):
            sec = ln.strip()
        elif sec == "DEPENDENCIES":
            m = re.match(r"^  ([^\s!(]+)", ln)
            if m:
                direct.add(m.group(1).lower())
    sec = None
    for i, ln in enumerate(text.splitlines(), 1):
        if ln and not ln.startswith(" "):
            sec = ln.strip()
            continue
        if sec != "GEM":
            continue
        m = _GEM_SPEC.match(ln)
        if m:
            ver = m.group(2).split("-")[0]
            out.append(Dep("rubygems", m.group(1), ver, path, i, m.group(1).lower() in direct))
    return out


_GEM_LINE = re.compile(r"""^\s*gem\s+['"]([^'"]+)['"]\s*(?:,\s*['"]([^'"]+)['"])?(.*)$""")


def parse_gemfile(path, text):
    """Gemfile：gem "name", "~> 1.0"。只有 "= x" / "x"（無運算子）視為鎖定；git: / path: / github: 的不算。"""
    out = []
    for i, ln in enumerate(text.splitlines(), 1):
        m = _GEM_LINE.match(ln.split("#")[0])
        if not m or re.search(r"\b(git|path|github):", m.group(3) or ""):
            continue
        req = (m.group(2) or "").strip()
        mm = re.fullmatch(r"=?\s*(\d[\w.]*)", req)
        out.append(Dep("rubygems", m.group(1), mm.group(1) if mm else None, path, i, True))
    return out


PARSERS = [
    (re.compile(r"^requirements.*\.txt$|.*-requirements\.txt$"), parse_requirements),
    (re.compile(r"^pyproject\.toml$"), parse_pyproject),
    (re.compile(r"^(poetry|uv)\.lock$"), parse_toml_lock),
    (re.compile(r"^Pipfile\.lock$"), parse_pipfile_lock),
    (re.compile(r"^package\.json$"), parse_package_json),
    (re.compile(r"^(package-lock|npm-shrinkwrap)\.json$"), parse_package_lock),
    (re.compile(r"^yarn\.lock$"), parse_yarn_lock),
    (re.compile(r"^pnpm-lock\.yaml$"), parse_pnpm_lock),
    (re.compile(r"^composer\.json$"), parse_composer_json),
    (re.compile(r"^composer\.lock$"), parse_composer_lock),
    (re.compile(r"^pom\.xml$"), parse_pom),
    (re.compile(r"^build\.gradle(\.kts)?$"), parse_gradle),
    (re.compile(r"^gradle\.lockfile$"), parse_gradle_lockfile),
    (re.compile(r"^libs\.versions\.toml$"), parse_version_catalog),
    (re.compile(r"^go\.mod$"), parse_go_mod),
    (re.compile(r"^Cargo\.lock$"), parse_cargo_lock),
    (re.compile(r"^Cargo\.toml$"), parse_cargo_toml),
    (re.compile(r"^(Gemfile\.lock|gems\.locked)$"), parse_gemfile_lock),
    (re.compile(r"^Gemfile$"), parse_gemfile),
]


# 實驗中（隊長 12/3 決定）：程式碼審查只支援 Python / JavaScript / PHP / Java，對外只宣稱這 4 種；
# Go / Rust / Ruby 的相依檢查保留程式碼但預設關閉，加 --experimental-ecosystems 才讀
EXPERIMENTAL_PARSERS = {parse_go_mod, parse_cargo_lock, parse_cargo_toml, parse_gemfile_lock, parse_gemfile}


def find_manifests(project, experimental=False):
    out = []
    for root, dirs, files in os.walk(project):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for fn in files:
            for pat, fn_parse in PARSERS:
                if pat.match(fn):
                    if fn_parse in EXPERIMENTAL_PARSERS and not experimental:
                        break
                    out.append((os.path.join(root, fn), fn_parse))
                    break
    return sorted(out)


def collect(project, experimental=False):
    """回傳 (deps, manifests)。manifests = 讀到的檔案相對路徑。experimental=True 才讀 Go / Rust / Ruby。"""
    deps, files = [], []
    for path, fn_parse in find_manifests(project, experimental):
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                text = f.read()
        except OSError:
            continue
        rel = os.path.relpath(path, project).replace("\\", "/")
        files.append(rel)
        deps += [d._replace(file=rel) for d in fn_parse(rel, text)]
    return deps, files
