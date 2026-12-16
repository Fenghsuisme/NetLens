# -*- coding: utf-8 -*-
"""
detect.py — 讀取專案的執行環境版本

兩個來源都讀，輸出時標明來源：
  1. 專案設定檔（版本範圍或釘選版本）
  2. 執行環境指令（php -v / node -v / python --version，精確版本）

規則：
  - 精確版本（執行環境）優先；其次是釘選版本（.nvmrc、.python-version、
    runtime.txt、Dockerfile 的完整版本）；只有範圍時取範圍內最低版本（保守）。
  - 執行環境指令跑不到不算錯誤，標記 source="config_only"。
  - 偵測發行版套件（Debian/Ubuntu dpkg、RHEL rpm），供 assess 判斷 backport。

注意：執行環境指令量到的是「執行掃描這台機器」上的版本。
      掃描別台機器的專案時請加 --no-runtime，只看設定檔。
"""
import glob
import gzip
import json
import os
import re
import shutil
import subprocess
import sys

from . import versions as V

RUNTIME_CMDS = {
    "php": [["php", "-v"]],
    "nodejs": [["node", "-v"]],
    "python": [["python3", "--version"], ["python", "--version"]],
}
RUNTIME_LABEL = {"php": "php -v", "nodejs": "node -v", "python": "python --version"}

DOCKER_IMAGE = {"php": "php", "nodejs": "node", "python": "python"}

# Debian/Ubuntu 套件 changelog 位置（glob）
DEB_CHANGELOGS = {
    "php": ["/usr/share/doc/php*-common/changelog.Debian.gz"],
    "nodejs": ["/usr/share/doc/nodejs/changelog.Debian.gz",
               "/usr/share/doc/libnode*/changelog.Debian.gz"],
    "python": ["/usr/share/doc/python3*-minimal/changelog.Debian.gz",
               "/usr/share/doc/python3.*/changelog.Debian.gz"],
}
RPM_PACKAGES = {"php": "php-common", "nodejs": "nodejs", "python": "python3"}


# ══════════════════════════════════════════════════
#  設定檔讀取
# ══════════════════════════════════════════════════
def _read(path):
    try:
        with open(path, encoding="utf-8-sig") as f:
            return f.read()
    except (OSError, UnicodeDecodeError):
        return None


def _json(path):
    t = _read(path)
    if t is None:
        return None
    try:
        return json.loads(t)
    except ValueError:
        return None


def _dockerfiles(root):
    out = []
    for name in os.listdir(root):
        if name == "Dockerfile" or name.startswith("Dockerfile.") or name.endswith(".Dockerfile"):
            out.append(os.path.join(root, name))
    return out


def _docker_versions(root, language):
    """Dockerfile 的 FROM php:8.1-apache → ('8.1', 'Dockerfile:3')"""
    img = DOCKER_IMAGE[language]
    pat = re.compile(rf"^\s*FROM\s+(?:--platform=\S+\s+)?(?:docker\.io/)?(?:library/)?{img}:v?(\d+(?:\.\d+)*)",
                     re.I | re.M)
    out = []
    for df in _dockerfiles(root):
        t = _read(df) or ""
        for m in pat.finditer(t):
            line = t[:m.start()].count("\n") + 1
            out.append((m.group(1), f"{os.path.basename(df)}:{line}"))
    return out


def config_sources(root, language):
    """
    回傳設定檔來源 list：{"kind": "pin"|"range", "value": str, "evidence": str}
    pin   = 釘選版本（可能只到 major.minor）
    range = 版本範圍
    """
    out = []
    if language == "php":
        cj = _json(os.path.join(root, "composer.json")) or {}
        req = (cj.get("require") or {}).get("php")
        if req:
            out.append({"kind": "range", "value": req, "evidence": "composer.json:require.php"})
        plat = ((cj.get("config") or {}).get("platform") or {}).get("php")
        if plat:
            out.append({"kind": "pin", "value": plat, "evidence": "composer.json:config.platform.php"})
    elif language == "nodejs":
        pj = _json(os.path.join(root, "package.json")) or {}
        eng = (pj.get("engines") or {}).get("node")
        if eng:
            out.append({"kind": "range", "value": str(eng), "evidence": "package.json:engines.node"})
        for fn in (".nvmrc", ".node-version"):
            t = _read(os.path.join(root, fn))
            if t and V.parse(t.strip()):
                out.append({"kind": "pin", "value": t.strip().lstrip("vV"), "evidence": fn})
    elif language == "python":
        t = _read(os.path.join(root, ".python-version"))
        if t:
            first = t.strip().splitlines()[0].strip() if t.strip() else ""
            if V.parse(first):
                out.append({"kind": "pin", "value": first, "evidence": ".python-version"})
        t = _read(os.path.join(root, "pyproject.toml"))
        if t:
            m = re.search(r"""^\s*requires-python\s*=\s*["']([^"']+)["']""", t, re.M)
            if m:
                out.append({"kind": "range", "value": m.group(1), "evidence": "pyproject.toml:requires-python"})
        t = _read(os.path.join(root, "runtime.txt"))
        if t:
            m = re.search(r"python-(\d+(?:\.\d+)*)", t)
            if m:
                out.append({"kind": "pin", "value": m.group(1), "evidence": "runtime.txt"})
    for ver, ev in _docker_versions(root, language):
        out.append({"kind": "pin", "value": ver, "evidence": ev})
    return out


def project_uses(root, language, configs):
    """沒有任何設定檔時，用副檔名判斷專案是否使用該語言（決定要不要報告）。"""
    if configs:
        return True
    exts = {"php": (".php",), "nodejs": (".js", ".mjs", ".cjs"), "python": (".py",)}[language]
    for dp, dns, fns in os.walk(root):
        dns[:] = [d for d in dns if d not in SKIP_DIRS]
        if any(f.endswith(exts) for f in fns):
            return True
    return False


SKIP_DIRS = {".git", "node_modules", "vendor", ".venv", "venv", "__pycache__", ".tox", "dist", "build"}


# ══════════════════════════════════════════════════
#  執行環境
# ══════════════════════════════════════════════════
def probe_runtime(language, runner=None):
    """執行版本指令，回傳 (version, exe_path) 或 (None, None)。"""
    runner = runner or _run
    for cmd in RUNTIME_CMDS[language]:
        exe = shutil.which(cmd[0])
        if not exe:
            continue
        out = runner(cmd)
        if not out:
            continue
        if language == "php":
            m = re.search(r"PHP\s+(\d+\.\d+\.\d+)", out)
        elif language == "nodejs":
            m = re.search(r"v?(\d+\.\d+\.\d+)", out)
        else:
            m = re.search(r"Python\s+(\d+\.\d+\.\d+)", out)
        if m:
            return m.group(1), exe
    return None, None


def _run(cmd):
    try:
        p = subprocess.run(cmd, capture_output=True, timeout=20)
        return (p.stdout or b"").decode("utf-8", "ignore") + (p.stderr or b"").decode("utf-8", "ignore")
    except (OSError, subprocess.SubprocessError):
        return None


def detect_distro_package(exe, runner=None):
    """執行檔屬於發行版套件時回傳 'debian' / 'rpm'，否則 None（Windows 一律 None）。"""
    if not exe or sys.platform.startswith("win"):
        return None
    runner = runner or _run
    real = os.path.realpath(exe)
    if not real.startswith(("/usr/bin/", "/usr/sbin/", "/bin/")):
        return None
    if shutil.which("dpkg"):
        out = runner(["dpkg", "-S", real]) or ""
        if ":" in out and "no path found" not in out:
            return "debian"
    if shutil.which("rpm"):
        out = runner(["rpm", "-qf", real]) or ""
        if out and "not owned" not in out:
            return "rpm"
    return None


def read_distro_changelog(language, distro, runner=None):
    """讀取發行版套件 changelog 全文；讀不到回傳 None。"""
    if distro == "debian":
        texts = []
        for pat in DEB_CHANGELOGS[language]:
            for p in glob.glob(pat):
                try:
                    with gzip.open(p, "rt", encoding="utf-8", errors="ignore") as f:
                        texts.append(f.read())
                except OSError:
                    pass
        return "\n".join(texts) if texts else None
    if distro == "rpm":
        runner = runner or _run
        return runner(["rpm", "-q", "--changelog", RPM_PACKAGES[language]])
    return None


# ══════════════════════════════════════════════════
#  主函式
# ══════════════════════════════════════════════════
def detect(root, language, use_runtime=True, runner=None):
    """
    回傳偵測結果 dict；專案沒有用到該語言時回傳 None。
    {
      "language", "version", "constraint", "source": "runtime"|"config_only",
      "evidence": [...], "distro_package": "debian"|"rpm"|None, "basis": 說明
    }
    """
    configs = config_sources(root, language)
    if not project_uses(root, language, configs):
        return None

    rt_ver, exe = (probe_runtime(language, runner) if use_runtime else (None, None))
    constraint = next((c["value"] for c in configs if c["kind"] == "range"), None)
    evidence = []
    if rt_ver:
        evidence.append(RUNTIME_LABEL[language])
    evidence += [c["evidence"] for c in configs]

    if rt_ver:
        version, source, basis = rt_ver, "runtime", f"執行環境（{RUNTIME_LABEL[language]}）"
    else:
        source = "config_only"
        pins = [c for c in configs if c["kind"] == "pin" and V.parse(c["value"])]
        # 完整三段版本號的釘選優先；否則全部取最低
        full = [c for c in pins if len(V.parse(c["value"])) >= 3]
        if full:
            c = min(full, key=lambda c: V.pad(V.parse(c["value"]), 4))
            version, basis = V.fmt(V.parse(c["value"])), f"釘選版本（{c['evidence']}）"
        else:
            lows = []
            for c in configs:
                low = V.lowest_in_constraint(c["value"])
                if low:
                    lows.append((low, c))
            if not lows:
                version, basis = None, "設定檔中找不到版本"
            else:
                low, c = min(lows, key=lambda x: V.pad(V.parse(x[0]), 4))
                version = V.fmt(V.pad(V.parse(low), 3))
                basis = f"範圍最低版本（{c['evidence']}：{c['value']}）"

    distro = detect_distro_package(exe, runner) if rt_ver else None
    return {
        "language": language,
        "version": version,
        "constraint": constraint,
        "source": source,
        "evidence": evidence,
        "distro_package": distro,
        "basis": basis,
    }
