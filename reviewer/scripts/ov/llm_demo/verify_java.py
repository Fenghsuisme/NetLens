# -*- coding: utf-8 -*-
"""
verify_java.py — 以 javac 實際編譯 LLM 產生的 Java 修補

LLM 對 Java 的修補常出現不存在的 API（例如 ObjectInputFilter 的方法簽名寫錯），
看起來合理但編譯不過。本工具對 ov_llm_explain.py / vllm_explain.py 的輸出 JSON 中
每一筆 .java finding：
  1. 編譯原始碼（對照組）：確認 java_stubs/ 補齊了片段外的類別；失敗代表 stub 不足
  2. 編譯 ### Fixed code 區塊：失敗代表修補本身有誤
兩者都與 java_stubs/*.java 一起編譯。片段用到新的外部類別時，在 java_stubs/ 補 stub。

用法：
  python verify_java.py llm_outputs_vllm.json [--findings findings.json] [--stubs java_stubs]
結束碼：所有修補都編譯成功為 0，否則 1。需要 JDK（javac）。
"""
import argparse
import glob
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from llm_prompt import fixed_code

HERE = os.path.dirname(os.path.abspath(__file__))


def compile_java(code, stubs):
    """回傳 (ok, javac 訊息)。檔名取 public class 名稱。"""
    m = re.search(r"public\s+(?:final\s+|abstract\s+)*(?:class|interface|enum|record)\s+(\w+)", code)
    name = m.group(1) if m else "Snippet"
    d = tempfile.mkdtemp(prefix="verify_java_")
    try:
        src = os.path.join(d, name + ".java")
        open(src, "w", encoding="utf-8").write(code)
        files = [src] + [s for s in stubs if os.path.basename(s) != name + ".java"]
        r = subprocess.run(["javac", "-Xlint:none", "-d", os.path.join(d, "out")] + files,
                           capture_output=True, text=True)
        return r.returncode == 0, (r.stdout + r.stderr).replace(d + os.sep, "").strip()
    finally:
        shutil.rmtree(d, ignore_errors=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("outputs", help="ov_llm_explain.py / vllm_explain.py 的輸出 JSON")
    ap.add_argument("--findings", default=os.path.join(HERE, "findings.json"))
    ap.add_argument("--stubs", default=os.path.join(HERE, "java_stubs"))
    a = ap.parse_args()
    if not shutil.which("javac"):
        sys.exit("找不到 javac：sudo apt install -y openjdk-21-jdk-headless")

    stubs = sorted(glob.glob(os.path.join(a.stubs, "*.java")))
    findings = {f["id"]: f for f in json.load(open(a.findings, encoding="utf-8"))}
    results = json.load(open(a.outputs, encoding="utf-8"))["results"]
    checked = failed = 0
    for r in results:
        f = findings.get(r["id"])
        if not f or not f["file"].endswith(".java"):
            continue
        checked += 1
        ok_orig, msg_orig = compile_java(f["code"], stubs)
        code = fixed_code(r["output"])
        if not ok_orig:
            print(f"⚠️  {r['id']} 原始碼本身編譯失敗（java_stubs/ 不足），無法判定修補：\n{msg_orig}\n")
            failed += 1
            continue
        if code is None:
            print(f"❌ {r['id']} 輸出中找不到 ### Fixed code 區塊\n")
            failed += 1
            continue
        ok, msg = compile_java(code, stubs)
        if ok:
            print(f"✅ {r['id']} {r['category']}：修補編譯成功\n")
        else:
            failed += 1
            print(f"❌ {r['id']} {r['category']}：修補編譯失敗\n{msg}\n")
    print(f"Java 修補：{checked - failed}/{checked} 編譯成功")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
