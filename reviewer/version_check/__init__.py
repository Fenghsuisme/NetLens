# -*- coding: utf-8 -*-
"""
version_check — 執行環境版本檢查（PHP / Node.js / Python）

流程：偵測版本 → 比對本地快照（CVE、EOL）→ 決定建議版本
      → Semgrep 相容性規則選點 →（有 AI 模式）LLM 判斷影響 → 報告

設計原則與程式碼審查相同：「規則選點、模型判斷」。
掃描時絕不連網；只有 db_sync.py 與 --llm cloud 會連網。
"""
import os
import sys

PKG_DIR = os.path.dirname(os.path.abspath(__file__))
REVIEWER_DIR = os.path.dirname(PKG_DIR)
DATA_DIR = os.path.join(REVIEWER_DIR, "data", "version_db")
CHANGES_DIR = os.path.join(DATA_DIR, "changes")
COMPAT_RULES_DIR = os.path.join(REVIEWER_DIR, "rules", "compat")

# 讓 `python -m reviewer.version_check.cli`（從 repo 根目錄）也能 import transport_layer
if REVIEWER_DIR not in sys.path:
    sys.path.insert(0, REVIEWER_DIR)

LANGUAGES = ("php", "nodejs", "python")
