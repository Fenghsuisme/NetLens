# -*- coding: utf-8 -*-
"""
db.py — 讀取本地快照與版本變更項目（只讀檔案，絕不連網）

斷網環境：把 db_sync.py 產生的 snapshot_YYYYMMDD.json 複製進 data/version_db/ 即可。
"""
import glob
import json
import os

from . import CHANGES_DIR, DATA_DIR


class SnapshotNotFound(RuntimeError):
    pass


def latest_snapshot_path(data_dir=DATA_DIR):
    files = sorted(glob.glob(os.path.join(data_dir, "snapshot_*.json")))
    if not files:
        raise SnapshotNotFound(
            f"找不到版本資料庫快照（{data_dir}/snapshot_*.json）。\n"
            f"　請在能上網的電腦執行：python -m version_check.db_sync，再把快照複製過來。")
    return files[-1]


class VersionDB:
    def __init__(self, path=None, changes_dir=CHANGES_DIR):
        self.path = path or latest_snapshot_path()
        with open(self.path, encoding="utf-8") as f:
            self.snap = json.load(f)
        self.changes_dir = changes_dir
        self._changes = {}
        self._covered = {}

    @property
    def generated_at(self):
        return self.snap.get("generated_at", "")

    @property
    def date(self):
        return self.generated_at[:10]

    def product(self, language):
        return self.snap.get("products", {}).get(language)

    def cycles(self, language):
        p = self.product(language)
        return p["cycles"] if p else []

    def cycle(self, language, name):
        return next((c for c in self.cycles(language) if c["cycle"] == name), None)

    def cves(self, language):
        p = self.product(language)
        return p["cves"] if p else []

    def changes(self, language):
        if language not in self._changes:
            path = os.path.join(self.changes_dir, f"{language}.json")
            if os.path.exists(path):
                with open(path, encoding="utf-8") as f:
                    data = json.load(f)
                self._changes[language] = data["changes"] if isinstance(data, dict) else data
                self._covered[language] = data.get("covered_through") if isinstance(data, dict) else None
            else:
                self._changes[language] = []
        return self._changes[language]

    def covered_through(self, language):
        """變更項目整理到哪一條版本線（之後的版本變更尚未整理，需人工對照官方文件）。"""
        self.changes(language)
        return self._covered.get(language)
