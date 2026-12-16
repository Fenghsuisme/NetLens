# -*- coding: utf-8 -*-
"""
把 netlens-version-check skill 安裝到 Claude Code（預設 ~/.claude/skills/netlens-version-check）

  cd reviewer
  python -m version_check.install_skill            # 安裝到 ~/.claude/skills
  python -m version_check.install_skill --dest <資料夾>   # 安裝到其他位置（例如專案的 .claude/skills）

SKILL.md 中的 {{PYTHON}}、{{REVIEWER}} 會換成目前的 Python 執行檔與 reviewer 資料夾。
"""
import argparse
import os
import sys

from . import REVIEWER_DIR

SRC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "skill", "netlens-version-check", "SKILL.md")


def install(dest_root, python=sys.executable):
    with open(SRC, encoding="utf-8") as f:
        text = f.read()
    text = text.replace("{{PYTHON}}", python).replace("{{REVIEWER}}", REVIEWER_DIR)
    dest = os.path.join(dest_root, "netlens-version-check")
    os.makedirs(dest, exist_ok=True)
    out = os.path.join(dest, "SKILL.md")
    with open(out, "w", encoding="utf-8") as f:
        f.write(text)
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description="安裝 netlens-version-check skill")
    ap.add_argument("--dest", default=os.path.join(os.path.expanduser("~"), ".claude", "skills"),
                    help="skills 資料夾（預設 ~/.claude/skills）")
    a = ap.parse_args(argv)
    print(f"已安裝：{install(a.dest)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
