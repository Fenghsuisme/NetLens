"""
pr_watch.py — 不經 GitHub Actions 的 PR 審查（E9 替代方案）：每 N 秒查詢 repo 的 open PR，
head commit 沒審過就 fetch → pr_review.py → 張貼 comment。已審過的 (PR, commit) 記在 state 檔，不重複留言。

用法（在 reviewer/ 下）：
  python scripts/ov/b70/pr_watch.py --repo Fenghsuisme/netlens-pr-demo --workdir ~/work/pr-watch [--interval 15] [--once]
"""
import argparse
import json
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))


def sh(*args, cwd=None):
    return subprocess.run(args, cwd=cwd, capture_output=True, text=True, check=True).stdout


def log(msg):
    print(f"\033[90m{time.strftime('%H:%M:%S')}\033[0m {msg}", flush=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", required=True, help="owner/name")
    ap.add_argument("--workdir", default=os.path.expanduser("~/work/pr-watch"))
    ap.add_argument("--interval", type=int, default=15)
    ap.add_argument("--once", action="store_true")
    a = ap.parse_args()
    clone = os.path.join(a.workdir, a.repo.replace("/", "__"))
    state_p = os.path.join(a.workdir, "reviewed.json")
    os.makedirs(a.workdir, exist_ok=True)
    if not os.path.isdir(clone):
        sh("gh", "repo", "clone", a.repo, clone, "--", "-q")
    state = json.load(open(state_p)) if os.path.exists(state_p) else {}
    log(f"watching {a.repo} for pull requests (every {a.interval} s) …")
    while True:
        try:
            prs = json.loads(sh("gh", "pr", "list", "--repo", a.repo, "--state", "open",
                                "--json", "number,headRefName,headRefOid,baseRefName,title"))
        except subprocess.CalledProcessError as e:
            log(f"gh pr list failed: {e.stderr.strip()[:120]}")
            prs = []
        for pr in prs:
            key = f"{pr['number']}@{pr['headRefOid']}"
            if key in state:
                continue
            log(f"PR #{pr['number']} “{pr['title']}” ({pr['headRefName']} @ {pr['headRefOid'][:7]}) → NetLens review on B70 …")
            try:
                # 同 repo 的 PR 直接抓分支；refs/pull/N/head 在 PR 剛建立時可能還不存在
                sh("git", "fetch", "-q", "origin", f"+refs/heads/{pr['headRefName']}:refs/remotes/pr/{pr['number']}",
                   pr["baseRefName"], cwd=clone)
            except subprocess.CalledProcessError:
                try:
                    sh("git", "fetch", "-q", "origin", f"+refs/pull/{pr['number']}/head:refs/remotes/pr/{pr['number']}",
                       pr["baseRefName"], cwd=clone)
                except subprocess.CalledProcessError as e:
                    log(f"fetch failed, retry next round: {e.stderr.strip()[:120]}")
                    continue
            t = time.perf_counter()
            r = subprocess.run(["bash", os.path.join(HERE, "retry.sh"), "3", sys.executable, os.path.join(HERE, "pr_review.py"),
                                "--repo", clone, "--base", f"origin/{pr['baseRefName']}", "--head", f"pr/{pr['number']}",
                                "--pr", str(pr["number"]), "--post"], cwd=clone, capture_output=True, text=True)
            el = time.perf_counter() - t
            if r.returncode == 0:
                log(f"\033[92m✔ commented on PR #{pr['number']} in {el:.1f} s\033[0m  https://github.com/{a.repo}/pull/{pr['number']}")
                state[key] = {"at": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "seconds": round(el, 1)}
                json.dump(state, open(state_p, "w"), indent=1)
            else:
                log(f"\033[91m✘ review failed (rc={r.returncode})\033[0m {r.stderr[-300:]}")
        if a.once:
            break
        time.sleep(a.interval)


if __name__ == "__main__":
    main()
