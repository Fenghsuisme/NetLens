# 套件 / 供應鏈檢查（Supply Chain）

程式碼審查之外，檢查「專案裝了什麼套件」：讀相依清單與 lock 檔（含間接相依），比對離線的已知惡意套件快照，
再對直接相依做仿冒名稱（typosquatting）檢查，並比對已知漏洞（CVE / GHSA）快照列出要升級的套件。全部離線、不執行任何套件管理器。

```
相依清單 / lock 檔 → (生態系, 名稱, 版本) → 惡意套件快照（OSV.dev MAL-*，含版本範圍）→ 仿冒規則（熱門清單）→ 報告
```

## 使用

```bash
cd reviewer
python -m supply_chain.cli <專案路徑> [--json out.json] [--lang en]   # 有已知惡意套件時 exit code 1
python scan.py <專案路徑> --supply-chain                            # 接在程式碼審查前面（不加時行為不變）
python -m supply_chain.db sync                                       # 更新惡意套件快照（連網）
python -m supply_chain.vulns sync                                    # 更新已知漏洞快照（連網）；離線：build --from-dir <OSV zip 資料夾>
python -m supply_chain.cli <專案路徑> --no-vulns                     # 不做已知漏洞檢查
python -m unittest discover -s tests/supply_chain                    # 單元測試
```

## 判斷

| 標示 | 條件 |
|---|---|
| 🔴 已知惡意 | 名稱在快照中，且所有版本都惡意，或 lock 檔鎖定的版本落在惡意版本 / 範圍內 |
| 🟠 未鎖定版本 | 只有部分版本惡意，但專案沒有 lock 檔（不知道實際會裝哪一版）→ 請確認 |
| 🟡 疑似仿冒 | 直接相依、不在熱門清單，與熱門套件只差 1 個字（插入 / 刪除 / 替換 / 相鄰對調）。排除 scoped 對非 scoped、熱門組織自己的 scope、連字號複合名只差一整段 |
| 🔵 已知漏洞 | lock 檔 / 清單鎖定的版本落在 OSV 公告（GHSA / PYSEC / DRUPAL）的受影響範圍；依嚴重度排序，附「能修掉全部已知漏洞的最小版本」。已判定惡意的版本不重複列；同一 CVE 的多筆公告合併。不影響 exit code |
| ⚪ 曾有惡意版本 | 名稱在快照中，但鎖定的版本不在惡意範圍（例：帳號曾被盜的合法套件）→ 只計數 |

npm 別名（`"x": "npm:@real/pkg@^1"`）以實際安裝的套件判斷。

## 支援的檔案

Python：requirements*.txt、pyproject.toml（PEP 621 / Poetry / dependency-groups）、poetry.lock、uv.lock、Pipfile.lock
npm：package.json、package-lock.json（v1–v3）、npm-shrinkwrap.json、yarn.lock（v1 / berry）、pnpm-lock.yaml
PHP：composer.json、composer.lock
Java：pom.xml（解析 `${屬性}`、`${project.version}`）、build.gradle / build.gradle.kts（字串座標、group/name/version 寫法、`$變數`）、
gradle.lockfile、gradle/libs.versions.toml（version catalog）。動態版本（`1.+`、`[1,2)`）與 BOM 管理的版本視為「未鎖定」。
（快照目前只有少數 Maven / Packagist 紀錄：OSV 的 MAL-* 以 npm / PyPI 為主）

**實驗中（預設關閉）**：Go（go.mod）、Rust（Cargo.lock / Cargo.toml）、Ruby（Gemfile.lock / Gemfile），加 `--experimental-ecosystems` 才讀。
程式碼審查只支援上面 4 種語言，對外只宣稱這 4 種（12/3 決定）。實測：與 OSV API 比對 5 專案 769 個套件版本 25/25 一致
（`docs/ov_results/b70/supply_chain/osv_api_crosscheck_go_rust_ruby.json`）。

## 資料

| 檔案 | 內容 |
|---|---|
| `data/malicious_db/malicious_YYYYMMDD.json.gz` | OSV.dev 的 MAL-* 紀錄（內容來自 OpenSSF malicious-packages），2.4 MB，約 23.7 萬個套件 |
| `data/malicious_db/malicious_before_20260901.json.gz` | 只含 2026-09-01 前公開的紀錄（評估「快照過期」用） |
| `data/vuln_db/vulns_YYYYMMDD.json.gz` | OSV.dev 非 MAL 公告（GHSA / PYSEC / DRUPAL），1.7 MB：PyPI 1,726、npm 3,771、Packagist 1,091、Maven 3,300 個套件 |
| `data/malicious_db/popular_packages.json` | 熱門清單：top-pypi-packages 15,000 + npm-high-impact 15,916 |

## 已知限制（實測，見 `docs/ov_results/b70/NOTES.md`）

- 新出現的惡意套件多半不是模仿熱門名稱：快照停在 9/1 時，之後公開的惡意套件仿冒規則只抓到 PyPI 4.9%、npm 0.6%。
  **快照必須定期同步**（建議每日；斷網環境複製 .json.gz）。
- 14 個真實專案（18,956 個套件版本）：已知惡意 0、未鎖定提醒 1、仿冒誤報 3（ldapts、@npm/types、objectpath）。
- 已知漏洞：與 OSV.dev 線上 API 交叉比對 3 個真實專案（npm / Maven / Composer，共 3,904 個套件版本），186/186 一致、0 漏報（`docs/ov_results/b70/supply_chain/osv_api_crosscheck.json`）。
  只判斷版本已知的套件（版本範圍 / BOM 管理的版本不判斷）；不分析「有漏洞的函式是否真的被呼叫」（reachability）。
- 版本比較支援 SemVer / PEP 440 常見格式（dev < alpha < beta < rc < 正式版 < post，預發行編號比大小，+build 忽略）；不認得的標記排在同號正式版之前。
