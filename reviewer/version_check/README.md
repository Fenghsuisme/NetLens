# 版本檢查（Version Check）

程式碼審查之前，先檢查「別人寫的那一層」：PHP / Node.js / Python 執行環境的版本。

```
偵測版本 → 比對本地快照（CVE、EOL、KEV）→ 列出候選升級版本（使用者選）
   → Semgrep 相容性規則選點（目前版本 < introduced_in ≤ 最遠的候選版本），算出各候選版本要處理幾處
   → 判斷每個命中位置的影響：
       ai     NetLens 呼叫 LLM（本地 vLLM / OpenVINO，或明確指定的雲端）
       agent  不呼叫 LLM，把資料交給使用者自己的 AI 助理（Claude Code skill 或 MCP 工具）判斷
       manual 不判斷，列出位置與官方連結
```

## 使用

```bash
cd reviewer
# 無 AI 模式（預設，不呼叫任何 LLM、不連網）
python -m version_check.cli <專案路徑> [--out result.json] [--no-runtime]
# 有 AI 模式（預設本地 vLLM / Qwen3-14B）
python -m version_check.cli <專案路徑> --mode ai --llm local_vllm
#   指向其他 OpenAI 相容的本地服務（例如 Ollama）
python -m version_check.cli <專案路徑> --mode ai --llm local_vllm \
    --llm-base-url http://localhost:11434/v1 --llm-model qwen3:4b-instruct
# 雲端（程式片段會送到外部服務，必須明確指定）
NETLENS_LLM_BASE_URL=... NETLENS_LLM_MODEL=... NETLENS_LLM_API_KEY=... \
python -m version_check.cli <專案路徑> --mode ai --llm cloud

# agent 模式：輸出給使用者 AI 助理判斷用的 JSON（不呼叫 LLM、不連網），命中位置多時分頁
python -m version_check.cli <專案路徑> --mode agent --no-runtime [--page 2] [--page-size 20]

# 指定升級目標（不指定時用預設建議）
python -m version_check.cli <專案路徑> --target steady|latest|minimal|8.3|8.3.37

# 接在程式碼審查前面（M3）：不加 --version-check 時 scan.py 行為完全不變
python scan.py <專案路徑> --version-check [--vc-mode manual|ai|agent] [--vc-target ...] [--vc-llm ...] [--vc-no-runtime]

# 更新資料庫快照（只有這一步會連網；斷網環境把產生的檔案複製過去即可）
python -m version_check.db_sync            # 選用 NVD_API_KEY 環境變數加快速度
```

其他選項：`--compat-range 8.1:8.4`
（手動指定相容性檢查區間，量誤報或 Demo 用，不影響燈號）、`--lang php,nodejs`、`--snippets`。

`--no-runtime`：`php -v` 等指令量到的是「執行掃描這台機器」的版本。掃描別台機器的專案、
或 Python 專案（掃描器本身就是 Python）時建議加上，只看專案設定檔。

## 交給使用者的 AI 助理（agent 模式）

規則選點、模型判斷，只是「模型」換成使用者自己的 AI 助理：NetLens 在使用者電腦上做偵測、比對、
Semgrep 選點，每個命中位置附上官方變更說明、官方連結、所在函式與判斷指示（`instructions_for_agent`）；
助理讀 JSON 後判斷 breaks / warning / none、向使用者說明，並請使用者選升級目標。
指示中明定：不可自行升級或修改程式碼，使用者同意後才協助修改。

- **Claude Code skill**：`python -m version_check.install_skill` 安裝到 `~/.claude/skills/netlens-version-check`
  （`--dest` 可改裝到專案的 `.claude/skills`）。原始檔在 `version_check/skill/`。
- **MCP 工具**：`core/mcp_api.py` 的 `check_runtime_versions(project_path, target, page, page_size)`，
  回傳同一份 JSON。`project_path` 是 MCP 伺服器那台機器上的路徑。

判斷品質取決於使用者用的模型，所以海報上的一致率仍以自己控制的模型（ai 模式）量測。

## 判斷規則

| 等級 | 條件 |
|---|---|
| 🔴 立即更新 | 有 KEV 收錄的 CVE，或 CVSS ≥ 9.0，或版本線已停止維護 |
| 🟡 建議更新 | 有其他 CVE |
| 🟢 正常 | 版本線仍受支援，且沒有已知 CVE |

- 候選版本（列出來讓使用者選，每個都附「要處理幾處、需人工確認幾項、升級後仍受影響的 CVE」）：
  - **最小變動**：同版本線最新修補版（已停止維護則無）。
  - **穩健**：剩餘官方支援 ≥ 12 個月的版本線中最接近目前版本的一條。
  - **最新長期**：官方支援到期日最晚的版本線。
  - 有 LTS 標記的語言（Node.js）只考慮 LTS 版本線；盡量避開最新修補版仍有 KEV / CVSS ≥ 9.0 漏洞的版本線。
  - 預設建議：紅燈、黃燈 → 穩健；綠燈 → 最小變動。`--target` 可改成其他選項或任一版本。
- 變更資料只整理到 `changes/<lang>.json` 的 `covered_through`（PHP 8.6、Node.js 26、Python 3.15）；
  候選版本超過時報告會提醒「之後版本的變更需人工對照官方遷移指南」。
- 發行版套件（Debian/Ubuntu dpkg、RHEL rpm）：到套件 changelog 找 CVE 編號，找到的標「已由發行版修補」，
  不列入燈號；讀不到 changelog 時照版本號判斷並在報告註明。
- CVE 編號、修補版本一律從快照讀取，程式中沒有寫死。

## 檔案

| 路徑 | 內容 |
|---|---|
| `version_check/` | detect、db_sync、db、assess、compat、advisor、llm_backends、agent、report、cli、install_skill |
| `version_check/skill/` | Claude Code skill 原始檔（agent 模式） |
| `data/version_db/snapshot_YYYYMMDD.json` | endoflife.date + NVD + CISA KEV 快照 |
| `data/version_db/changes/<lang>.json` | 版本變更項目（人工依官方文件整理，每項附官方連結） |
| `rules/compat/<lang>/` | 每個可偵測的變更項目一條 Semgrep 規則，`metadata.change_id` 對應變更項目 |
| `tests/compat/` | 每條規則的正例 / 反例；`python tests/compat/run_rule_tests.py` |
| `tests/version_check/` | 單元測試；`python -m unittest discover -s tests/version_check` |
| `tests/fixtures/version_check/` | 驗收測試專案與 `EXPECTED.md`；`python tests/fixtures/version_check/evaluate.py` |

## 注意（Semgrep 地雷）

- Semgrep 預設的 `.semgrepignore` 會**靜默略過 `tests/`、`test/` 目錄**（掃目錄時 0 個檔案、沒有錯誤）。
  compat.py 一律加 `--x-ignore-semgrepignore-files`，要排除的目錄用 `--exclude` 指定。
- 一份規則 YAML 語法錯誤會讓**整批**規則失效；compat.py 會把 Semgrep errors 列在報告上，
  新增規則後一定要跑 `run_rule_tests.py`。
- 未登入的 Semgrep 不在 JSON 輸出 metavars，postfilter 需從命中行自行取值。
