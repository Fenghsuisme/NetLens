# NetLens 審查服務（決賽版，Intel Arc Pro B70）

一支常駐服務，地端和雲端用同一份程式。一個專案進來，三條線同時跑：

| 線 | 做什麼 | 跑在哪 |
|---|---|---|
| ① 環境 | 執行環境版本（Node.js / PHP / Python）：EOL、已知 CVE、CISA KEV、升級建議 | CPU |
| ② 程式碼 | Semgrep 找出可疑函式 → CodeBERT INT8 判斷真漏洞或可能誤報 | Semgrep 在 CPU，CodeBERT 在 `--codebert-device` |
| ③ 套件 | 惡意套件、仿冒名稱、曾被植入的版本、已知漏洞套件 | CPU |
| 修補 | 程式碼確認的問題交給 Qwen2.5-Coder（INT4）產生修補建議 | `--llm-device` |

服務內建一個網頁主控台（英文）：選資料夾就能掃描，看三條線的進度、確認的問題、修補前後對照、套件與環境結果；Operations 頁顯示同時處理數、排隊、各裝置負載與資源配置。

## 需要的東西

- Python 3.10+，Linux 或 WSL（Semgrep 不支援原生 Windows）
- `pip install -r requirements.txt`，再加 `pip install openvino-genai psutil`
- **CodeBERT INT8 模型**：`reviewer/models/codebert_ov_int8/openvino_model.xml`（及 `.bin`）。
  由 `scripts/ov/ov_export.py` 從訓練好的權重匯出；**權重未隨 repo 公開**，需要時請向團隊索取。
- **修補模型**（OpenVINO 格式，可直接從 Hugging Face 下載）：
  ```bash
  hf download OpenVINO/Qwen2.5-Coder-7B-Instruct-int4-ov --local-dir ~/models/ov/qwen2.5-coder-7b-int4-ov
  # 只有 CPU 的筆電可改用 3B：OpenVINO/Qwen2.5-Coder-3B-Instruct-int4-ov
  ```
- 漏洞與惡意套件資料庫已附在 `reviewer/data/`（2026-12 快照，來源：OSV.dev、OpenSSF malicious-packages、CISA KEV、endoflife.date）。

## 啟動

在 `reviewer/` 下執行：

```bash
# 雙卡 B70：CodeBERT 在卡 0，7B 修補在卡 1
python scripts/ov/b70/netlens_server.py --codebert-device GPU.0 --llm-device GPU.1

# 單卡 B70
python scripts/ov/b70/netlens_server.py --codebert-device GPU.0 --llm-device GPU.0

# 雙卡都跑修補（每個漏洞都修的企業機設定）
python scripts/ov/b70/netlens_server.py --codebert-device GPU.0 --llm-device GPU.0,GPU.1 --fix-per-job 12

# 只有 CPU（例如筆電）
python scripts/ov/b70/netlens_server.py --codebert-device CPU --llm-device CPU \
  --llm ~/models/ov/qwen2.5-coder-3b-int4-ov --kv-gb 2 --cpu-workers 6 --max-jobs 4 --llm-max-inflight 4
```

看到 `NetLens 服務就緒` 後，用瀏覽器開 **http://127.0.0.1:8787/** 就是主控台。
可用 `NETLENS_HW_LABEL="..."` 設定主控台右上角顯示的硬體名稱。

### 雲端模式

```bash
NETLENS_TOKEN=<長隨機字串> python scripts/ov/b70/netlens_server.py --host 0.0.0.0
```

對外開放時沒有設定 token 會拒絕啟動；沒帶 token 的請求回 HTTP 401。主控台會要求輸入 token。

## 用戶端（命令列）

只需要 Python 標準函式庫，不用 GPU 或模型：

```bash
python scripts/ov/b70/netlens_client.py path/to/project --fix 3
NETLENS_TOKEN=... python scripts/ov/b70/netlens_client.py path/to/project --server https://<服務位址>
```

## API

| 方法 | 路徑 | 說明 |
|---|---|---|
| POST | `/api/scan?fix=N&name=...` | body 是專案的 tar（或 tar.gz），回傳 `{"job": id}` |
| GET | `/api/jobs/<id>` | 該工作的進度與完整報告 |
| GET | `/api/jobs` | 最近的工作清單 |
| GET | `/api/status` | 服務狀態：處理中、排隊、資源配置、各裝置負載 |

## 其他工具

| 檔案 | 用途 |
|---|---|
| `netlens.py` | 單機命令列版程式碼審查：Semgrep → CodeBERT → LLM 複查，三段在不同硬體上流水線同時跑（不需要常駐服務） |
| `scan_repo.py` | 整個 repo 的程式碼檢查（Semgrep 多行程 + CodeBERT 多卡） |
| `repo_triage.py`、`triage_findings.py`、`llm_triage.py` | 大型 repo 的 LLM 二次判讀 |
| `fix_loop.py` | 修補閉環：產生修補 → 語法檢查 → NetLens 重新掃描 |
| `pr_review.py`、`pr_watch.py`、`ci/netlens.yml` | PR 自動審查：只審 PR 新增的程式碼，在 PR 下留言（確認的問題 + 修補 diff + 重掃結果）。`ci/netlens.yml` 是 GitHub Actions self-hosted runner 的範例 |
| `netlens_loadtest.py`、`cost_bench.py` | 多人同時使用的壓力測試與容量量測 |
| `e2_multicard.py`、`e4_concurrency.py`、`e6_hetero.py` | 多卡、併發、異質（CodeBERT + LLM 同時）效能測試 |
| `retry.sh` | 遇到 GPU 驅動偶發錯誤時自動重跑 |

`e4_concurrency.py`、`e6_hetero.py`、`fix_loop.py` 的預設題庫取自我們的內部測試集，未公開；請用 `--findings` 指定自己的題目檔（格式同 `scripts/ov/llm_demo/findings.json`）。
