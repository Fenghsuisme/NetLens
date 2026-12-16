# 🔍 NetLens Reviewer — Three-Layer On-Prem AI Security on Intel Arc Pro B70

> 企業內部執行的 AI 資安檢查服務：一個專案送進來，同時檢查**執行環境、程式碼、相依套件**三層風險，確認的漏洞直接修好、再掃一次確認。**原始碼完全不離開公司。**
> ASUS UGen AI League 2026｜Workplace AI × Battlefield Thunderstorm（Intel Arc Pro B70）

🎬 **決賽 Demo 影片（2:27，全程錄自華碩 SDV、2× Arc Pro B70）**：https://youtu.be/fwD4SzSrrr4
🎬 初賽 Demo 影片：https://youtu.be/BQLh9FSQCBY

---

## 從初賽到決賽

| | 初賽（Stage 1） | 決賽（Stage 2） |
|---|---|---|
| 形式 | 筆電上的掃描工具 | 多人共用的服務（地端或雲端） |
| 檢查範圍 | 程式碼 1 層 | **執行環境、程式碼、相依套件 3 層** |
| 硬體 | Core 5 210H 筆電 | **2× Intel Arc Pro B70 32 GB**（華碩 SDV） |
| 每個函式判斷 | 預估 3–5 ms | **實測 1.78 ms** |
| AI 修補 | 3B 概念驗證，每個約 15 秒 | **7B 模型，3 個修補 2.35 秒**，修完再掃一次確認 |
| 使用人數 | 1 人；預估一台服務約 50 人 | **實測一台入門機約 184 人，壓測 0 錯誤** |
| 接入方式 | 命令列 | 命令列、GitHub Actions PR 留言、AI 助手（skill／MCP） |

## 運作方式

![NetLens Stage 2 架構](reviewer/docs/stage2_architecture.png)

1. **① 執行環境**：比對語言版本與 CVE、CISA KEV（已被實際利用的漏洞）、停止支援日期，列出可升級的版本和升級要改的地方。
2. **② 程式碼**：Semgrep 規則在 CPU 上找出可疑函式，CodeBERT（INT8，跑在 B70 的 XMX 上）判斷是真漏洞還是誤報。
3. **③ 相依套件**：比對 lock 檔與已知漏洞、惡意套件和仿冒套件名稱。
4. **修補**：確認的漏洞交給 B70 上的 Qwen2.5-Coder-7B（INT4）產生修補；**修補完成後重新掃描**，確認真的修好。
5. **報告**：命令列輸出，或直接留言在 GitHub PR 上。
6. **微調**：審查員確認或排除的每一個告警，都能變成訓練資料；企業可以用自己的程式碼在內部重新微調 CodeBERT，訓練資料不出公司。

LLM 只修補 NetLens 自己找出的問題，不會單獨決定什麼是漏洞。

## 在 2× Arc Pro B70 上的實測

測試平台：Ubuntu · Xeon 6787P · 2× Intel Arc Pro B70 32 GB · OpenVINO 2026.4.1（華碩 SDV 虛擬機）

### 速度與容量

| 項目 | 結果 |
|---|---|
| CodeBERT INT8，每個函式 | **1.78 ms** |
| CodeBERT 吞吐 | 一張卡每秒 662 個函式；兩張卡 1,326 個（2.00×） |
| AI 修補（7B） | 3 個修補 **2.35 秒**，比只用 CPU 快 6.9 倍 |
| 入門機（1× B70 + 16 核），每人修 3 個 | 所有人同一秒送出時，同時服務 **18.4 人** → 約 **184 位開發者**（尖峰 10% 同時使用） |
| 企業機（2× B70 + 32 核），每個漏洞都修 | 同時 **14.5 人** → 約 **145 位開發者** |
| 40 人同一秒送出 | 40 份報告，44 秒完成，**0 錯誤** |
| GitHub Actions | 送出 PR 後 26 秒，留言附上發現的問題和修補 |

### 偵測品質

| 項目 | 結果 |
|---|---|
| 10 個熱門開源專案（GitHub 1 萬～6 萬多顆星，258 萬行） | 規則告警 4,805 個，**每 5 個有 4 個被判為可能的誤報、先擋下**，開發者需要看的約 1,014 個 |
| 端到端偵測率（1,497 個已知答案的案例，10 類漏洞） | **78.8%** |
| INT8 vs FP32 | 準確率差距在 0.2 個百分點內 |
| 套件檢查 vs OSV.dev | 186 個有漏洞的版本**全部抓到**；14 個真實專案、18,956 個套件版本，0 個惡意套件誤報 |

> 被擋下的告警是模型判斷的「可能的誤報」，真實專案沒有標準答案，尚未經人工逐一確認。

### 在 B70 上找到並修好的三個瓶頸

| 瓶頸 | 原因 | 修正 | 結果 |
|---|---|---|---|
| CPU | Python 多執行緒互相排隊 | 改成多行程（process pool） | 80 人同時使用，等待時間 159 秒 → 66 秒 |
| GPU | 一張卡同時跑太多修補會輸出亂碼（100 個同時請求有 63% 亂碼） | 每張卡最多同時 24 個，加自動重試 | 0 錯誤 |
| 雙卡 | 兩條推論管線在同一個行程裡互相等待 | 一張卡一個行程 | 每秒 1,076 → 2,205 個 token（2.0×） |

## 方案與成本

| 方案 | 售價（USD） | 可服務 |
|---|---|---|
| 入門機：1× B70 + 16 核，預裝 NetLens | 約 4,300 | 約 184 位開發者 |
| 企業機：2× B70 + 32 核，預裝 NetLens | 約 10,500 | 約 145 位開發者，每個漏洞都修 |
| 雲端：我們的 B70 伺服器 | 每人每月 20 | 不用買硬體 |

- 地端機器另收每人每月 USD 12 的軟體訂閱（規則、漏洞資料、模型更新）。
- 機器售價為 2026 年 12 月 9–10 日查到的**美國零件零售價**合計。B70 目前市價約為官方建議價（USD 949）的兩倍；回到建議價時，入門機約 3,400、企業機約 8,600。
- 以 50 人團隊算三年：現有雲端工具約 USD 64,800（每人每月 36）；NetLens 入門機 25,900（**省 60%**）、企業機 32,100（省 50%）、雲端 36,000（省 44%）。

## 還沒解決的地方

| 限制 | 下一步 |
|---|---|
| 在 OWASP Benchmark 上，只用 Semgrep 的分數比 NetLens 高（Youden 0.41 vs 0.29）。這份測試把答案藏在分支條件裡，而模型一次只讀一個函式 | 跨函式的資料流分析 |
| 被擋下的告警尚未經人工確認 | 試點團隊標記，並拿來微調模型 |
| 每人修 12 個時，約 8% 的修補輸出會被截斷 | 只輸出差異（diff） |
| 輕量修補時，瓶頸在 CPU | 快取結果、合併 Semgrep 呼叫 |

---

## 初賽成果（Stage 1，筆電）

<details>
<summary>展開初賽的數據</summary>

### 偵測品質（10 個開源專案、64 萬行程式碼）

![誤報密度下降](reviewer/docs/chart_fp_density.png)

| 指標 | 結果 |
|---|---|
| 誤報密度 | 3.6 → 0.56 alerts/KLOC（−84%；其中模型過濾 −71%） |
| 端到端召回 | 75.3%（Semgrep 選點天花板 88.7%） |
| 降噪誤殺率 | 8.9% |

![逐類別召回提升](reviewer/docs/chart_recall.png)

### 在 Intel 筆電上的部署（OpenVINO）

| 項目 | 結果 |
|---|---|
| INT8 量化後模型大小 | 476 MB → 121 MB（3.9× 小） |
| 量化後準確率（2,742 筆測試函式） | macro-F1 0.7159 → 0.7160 |
| 端到端判定一致率（PyTorch vs OpenVINO INT8） | 99.3%（274 個 finding 中 272 個相同） |
| Intel CPU 吞吐 | PyTorch 3.0 → OpenVINO INT8 11.8 函式/秒（3.9×） |
| 本地 LLM（Qwen2.5-Coder-3B INT4 @ Intel 內顯） | 每個漏洞約 12–20 秒 |

完整方法見 [reviewer/docs/hardware_openvino_report.md](reviewer/docs/hardware_openvino_report.md)。

</details>

## 快速開始：決賽的 NetLens 服務與網頁主控台

三條線（環境、程式碼、套件）＋修補的常駐服務，內建網頁主控台：選一個專案資料夾就能掃描，看即時進度、確認的問題、修補前後對照，以及多人同時使用時的資源配置。

```bash
cd reviewer
python scripts/ov/b70/netlens_server.py --codebert-device GPU.0 --llm-device GPU.1   # 雙卡 B70
# 瀏覽器開 http://127.0.0.1:8787/
```

單卡、只有 CPU、雲端模式（token）、命令列用戶端、PR 自動審查與壓力測試，見 [reviewer/scripts/ov/b70/README.md](reviewer/scripts/ov/b70/README.md)。

> CodeBERT 權重未隨 repo 公開（需要時請向團隊索取）；修補模型可直接從 Hugging Face 下載 OpenVINO 版 Qwen2.5-Coder。

## 快速開始（只跑程式碼檢查）

```bash
pip install -r requirements.txt
cd reviewer

python scan.py path/to/project/                     # PyTorch（預設）
python scan.py path/to/project/ --json --out r.json # 輸出 JSON
python scan.py path/to/project/ --no-model          # 只跑 Semgrep 規則
```

需要已訓練的 CodeBERT 權重 `reviewer/models/codebert_v7v8_safe/`（未隨 repo 公開）。

**在 Intel CPU / GPU 上用 OpenVINO 執行：**

```bash
python scripts/ov/ov_export.py                                     # 匯出 OpenVINO IR + INT8 量化
python scan.py path/to/project/ --backend openvino                 # Intel CPU
python scan.py path/to/project/ --backend openvino --ov-device GPU # Intel GPU
```

## 專案結構

```
reviewer/
├── scan.py                 # 程式碼檢查管道（Semgrep → CodeBERT → 融合分級）
├── transport_layer.py      # Semgrep 執行、依 CWE 分流、抽取所在函式
├── core/                   # 類別設定、融合邏輯、OpenVINO 推論後端（ov_backend.py）
├── rules/                  # Semgrep 自訂規則
├── config/                 # 漏洞類別定義（vuln_categories.json）
├── training/               # 資料整合與 CodeBERT 訓練（微調流程）
├── eval/                   # 評估腳本
├── scripts/ov/             # OpenVINO 匯出、量化、benchmark、本地 LLM 修復
│   └── b70/                # 決賽服務：netlens_server（三條線＋修補）、網頁主控台、用戶端、PR 審查、壓測
├── version_check/          # ① 執行環境檢查（版本、EOL、CVE、KEV、升級相容性）
├── supply_chain/           # ③ 相依套件檢查（惡意套件、仿冒名稱、已知漏洞）
├── data/                   # 漏洞、惡意套件、版本資料庫快照（2026-12）
├── demo_console/           # 初賽 Demo 影片的展示介面
└── docs/                   # 架構圖、數據圖、硬體部署報告
```

## 文件

- [決賽服務與網頁主控台](reviewer/scripts/ov/b70/README.md)
- [執行環境檢查](reviewer/version_check/README.md)
- [相依套件檢查](reviewer/supply_chain/README.md)
- [硬體部署報告（OpenVINO / Intel）](reviewer/docs/hardware_openvino_report.md)
- [Demo 展示介面與影片製作](reviewer/demo_console/README.md)
- [Semgrep 規則說明](reviewer/rules/README.md)

## 授權

見 [LICENSE](LICENSE)。
