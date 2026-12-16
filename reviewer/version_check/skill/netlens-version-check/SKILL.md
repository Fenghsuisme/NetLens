---
name: netlens-version-check
description: NetLens 版本檢查。使用者問到 PHP / Node.js / Python 執行環境版本是否過舊、有沒有已知漏洞（CVE）、是否停止維護、該不該升級、升級到哪一版、升級後哪些程式要改時使用；接手或修改既有 PHP / Node.js / Python 專案、準備升級執行環境之前也使用。Detects the project's runtime version, grades it against a local CVE/EOL/KEV snapshot, lists candidate upgrade targets, and finds code affected by the upgrade for you to judge.
---

# NetLens 版本檢查（執行環境版本、CVE、升級影響）

NetLens 會偵測專案使用的 PHP / Node.js / Python 版本，比對本地資料庫快照
（endoflife.date、NVD、CISA KEV）給出燈號，列出候選升級版本，並用規則找出升級後
可能受影響的程式位置。**NetLens 不呼叫任何 AI、不連網**；每個位置的影響由你判斷。

## 怎麼跑

```bash
cd "{{REVIEWER}}"
"{{PYTHON}}" -m version_check.cli "<專案資料夾>" --mode agent --no-runtime
```

- `--no-runtime`：只看專案設定檔（composer.json、package.json、pyproject.toml、Dockerfile 等）。
  只有使用者說「就是這台電腦上跑的版本」時才拿掉，因為 `php -v` 等指令量到的是這台電腦。
- 使用者選了升級目標後加 `--target <minimal|steady|latest|版本號>` 再跑一次，例如 `--target 8.3`。
- 輸出是 JSON。命中位置多時會分頁，依 `page.next_command` 取得下一頁。

## 讀到 JSON 之後

照 JSON 裡的 `instructions_for_agent` 做。重點：

1. **燈號**：用一般人聽得懂的話說明每個語言的燈號與原因，並註明資料庫快照日期（`db_date`）。
   🔴 立即更新＝有已被實際利用（KEV）或 CVSS ≥ 9.0 的漏洞，或版本已停止維護。
2. **逐一判斷 `hits`**：根據該位置的 `change`（官方變更說明）與 `snippet`（所在函式）判斷
   `breaks`（會出錯或結果改變）、`warning`（仍可執行但有棄用警告）、`none`（實際不受影響）。
   資訊不足就說不確定，不要用通用知識猜版本細節或編造 API。
3. **候選版本表**：把 `options` 整理成表格：版本、支援到期日、要處理幾處（`cost.hits`）、
   需人工確認幾項、升級後仍受影響的 CVE，標出預設建議，**請使用者選擇**。
   `cost.beyond_coverage` 為 true 時，提醒變更資料只整理到 `covered_through`。
4. **需人工確認的變更**（`manual_changes`）：列出標題與官方連結。

## 不可以做的事

- **不要自行升級執行環境、修改 composer.json / package.json / Dockerfile 或程式碼。**
  使用者明確同意後才協助修改，而且只改與他所選目標版本相關的位置。
- 不要說「升級後就沒問題」。變更清單不是完整清單、規則可能漏掉寫法不同的程式，
  升級後一定要跑測試。
- 套件層級的漏洞（npm、PyPI、Composer 套件）不在這個檢查範圍內，需要的話請使用者另外檢查。
