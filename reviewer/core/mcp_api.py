# -*- coding: utf-8 -*-
"""
core/mcp_api.py — NetLens 混合漏洞檢測器 MCP API 門戶
(路徑：C:/netlens/NetLens/reviewer/core/mcp_api.py)
"""
import os
import sys
from mcp.server.fastmcp import FastMCP

# ── 自動對齊根路徑 ──────────────────
_CORE_DIR = os.path.dirname(os.path.abspath(__file__))
_REVIEWER_ROOT = os.path.dirname(_CORE_DIR)

if _REVIEWER_ROOT not in sys.path:
    sys.path.insert(0, _REVIEWER_ROOT)

# 引入同目錄下的 analyzer 核心分析函數
try:
    from core.analyzer import analyze_code
    HAS_ANALYZER = True
except ImportError as e:
    print(f"  [MCP Server Error] 載入 core.analyzer 失敗: {e}")
    HAS_ANALYZER = False

# 初始化 FastMCP 服務
mcp = FastMCP("NetLens-Hybrid-Scanner")

# ── 最終修正：對接 FastMCP 內建的 SSE 網路應用程式 ──
app = mcp.sse_app


@mcp.tool()
def scan_code(code_content: str, file_name: str = "code.php", use_codebert: bool = True) -> dict:
    """
    接收程式碼，同時驅動黑名單套件掃描、Semgrep 靜態規則以及 CodeBERT 語意模型進行複合分析，
    並透過融合層（core/fusion.py）過濾誤報、對齊 CWE，最終回傳整合後的結構化 ScanReport。
    """
    if not HAS_ANALYZER:
        return {
            "status": "error",
            "message": "無法載入核心分析模組 (core.analyzer)，請檢查目錄結構或虛擬環境相依性。"
        }
        
    try:
        # 直接呼叫同目錄下 analyzer.py 的對外介面
        report = analyze_code(code_content, file_path=file_name, use_codebert=use_codebert)
        return report
        
    except Exception as e:
        return {
            "status": "error",
            "message": f"檢測器執行期間發生未預期錯誤: {str(e)}"
        }


@mcp.tool()
def check_runtime_versions(project_path: str, target: str = "", page: int = 1, page_size: int = 20,
                           use_runtime: bool = False) -> dict:
    """
    NetLens 版本檢查（agent 模式）：偵測專案使用的 PHP / Node.js / Python 版本，比對本地快照
    （CVE、停止維護、CISA KEV）給出燈號與候選升級版本，並用 Semgrep 找出升級後受影響的程式位置。
    不呼叫任何 LLM、不連網；每個位置附官方變更說明、官方連結與所在函式，影響由呼叫端的 AI 助理判斷。
    請依回傳的 instructions_for_agent 處理，修改程式碼前必須先徵得使用者同意。

    project_path：專案資料夾（MCP 伺服器所在機器上的路徑）
    target：升級目標，minimal / steady / latest 或版本號（例如 "8.3"）；空字串＝預設建議
    page / page_size：命中位置分頁
    use_runtime：True 時另外執行 php -v 等指令（量到的是 MCP 伺服器這台機器的版本）
    """
    try:
        from version_check.agent import build_payload
        from version_check.assess import TargetError
        from version_check.cli import run as vc_run
        from version_check.db import SnapshotNotFound
    except ImportError as e:
        return {"status": "error", "message": f"無法載入版本檢查模組：{e}"}
    if not os.path.isdir(project_path):
        return {"status": "error", "message": f"找不到專案資料夾：{project_path}"}
    try:
        res = vc_run(project_path, mode="agent", use_runtime=use_runtime, target=target or None)
        return build_payload(res, max(1, page), max(1, page_size))
    except (SnapshotNotFound, TargetError) as e:
        return {"status": "error", "message": str(e)}
    except Exception as e:
        return {"status": "error", "message": f"版本檢查執行期間發生未預期錯誤: {e}"}


if __name__ == "__main__":
    mcp.run()