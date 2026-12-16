# -*- coding: utf-8 -*-
"""
advisor.py — 有 AI 模式：LLM 判斷每個命中位置受版本變更的影響

規則選點、模型判斷：Semgrep 已找出位置，LLM 只看「變更說明 + 命中位置所在函式」，
不讀整個專案。每個命中位置送一次請求，要求回傳 JSON：
  {"impact": "breaks|warning|none", "explanation_zh": "...", "suggested_fix": "...",
   "confidence": "high|medium|low"}
無法解析成 JSON 時重試一次，再失敗就標 impact="unknown"，照樣列在報告上。
detectable=false 的變更項目不送 LLM（沒有程式片段可判斷）。
"""
import json
import re
import time

IMPACTS = ("breaks", "warning", "none")
CONFIDENCES = ("high", "medium", "low")
LANG_NAME = {"php": "PHP", "nodejs": "Node.js", "python": "Python"}

SYSTEM = (
    "你是資深的軟體升級顧問。你會拿到一項官方的版本變更說明，以及靜態分析工具在專案中找到的一段程式碼。"
    "請只根據提供的變更說明與程式碼判斷升級後的影響，不要臆測未提供的程式碼，不要編造 API。"
    "只輸出一個 JSON 物件，不要有其他文字。"
)

USER_TMPL = """執行環境：{lang}，目前版本 {current}，預計升級到 {target}。

【官方變更項目】（{introduced_in} 版起，類型：{type}）
標題：{title}
說明：{desc}
官方連結：{url}

【命中位置】{file} 第 {line} 行：{code}

【所在函式】（行號為檔案中的實際行號）
```
{snippet}
```

請判斷升級到 {target} 後，這段程式碼受上述變更的影響：
- "breaks"：升級後會出錯、拋出例外、或行為改變導致結果不同
- "warning"：仍可執行，但會產生棄用警告（E_DEPRECATED / DeprecationWarning 等），未來版本會失效
- "none"：這段程式碼實際上不受這項變更影響（例如靜態分析誤判）

只輸出以下 JSON（欄位值用繁體中文；suggested_fix 給具體的修改後寫法，不需要時填空字串）：
{{"impact": "breaks|warning|none", "explanation_zh": "…（指出第幾行、為什麼）", "suggested_fix": "…", "confidence": "high|medium|low"}}"""

RETRY_NOTE = "\n\n上一次的回覆不是合法的 JSON。請只輸出一個 JSON 物件，不要加 ``` 或任何說明文字。"


def _numbered(snippet, start):
    return "\n".join(f"{start + i:>4}| {l}" for i, l in enumerate(snippet.split("\n")))


def build_prompt(hit, change, language, current, target):
    return USER_TMPL.format(
        lang=LANG_NAME.get(language, language), current=current, target=target,
        introduced_in=change["introduced_in"], type=change["type"],
        title=change["title_zh"], desc=change["description_zh"], url=change["official_url"],
        file=hit["file"], line=hit["line"], code=hit.get("code", ""),
        snippet=_numbered(hit.get("snippet", hit.get("code", "")), hit.get("snippet_start", hit["line"])),
    )


def parse_response(text):
    """從回應中取出 JSON 並驗證欄位；不合格回傳 None。"""
    if not text:
        return None
    t = re.sub(r"^```(?:json)?\s*|\s*```$", "", text.strip(), flags=re.I | re.M)
    s, e = t.find("{"), t.rfind("}")
    if s < 0 or e <= s:
        return None
    lenient = False
    try:
        d = json.loads(t[s:e + 1])
    except ValueError:
        # 小模型常見錯誤：suggested_fix 內的程式碼含未跳脫的雙引號。依欄位順序寬鬆取值。
        d = _lenient(t[s:e + 1])
        lenient = True
    if not isinstance(d, dict):
        return None
    impact = str(d.get("impact", "")).strip().lower()
    if impact not in IMPACTS:
        return None
    conf = str(d.get("confidence", "")).strip().lower()
    out = {
        "impact": impact,
        "explanation_zh": str(d.get("explanation_zh", "")).strip(),
        "suggested_fix": str(d.get("suggested_fix", "") or "").strip(),
        "confidence": conf if conf in CONFIDENCES else "low",
    }
    if lenient:
        out["lenient_parse"] = True
    return out


_KEYS = ("impact", "explanation_zh", "suggested_fix", "confidence")


def _lenient(s):
    """欄位固定為 _KEYS 順序時，以下一個鍵當作上一個值的結尾取值；取不到 impact 回傳 None。"""
    out = {}
    for i, k in enumerate(_KEYS):
        nxt = "|".join(re.escape(x) for x in _KEYS[i + 1:])
        end = rf'"\s*,\s*"(?:{nxt})"\s*:' if nxt else r'"\s*\}\s*$'
        m = re.search(rf'"{k}"\s*:\s*"(.*?){end}', s, re.S)
        if m:
            out[k] = m.group(1).replace('\\"', '"').replace("\\n", "\n")
    return out if "impact" in out else None


def advise_hit(backend, hit, change, language, current, target):
    prompt = build_prompt(hit, change, language, current, target)
    raw = None
    t0 = time.perf_counter()
    for attempt in range(2):
        try:
            raw = backend.complete(SYSTEM, prompt + (RETRY_NOTE if attempt else ""))
        except Exception as e:  # 後端錯誤：不丟掉這筆命中
            return {"impact": "unknown", "explanation_zh": f"LLM 呼叫失敗：{e}", "suggested_fix": "",
                    "confidence": "low", "attempts": attempt + 1,
                    "latency_s": round(time.perf_counter() - t0, 2)}
        parsed = parse_response(raw)
        if parsed:
            parsed["attempts"] = attempt + 1
            parsed["latency_s"] = round(time.perf_counter() - t0, 2)
            return parsed
    return {"impact": "unknown", "explanation_zh": "LLM 回傳無法解析成 JSON（已重試一次）",
            "suggested_fix": "", "confidence": "low", "attempts": 2, "raw": (raw or "")[:500],
            "latency_s": round(time.perf_counter() - t0, 2)}


def advise(backend, hits, changes_by_id, language, current, target, progress=None):
    for i, h in enumerate(hits):
        if progress:
            progress(i + 1, len(hits), h)
        h["ai"] = advise_hit(backend, h, changes_by_id[h["change_id"]], language, current, target)
    return hits
