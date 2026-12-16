# -*- coding: utf-8 -*-
"""
llm_backends.py — LLM 後端（介面：complete(system, user) -> str）

  local_vllm      OpenAI 相容 API（vLLM，預設 Qwen3-14B）。Qwen3 關閉思考模式。
                  也可指向其他 OpenAI 相容的本地服務（例如 Ollama：http://localhost:11434/v1）。
  local_openvino  OpenVINO GenAI（沿用 scripts/ov/llm_demo/ov_llm_explain.py 的作法）
  cloud           OpenAI 相容的雲端 API。程式片段會傳送到外部服務，必須明確指定 --llm cloud。

設定（環境變數；CLI 的 --llm-base-url / --llm-model 可覆寫）：
  local_vllm      NETLENS_VLLM_BASE_URL（預設 http://localhost:8000/v1）
                  NETLENS_VLLM_MODEL（預設 Qwen/Qwen3-14B）、NETLENS_VLLM_API_KEY（選填）
  local_openvino  NETLENS_OV_LLM_MODEL（OpenVINO 模型目錄）、NETLENS_OV_DEVICE（預設 GPU）
                  NETLENS_OV_DRAFT（選填，speculative decoding 草稿模型目錄）、NETLENS_OV_CACHE（選填，編譯快取）
                  NETLENS_OV_DYNQUANT（預設 0：B70 需關閉 activation 動態量化）
  cloud           NETLENS_LLM_BASE_URL、NETLENS_LLM_MODEL、NETLENS_LLM_API_KEY（皆必填）
API key 只從環境變數讀取，不寫進程式碼。
"""
import json
import os
import re
import sys
import urllib.error
import urllib.request

BACKENDS = ("local_vllm", "local_openvino", "cloud")
CLOUD_WARNING = "⚠ 雲端模式：命中位置所在的函式片段將傳送到外部服務（{url}）。只送函式片段，不送整個檔案或專案。"


class LLMError(RuntimeError):
    pass


class LLMBackend:
    name = "base"
    model = ""

    def complete(self, system: str, user: str) -> str:
        raise NotImplementedError


def _strip_think(text):
    return re.sub(r"<think>.*?</think>", "", text or "", flags=re.S).strip()


class OpenAICompatBackend(LLMBackend):
    def __init__(self, name, base_url, model, api_key=None, extra_body=None, timeout=300, max_tokens=700):
        self.name = name
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.api_key = api_key
        self.extra_body = extra_body or {}
        self.timeout = timeout
        self.max_tokens = max_tokens

    def complete(self, system, user):
        body = {
            "model": self.model,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
            "temperature": 0,
            "max_tokens": self.max_tokens,
        }
        body.update(self.extra_body)
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        req = urllib.request.Request(f"{self.base_url}/chat/completions",
                                     data=json.dumps(body).encode("utf-8"), headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                d = json.load(r)
        except urllib.error.HTTPError as e:
            raise LLMError(f"{self.name} HTTP {e.code}：{e.read()[:300].decode('utf-8', 'ignore')}")
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            raise LLMError(f"{self.name} 無法連線 {self.base_url}：{e}")
        try:
            return _strip_think(d["choices"][0]["message"]["content"])
        except (KeyError, IndexError, TypeError):
            raise LLMError(f"{self.name} 回應格式不符：{str(d)[:300]}")


class OpenVINOBackend(LLMBackend):
    name = "local_openvino"

    def __init__(self, model_dir, device="GPU", max_new_tokens=700, draft_dir=None):
        try:
            import openvino_genai as ov_genai
        except ImportError:
            raise LLMError("local_openvino 需要 openvino-genai：pip install openvino-genai")
        if not model_dir or not os.path.isdir(model_dir):
            raise LLMError("請以 NETLENS_OV_LLM_MODEL 或 --llm-model 指定 OpenVINO 模型目錄")
        self._g = ov_genai
        self.model = model_dir
        props = {}
        if device.startswith("GPU"):
            # Arc Pro B70 + openvino-genai 2026.4：預設的 activation 動態量化會讓長 prompt 輸出錯亂 → 關閉
            props["DYNAMIC_QUANTIZATION_GROUP_SIZE"] = os.environ.get("NETLENS_OV_DYNQUANT", "0")
        cache = os.environ.get("NETLENS_OV_CACHE")
        if cache:
            props["CACHE_DIR"] = cache
        if draft_dir:
            # speculative decoding：小模型起草、大模型驗證（輸出與不加草稿相同，只是更快）
            props["draft_model"] = ov_genai.draft_model(draft_dir, device, **props)
        self.draft = draft_dir
        self.pipe = ov_genai.LLMPipeline(model_dir, device, **props)
        self.tok = self.pipe.get_tokenizer()
        self.cfg = ov_genai.GenerationConfig()
        self.cfg.max_new_tokens = max_new_tokens
        self.cfg.do_sample = False  # 等同 temperature 0
        self.cfg.apply_chat_template = False
        if draft_dir:
            self.cfg.num_assistant_tokens = 5

    def complete(self, system, user):
        # 明確套 chat template（system + user），不依賴 start_chat 的隱式行為
        prompt = self.tok.apply_chat_template([{"role": "system", "content": system},
                                               {"role": "user", "content": user}], add_generation_prompt=True)
        res = self.pipe.generate([prompt], self.cfg)
        return _strip_think(res.texts[0])


def make_backend(kind, base_url=None, model=None, quiet=False):
    if kind == "local_vllm":
        return OpenAICompatBackend(
            "local_vllm",
            base_url or os.environ.get("NETLENS_VLLM_BASE_URL", "http://localhost:8000/v1"),
            model or os.environ.get("NETLENS_VLLM_MODEL", "Qwen/Qwen3-14B"),
            api_key=os.environ.get("NETLENS_VLLM_API_KEY"),
            # Qwen3：關閉思考模式（vLLM 透過 chat_template_kwargs 傳給 chat template）
            extra_body={"chat_template_kwargs": {"enable_thinking": False}},
        )
    if kind == "local_openvino":
        return OpenVINOBackend(model or os.environ.get("NETLENS_OV_LLM_MODEL"),
                               os.environ.get("NETLENS_OV_DEVICE", "GPU"),
                               draft_dir=os.environ.get("NETLENS_OV_DRAFT") or None)
    if kind == "cloud":
        url = base_url or os.environ.get("NETLENS_LLM_BASE_URL")
        mdl = model or os.environ.get("NETLENS_LLM_MODEL")
        key = os.environ.get("NETLENS_LLM_API_KEY")
        missing = [n for n, v in (("NETLENS_LLM_BASE_URL", url), ("NETLENS_LLM_MODEL", mdl),
                                  ("NETLENS_LLM_API_KEY", key)) if not v]
        if missing:
            raise LLMError("雲端模式缺少環境變數：" + "、".join(missing))
        if not quiet:
            print(CLOUD_WARNING.format(url=url), file=sys.stderr)
        return OpenAICompatBackend("cloud", url, mdl, api_key=key)
    raise LLMError(f"未知的 LLM 後端：{kind}（可用：{', '.join(BACKENDS)}）")
