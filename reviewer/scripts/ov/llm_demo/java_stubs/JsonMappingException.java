// 編譯驗證用 stub（只有簽名，與官方 API 相同）；findings_v3 的 Java 題目與 LLM 修補會用到。
package com.fasterxml.jackson.databind;
public class JsonMappingException extends com.fasterxml.jackson.core.JsonProcessingException {
    public JsonMappingException(String msg) { super(msg); }
}
