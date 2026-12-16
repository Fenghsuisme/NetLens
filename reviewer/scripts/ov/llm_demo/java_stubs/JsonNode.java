// 編譯驗證用 stub（只有簽名，與官方 API 相同）；findings_v3 的 Java 題目與 LLM 修補會用到。
package com.fasterxml.jackson.databind;
public abstract class JsonNode implements Iterable<JsonNode> {
    public abstract JsonNode get(String fieldName);
    public abstract JsonNode get(int index);
    public abstract boolean has(String fieldName);
    public abstract String asText();
    public abstract int asInt();
    public abstract boolean isTextual();
    public abstract boolean isNumber();
    public abstract boolean isObject();
    public abstract boolean isArray();
}
