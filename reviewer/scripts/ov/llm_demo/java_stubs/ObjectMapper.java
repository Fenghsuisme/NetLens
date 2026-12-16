// 編譯驗證用 stub（只有簽名，與官方 API 相同）；findings_v3 的 Java 題目與 LLM 修補會用到。
package com.fasterxml.jackson.databind;
import com.fasterxml.jackson.core.JsonProcessingException;
import java.io.IOException;
import java.io.InputStream;
import java.io.Reader;
public class ObjectMapper {
    public ObjectMapper() {}
    public <T> T readValue(String content, Class<T> valueType) throws JsonProcessingException, JsonMappingException { return null; }
    public <T> T readValue(InputStream src, Class<T> valueType) throws IOException { return null; }
    public <T> T readValue(Reader src, Class<T> valueType) throws IOException { return null; }
    public <T> T readValue(byte[] src, Class<T> valueType) throws IOException { return null; }
    public JsonNode readTree(String content) throws JsonProcessingException, JsonMappingException { return null; }
    public String writeValueAsString(Object value) throws JsonProcessingException { return null; }
    public ObjectMapper configure(DeserializationFeature f, boolean state) { return this; }
    public ObjectMapper disable(DeserializationFeature f) { return this; }
    public ObjectMapper enable(DeserializationFeature f) { return this; }
}
