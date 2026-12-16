// 編譯驗證用 stub（只有簽名，與官方 API 相同）；findings_v3 的 Java 題目與 LLM 修補會用到。
package javax.servlet;
public interface ServletContext {
    String getRealPath(String path);
    Object getAttribute(String name);
    void setAttribute(String name, Object value);
    String getInitParameter(String name);
    java.io.InputStream getResourceAsStream(String path);
    String getMimeType(String file);
}
