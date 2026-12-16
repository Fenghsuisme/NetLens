// 編譯驗證用 stub（只有簽名，與官方 API 相同）；findings_v3 的 Java 題目與 LLM 修補會用到。
package javax.servlet.http;
public class Cookie {
    public Cookie(String name, String value) {}
    public String getName() { return null; }
    public String getValue() { return null; }
    public void setHttpOnly(boolean b) {}
    public void setSecure(boolean b) {}
    public void setMaxAge(int s) {}
    public void setPath(String p) {}
}
