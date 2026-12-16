// 編譯驗證用 stub（只有簽名，與官方 API 相同）；findings_v3 的 Java 題目與 LLM 修補會用到。
package javax.servlet;
public class ServletException extends Exception {
    public ServletException() {}
    public ServletException(String m) { super(m); }
    public ServletException(String m, Throwable c) { super(m, c); }
    public ServletException(Throwable c) { super(c); }
}
