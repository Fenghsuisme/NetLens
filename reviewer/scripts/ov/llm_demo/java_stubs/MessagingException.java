// 編譯驗證用 stub（只有簽名，與官方 API 相同）；findings_v3 的 Java 題目與 LLM 修補會用到。
package javax.mail;
public class MessagingException extends Exception {
    public MessagingException() {}
    public MessagingException(String m) { super(m); }
    public MessagingException(String m, Exception e) { super(m, e); }
}
