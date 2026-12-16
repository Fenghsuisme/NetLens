// 編譯驗證用 stub（只有簽名，與官方 API 相同）；findings_v3 的 Java 題目與 LLM 修補會用到。
package javax.mail;
public final class PasswordAuthentication {
    public PasswordAuthentication(String userName, String password) {}
    public String getUserName() { return null; }
    public String getPassword() { return null; }
}
