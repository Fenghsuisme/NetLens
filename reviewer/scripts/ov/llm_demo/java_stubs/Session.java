// 編譯驗證用 stub（只有簽名，與官方 API 相同）；findings_v3 的 Java 題目與 LLM 修補會用到。
package javax.mail;
import java.util.Properties;
public final class Session {
    public static Session getInstance(Properties props, Authenticator authenticator) { return null; }
    public static Session getInstance(Properties props) { return null; }
    public static Session getDefaultInstance(Properties props, Authenticator authenticator) { return null; }
    public static Session getDefaultInstance(Properties props) { return null; }
}
