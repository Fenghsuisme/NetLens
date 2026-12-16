// 編譯驗證用 stub（只有簽名，與官方 API 相同）；findings_v3 的 Java 題目與 LLM 修補會用到。
// findings_v3 T008 用到但未附定義的類別
public class Database {
    public static java.sql.Connection getConnection() throws java.sql.SQLException { return null; }
}
