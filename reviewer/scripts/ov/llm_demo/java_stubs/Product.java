// 編譯驗證用 stub（只有簽名，與官方 API 相同）；findings_v3 的 Java 題目與 LLM 修補會用到。
// findings_v3 T059 用到但未附定義的類別
public class Product {
    public String getName() { return null; }
    public String getCategory() { return null; }
    public double getPrice() { return 0; }
    public int getStock() { return 0; }
}
