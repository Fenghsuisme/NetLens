// findings.json F3 用到但未附定義的類別；僅供 verify_java.py 編譯驗證
import java.io.Serializable;

public class Invoice implements Serializable {
    public void calculateTotal() {}
    public void applyDiscounts() {}
}
