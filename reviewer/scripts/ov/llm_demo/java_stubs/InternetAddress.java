// 編譯驗證用 stub（只有簽名，與官方 API 相同）；findings_v3 的 Java 題目與 LLM 修補會用到。
package javax.mail.internet;
public class InternetAddress extends javax.mail.Address {
    public InternetAddress() {}
    public InternetAddress(String address) throws AddressException {}
    public InternetAddress(String address, boolean strict) throws AddressException {}
    public static InternetAddress[] parse(String addresslist) throws AddressException { return null; }
    public static InternetAddress[] parse(String addresslist, boolean strict) throws AddressException { return null; }
    public void validate() throws AddressException {}
    public String getAddress() { return null; }
}
