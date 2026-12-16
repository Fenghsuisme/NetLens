// 編譯驗證用 stub（只有簽名，與官方 API 相同）；findings_v3 的 Java 題目與 LLM 修補會用到。
package javax.mail;
public abstract class Message {
    public static class RecipientType { public static final RecipientType TO = new RecipientType(), CC = new RecipientType(), BCC = new RecipientType(); }
    public abstract void setFrom(Address address) throws MessagingException;
    public abstract void setRecipients(RecipientType type, Address[] addresses) throws MessagingException;
    public void setRecipient(RecipientType type, Address address) throws MessagingException {}
    public abstract void addRecipient(RecipientType type, Address address) throws MessagingException;
    public abstract void setSubject(String subject) throws MessagingException;
    public abstract void setText(String text) throws MessagingException;
    public abstract void setContent(Object o, String type) throws MessagingException;
}
