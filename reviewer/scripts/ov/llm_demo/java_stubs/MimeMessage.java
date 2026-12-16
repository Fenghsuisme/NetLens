// 編譯驗證用 stub（只有簽名，與官方 API 相同）；findings_v3 的 Java 題目與 LLM 修補會用到。
package javax.mail.internet;
import javax.mail.*;
public class MimeMessage extends Message {
    public MimeMessage(Session session) {}
    public void setFrom(Address address) throws MessagingException {}
    public void setRecipients(RecipientType type, Address[] addresses) throws MessagingException {}
    public void setRecipients(RecipientType type, String addresses) throws MessagingException {}
    public void addRecipient(RecipientType type, Address address) throws MessagingException {}
    public void setSubject(String subject) throws MessagingException {}
    public void setSubject(String subject, String charset) throws MessagingException {}
    public void setText(String text) throws MessagingException {}
    public void setText(String text, String charset) throws MessagingException {}
    public void setContent(Object o, String type) throws MessagingException {}
}
