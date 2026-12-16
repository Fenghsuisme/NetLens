// 編譯驗證用 stub（只有簽名，與官方 API 相同）；findings_v3 的 Java 題目與 LLM 修補會用到。
package javax.servlet.http;
import java.io.IOException;
import java.io.InputStream;
public interface Part {
    InputStream getInputStream() throws IOException;
    String getContentType();
    String getName();
    String getSubmittedFileName();
    long getSize();
    void write(String fileName) throws IOException;
    void delete() throws IOException;
    String getHeader(String name);
}
