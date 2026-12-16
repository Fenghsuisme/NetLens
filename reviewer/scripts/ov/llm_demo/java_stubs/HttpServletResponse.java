// 編譯驗證用 stub（只有簽名，與官方 API 相同）；findings_v3 的 Java 題目與 LLM 修補會用到。
package javax.servlet.http;
import javax.servlet.ServletOutputStream;
import java.io.IOException;
import java.io.PrintWriter;
public interface HttpServletResponse {
    int SC_OK = 200, SC_CREATED = 201, SC_NO_CONTENT = 204, SC_FOUND = 302, SC_BAD_REQUEST = 400, SC_UNAUTHORIZED = 401,
        SC_FORBIDDEN = 403, SC_NOT_FOUND = 404, SC_METHOD_NOT_ALLOWED = 405, SC_REQUEST_ENTITY_TOO_LARGE = 413,
        SC_UNSUPPORTED_MEDIA_TYPE = 415, SC_INTERNAL_SERVER_ERROR = 500;
    PrintWriter getWriter() throws IOException;
    ServletOutputStream getOutputStream() throws IOException;
    void setContentType(String type);
    void setCharacterEncoding(String charset);
    void setStatus(int sc);
    void sendError(int sc) throws IOException;
    void sendError(int sc, String msg) throws IOException;
    void sendRedirect(String location) throws IOException;
    void setHeader(String name, String value);
    void addHeader(String name, String value);
    void addCookie(Cookie cookie);
    void setContentLength(int len);
}
