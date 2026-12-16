// 編譯驗證用 stub（只有簽名，與官方 API 相同）；findings_v3 的 Java 題目與 LLM 修補會用到。
package javax.servlet.http;
import javax.servlet.ServletContext;
import javax.servlet.ServletException;
import java.io.IOException;
public abstract class HttpServlet {
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws ServletException, IOException {}
    protected void doPost(HttpServletRequest req, HttpServletResponse resp) throws ServletException, IOException {}
    protected void doPut(HttpServletRequest req, HttpServletResponse resp) throws ServletException, IOException {}
    protected void doDelete(HttpServletRequest req, HttpServletResponse resp) throws ServletException, IOException {}
    public ServletContext getServletContext() { return null; }
    public void init() throws ServletException {}
    public String getInitParameter(String name) { return null; }
}
