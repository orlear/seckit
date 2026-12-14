import java.io.*;
import java.sql.*;
import javax.servlet.http.*;
import org.springframework.web.bind.annotation.*;

@RestController
public class UserController {
    private Connection connection;

    @GetMapping("/run")
    public void run(@RequestParam("cmd") String cmd) throws IOException {
        Runtime.getRuntime().exec(cmd);
    }

    @GetMapping("/user")
    public void user(HttpServletRequest request) throws SQLException {
        Statement statement = connection.createStatement();
        statement.executeQuery("SELECT * FROM users WHERE id = " + request.getParameter("id"));
    }

    @GetMapping("/file")
    public void file(@RequestParam String name) throws IOException {
        new FileInputStream("/srv/files/" + name);
    }

    @GetMapping("/back")
    public void back(HttpServletRequest request, HttpServletResponse response) throws IOException {
        response.sendRedirect(request.getParameter("next"));
    }

    public Object load(InputStream input) throws Exception {
        ObjectInputStream stream = new ObjectInputStream(input);
        return stream.readObject();
    }
}
