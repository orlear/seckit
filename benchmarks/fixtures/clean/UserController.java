import java.io.*;
import java.sql.*;
import javax.servlet.http.*;
import org.springframework.web.bind.annotation.*;

@RestController
public class UserController {
    private Connection connection;

    @GetMapping("/run")
    public void run() throws IOException {
        new ProcessBuilder("git", "status").start();
    }

    @GetMapping("/user")
    public void user(HttpServletRequest request) throws SQLException {
        PreparedStatement statement = connection.prepareStatement("SELECT * FROM users WHERE id = ?");
        statement.setString(1, request.getParameter("id"));
        statement.executeQuery();
    }

    @GetMapping("/back")
    public void back(HttpServletResponse response) throws IOException {
        response.sendRedirect("/home");
    }
}
