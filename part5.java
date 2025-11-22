import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import javax.servlet.http.HttpServletRequest;

public class Part5 {

    public ResultSet getUser(HttpServletRequest request, Connection connection) throws Exception {

        String username = request.getParameter("username");

        String query = "SELECT * FROM users WHERE username = ?";
        PreparedStatement stmt = connection.prepareStatement(query);
        stmt.setString(1, username);

        return stmt.executeQuery();
    }
}
