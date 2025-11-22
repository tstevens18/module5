
import org.springframework.security.crypto.bcrypt.BCrypt;

String inputPassword = request.getParameter("password");
String storedHash = user.getPassword(); // bcrypt hash stored in the database

if (BCrypt.checkpw(inputPassword, storedHash)) {
    // Login success
} else {
    // Login failed
}
