import de.mkammerer.argon2.Argon2;
import de.mkammerer.argon2.Argon2Factory;

public String hashPassword(String password) {
    Argon2 argon2 = Argon2Factory.create(
        Argon2Factory.Argon2Types.ARGON2id
    );

    try {
        // Memory cost: 64 MB
        // Parallelism: 1 thread
        // Iterations: 3 (OWASP recommended minimum)
        return argon2.hash(3, 65536, 1, password);
    } finally {
        argon2.wipeArray(password.toCharArray());
    }
}
