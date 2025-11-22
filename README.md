
1. Broken Access Control
Incorrect code:

app.get('/profile/:userId', (req, res) => {
    User.findById(req.params.userId, (err, user) => {
        if (err) return res.status(500).send(err);
        res.json(user);
    });
});

Security flaw explanation:
This code is vulnerable due to Broken Access Control, specifically an Insecure Direct Object Reference (IDOR). The route /profile/:userId allows anyone to access any user’s profile simply by changing the userId in the URL. Because the server does not authenticate the requester or verify whether they are authorized to view the requested profile, an attacker can guess or iterate through user IDs and retrieve private information. The application directly uses unvalidated user input (req.params.userId) in User.findById, exposing sensitive data without enforcing ownership or role-based restrictions. This violates OWASP’s A01:2021 Broken Access Control guidelines, which emphasize enforcing server-side authorization and preventing access to objects based solely on user-controlled parameters.

Correct code is in part1.js file.

Corected code explanation:
The corrected code eliminates the Broken Access Control flaw by enforcing both authentication and authorization before allowing a user to retrieve profile data. In the vulnerable version, any client could supply an arbitrary userId and directly access another user’s information because the server never verified the identity of the requester or whether they were permitted to view that profile. The fix includes an authenticateUser middleware to ensure that only logged-in users can reach the route, and it adds a server-side authorization check that compares the authenticated user’s ID to the requested profile ID. This guarantees that a user can only view their own profile, unless they possess an elevated role such as admin, in which case the code explicitly permits the access. By validating ownership of the object and rejecting unauthorized requests, the fix prevents Insecure Direct Object References (IDOR), one of the most common forms of Broken Access Control.

This solution directly aligns with the OWASP Top 10 recommendations. According to OWASP A01:2021 Broken Access Control, applications must implement server-side checks to ensure that users can only access resources they are authorized to access, and must avoid relying on client-supplied identifiers (“insecure direct object references”) without validating authorization.

2. 
Incorrect code: 

@app.route('/account/<user_id>')
def get_account(user_id):
    user = db.query(User).filter_by(id=user_id).first()
    return jsonify(user.to_dict())

Security flaw explanation:
This Flask route is vulnerable to Broken Access Control, specifically an Insecure Direct Object Reference (IDOR). The endpoint /account/<user_id> takes the user_id directly from the URL, looks up that record in the database, and returns the full user object as JSON without doing any authentication or authorization checks. That means any caller—whether logged in or not—can access any user’s account data simply by changing the user_id in the URL (for example, /account/1, /account/2, etc.). The server completely trusts the client-supplied user_id and never verifies that the requester actually owns that account or has a role (like admin) that permits access to someone else’s account. This enables horizontal privilege escalation, where one user can read another user’s data, and potentially vertical privilege escalation if admin or privileged accounts are exposed in the same way. According to OWASP’s A01:2021 Broken Access Control category, this is a classic IDOR issue: direct access to objects based on user-controlled identifiers without enforcing server-side authorization.

Corect code is in part2.py file

Corrected code explanation:
The corrected version of the code eliminates the Insecure Direct Object Reference (IDOR) vulnerability by enforcing both authentication and authorization before returning any account data. In the original implementation, the server trusted the user supplied user_id in the URL and returned the corresponding account record without verifying who was making the request. This allowed any user or even an unauthenticated attacker to access another person’s account by simply changing the user_id value. The fix introduces a login_required decorator to ensure that only authenticated users can reach the route, and it adds an authorization check comparing current_user.id to the requested user_id. This prevents horizontal privilege escalation by ensuring users can only access their own accounts unless they hold an elevated role such as an administrator. The code also returns proper error responses, such as HTTP 403 for unauthorized access and 404 for nonexistent accounts, which reduces information leakage and improves the application’s security posture.

These changes align directly with OWASP A01:2021 Broken Access Control, which states that applications must enforce robust server side authorization checks and must not rely on user supplied identifiers to grant access to sensitive objects. The original code violated OWASP guidance on preventing IDOR attacks, which occur when attackers manipulate a parameter to gain access to another user’s resources due to missing access control checks. OWASP also emphasizes enforcing the Principle of Least Privilege, which ensures that users only have access to the minimal data necessary. By adding authentication, strict authorization checks, and proper validation of resource access, the corrected code follows OWASP recommended practices and mitigates Broken Access Control risks.

3. Cryptographic Failures

Incorrect code:

public String hashPassword(String password) throws NoSuchAlgorithmException {
    MessageDigest md = MessageDigest.getInstance("MD5");
    md.update(password.getBytes());
    byte[] digest = md.digest();
    return DatatypeConverter.printHexBinary(digest);
}

Security flaw explanation:
The vulnerability in this code falls under OWASP A02:2021 Cryptographic Failures because it uses the MD5 hashing algorithm to protect passwords, which is considered insecure and obsolete. MD5 is a fast, non-adaptive hashing function that is vulnerable to brute force attacks, rainbow table attacks, and collision attacks. Because MD5 is computationally inexpensive, attackers can quickly generate billions of guesses per second using modern GPUs or cloud resources, making it easy to recover passwords from MD5 hashes. The code also performs a simple unsalted hash, which means that identical passwords produce identical MD5 outputs. This allows attackers to compare hashes across databases, detect common passwords, and use precomputed lookup tables. OWASP recommends using modern, adaptive, and slow password hashing functions designed specifically for authentication, such as Argon2id, bcrypt, scrypt, or PBKDF2, each of which includes salting and configurable work factors to resist brute force attacks. The current implementation fails to meet these requirements and exposes users to significant risk of password compromise.

Correct code is in part3.java file

Corected code explanation:
The corrected version of the code addresses the vulnerability by replacing the insecure MD5 hashing algorithm with Argon2id, which is one of the algorithms officially recommended by OWASP for secure password storage. The original implementation used MD5 without a salt, which is vulnerable to brute force attacks, rainbow tables, and hash collisions. Because MD5 is extremely fast, attackers can generate millions of guesses per second and recover weak or common passwords with little effort. The updated code uses Argon2id, which is an adaptive, memory hard password hashing function that includes automatic salting and configurable parameters for iterations, memory cost, and parallelism. These characteristics make it difficult for attackers to use GPU based or ASIC hardware to perform large scale cracking attempts. Argon2id’s built in salt eliminates hash reuse and prevents attackers from using precomputed tables. By wiping sensitive data from memory, the implementation also guards against potential memory scraping attacks.

This fix directly aligns with OWASP A02:2021 Cryptographic Failures, which states that applications must use strong cryptographic algorithms, protect passwords with modern adaptive hashing functions, and avoid outdated algorithms such as MD5 and SHA1. OWASP specifically recommends using Argon2id, bcrypt, PBKDF2, or scrypt for password hashing because these algorithms are intentionally slow and include salts to mitigate offline attacks. By adopting Argon2id and following OWASP guidance on secure hashing practices, the revised code significantly improves the security of stored passwords and protects users against a wide range of cryptographic attacks.

4. 
Incorrect code:

import hashlib

def hash_password(password):
    return hashlib.sha1(password.encode()).hexdigest()

Security flaw explanation:
The vulnerability in this code falls under OWASP A02:2021 Cryptographic Failures because it uses SHA-1 to hash passwords. SHA-1 is a deprecated and insecure hashing algorithm that is no longer considered safe for storing passwords or performing any security-critical hashing. It has known weaknesses such as collision attacks, and more importantly, it is extremely fast, making it highly vulnerable to brute force and rainbow table attacks.
Because the function also applies SHA-1 without a salt, identical passwords will always produce identical hashes. This allows attackers to easily detect reused passwords, match hashes across systems, and use precomputed lookup tables. Modern attackers with GPU hardware can crack SHA-1 password hashes at extremely high speeds, often millions or billions of attempts per second.
OWASP specifically advises against using general-purpose cryptographic hash functions such as SHA-1, SHA-256, or MD5 for password storage. Instead, OWASP recommends using adaptive, slow password hashing algorithms designed for authentication, such as Argon2id, bcrypt, scrypt, or PBKDF2, all of which incorporate salting and configurable cost factors to slow down cracking attempts. Because this code fails to meet these requirements, it exposes stored passwords to significant risk of compromise.

Correct code is in part4.py file

Corected code explanation:
The corrected code improves security by replacing the insecure SHA1 hashing function with bcrypt, which is one of the password hashing algorithms recommended by OWASP. The original version used SHA1 without a salt, which leaves passwords vulnerable to brute force attacks, rainbow tables, and hash collisions. SHA1 is a fast, general purpose hashing function that allows attackers to attempt millions or billions of guesses per second using GPU hardware. The updated code uses bcrypt, which is an adaptive and intentionally slow hashing function designed specifically for password protection. Bcrypt automatically generates a strong random salt for each password, preventing attackers from using precomputed lookup tables and ensuring that identical passwords do not produce identical hashes. The algorithm also includes a configurable work factor, which increases the computational cost of hashing and makes offline cracking attempts significantly more expensive.

This fix aligns with OWASP A02:2021 Cryptographic Failures, which instructs developers to use modern, slow, and salted password hashing functions such as Argon2id, bcrypt, scrypt, or PBKDF2 and to avoid outdated and insecure algorithms such as SHA1 and MD5. OWASP also emphasizes the importance of salting and adaptive hashing to defend against offline password cracking. By adopting bcrypt, the revised implementation follows these OWASP recommendations and significantly strengthens the protection of stored credentials.

5. Injection

Incorrect code:

String username = request.getParameter("username");
String query = "SELECT * FROM users WHERE username = '" + username + "'";
Statement stmt = connection.createStatement();
ResultSet rs = stmt.executeQuery(query);

Security flaw explanation:
The security flaw in this code is an SQL Injection vulnerability, which falls under OWASP A03:2021 Injection. The application reads untrusted input from request.getParameter("username") and directly concatenates it into the SQL query string: "SELECT * FROM users WHERE username = '" + username + "'". Because the value of username is not validated, sanitized, or parameterized, an attacker can supply crafted input that changes the structure of the SQL command. For example, if an attacker sends username as ' OR '1'='1, the resulting query becomes SELECT * FROM users WHERE username = '' OR '1'='1', which will cause the database to return all rows instead of just one user. An attacker could also inject input that terminates the current query and appends additional malicious SQL, potentially allowing data theft, modification, or even deletion depending on the database permissions. The root problem is that user input is treated as part of the executable SQL command rather than as data. OWASP specifies that applications must avoid building queries by string concatenation with untrusted input and instead use parameterized queries or prepared statements, which separate SQL logic from user supplied values and prevent them from being interpreted as code.

Correct code is in part5.java file

Corected code explanation:
The corrected version of the code improves security by replacing unsafe string concatenation with a parameterized query using a PreparedStatement. The original implementation directly inserted user supplied data into the SQL command, which allowed attackers to alter the structure of the query and perform SQL Injection attacks. By using a parameter placeholder and binding the value of username through stmt.setString(1, username), the database treats the input strictly as data rather than executable SQL. This prevents malicious input from changing the behavior of the query, regardless of what characters an attacker provides. The fix also aligns with OWASP A03:2021 Injection, which states that applications must use prepared statements or stored procedures to separate SQL logic from user input. OWASP specifically warns that dynamic SQL built through string concatenation is a primary cause of injection vulnerabilities. By adopting parameterized queries and avoiding direct concatenation, the revised code follows OWASP recommended practices and significantly reduces the risk of unauthorized data access, query manipulation, and database compromise.

6. 
Incorrect code:

app.get('/user', (req, res) => {
    // Directly trusting query parameters can lead to NoSQL injection
    db.collection('users').findOne({ username: req.query.username }, (err, user) => {
        if (err) throw err;
        res.json(user);
    });
});

Security flaw explanation:
This code contains a NoSQL Injection vulnerability, which falls under OWASP A03:2021 Injection. The handler reads untrusted input from req.query.username and uses it directly in a MongoDB query without any validation or type enforcement. Because MongoDB allows objects and operators in queries, an attacker can supply malicious input that alters the query structure. For example, sending a parameter such as username[$ne]= causes the database to interpret the input as { username: { $ne: "" } }, which returns the first user in the collection and bypasses authentication checks. Attackers can inject additional operators, including $in, $gt, or nested objects, enabling unauthorized access to sensitive data. The core issue is that the application treats user input as part of the query rather than as simple data, which gives attackers control over how the database interprets the query. OWASP specifically warns against inserting unvalidated, untrusted data into database operations and recommends strict input validation, type checking, and safe query construction to prevent injection attacks.

Correct code is in part6.js file

Corected code explanation:
The corrected version of the code improves security by eliminating the NoSQL Injection risk created by trusting unvalidated user input in the database query. In the original implementation, the value of req.query.username was inserted directly into the MongoDB query, which allowed attackers to submit specially crafted parameters, including operators such as $ne, $gt, or nested objects, that could alter the query logic and expose unauthorized user data. The updated code introduces strong server side input validation using a Joi schema that requires the username to be a simple alphanumeric string within defined length limits. This ensures that the database receives only plain, expected data rather than potentially malicious objects or operators. By validating and sanitizing input before querying the database, the application prevents attackers from manipulating query behavior. This fix aligns with OWASP A03:2021 Injection, which recommends strict validation of untrusted input, enforcing expected data types, and preventing user supplied input from being interpreted as part of a query structure. By following these guidelines, the corrected code strengthens the application against NoSQL Injection and protects sensitive user information from unauthorized access.

7. Insecure Design

Incorrect code:


@app.route('/reset-password', methods=['POST'])
def reset_password():
    email = request.form['email']
    new_password = request.form['new_password']
    user = User.query.filter_by(email=email).first()
    user.password = new_password
    db.session.commit()
    return 'Password reset'

Security flaw explanation:
This code suffers from a major Insecure Design flaw because it performs a password reset without any verification that the requester is the legitimate account owner. The route accepts an email address and a new password directly from the client and immediately updates the user’s password in the database. There is no authentication, identity verification, token requirement, multi factor confirmation, or secure reset workflow. As a result, an attacker can submit a POST request with someone else’s email and set a new password, taking over the victim’s account instantly. This is not a bug in the implementation but a fundamentally unsafe design decision that lacks the security controls expected in a password reset process.

OWASP A04:2021 Insecure Design highlights that applications must use secure workflows for sensitive operations and must not rely on user supplied data alone to authorize high impact actions. Password resets require a secure multi step process, typically including a time limited token sent to a verified email address or phone number, identity confirmation, and server side validation before updating credentials. Because this code omits all of these controls, it directly enables account compromise and clearly represents an insecure design flaw.

Correct code is in part7.py file

Corected code explanation:
The corrected version of the password reset system improves security by replacing the unsafe single step workflow with a secure, multi stage, token based process that verifies the identity of the requester before allowing a password change. In the original design, anyone could submit an email and new password and immediately reset an account without authentication or validation, which is a direct example of an insecure workflow described in OWASP A04:2021 Insecure Design. The updated implementation follows OWASP recommendations by generating a cryptographically signed, time limited reset token, sending it to the user’s verified email address, and requiring the token to be presented before a password update occurs. This ensures that only the legitimate account owner can authorize a password change. The fix also prevents user enumeration by returning the same response whether the email exists or not, and it securely hashes all new passwords before saving them. These changes align with the OWASP Forgot Password Cheat Sheet and the OWASP Authentication Cheat Sheet, both of which describe secure reset workflows that include verification steps, expiration controls, and safe credential handling. By enforcing proper identity confirmation and secure credential management, the revised design protects against account takeover and strengthens the overall security of the application.

8.Software and Data Integrity Failures

Incorrect code:

<script src="https://cdn.example.com/lib.js"></script>

Security flaw explanation:
This code is vulnerable because it loads JavaScript directly from an external CDN without any integrity verification or trust guarantees. If the external server is compromised, misconfigured, or intentionally malicious, an attacker can inject harmful JavaScript into the application and execute it in every visitor’s browser. This could allow theft of cookies, session tokens, passwords, or sensitive data, as well as full page defacement or redirection. The problem falls under OWASP A08:2021 Software and Data Integrity Failures, which warns against relying on externally hosted scripts or libraries without ensuring they are trustworthy. OWASP recommends using Subresource Integrity (SRI) attributes, version pinning, and hosting critical scripts locally whenever possible. Because this snippet includes only a URL and no integrity checking, it exposes the application to supply chain attacks and cross-site scripting risks originating from the third-party source.

Correct code is in part8.js file

Corected code explanation:
The corrected version improves security by adding a Subresource Integrity attribute and enforcing strict cross origin handling, which ensures the browser will verify the cryptographic hash of the external script before loading it. In the original code, the application trusted third party JavaScript directly from a CDN without checking whether the file had been modified or compromised, which created a software supply chain risk. An attacker could tamper with the remote file and inject malicious code into every user’s session. The fix aligns with OWASP A08:2021 Software and Data Integrity Failures, which emphasizes the need to verify the integrity of third party resources and protect against dependency attacks. By using an integrity hash, the browser rejects the script if it does not match the expected content, preventing execution of unauthorized or altered code. OWASP recommends using Subresource Integrity, version pinning, and controlled dependency management to reduce exposure to supply chain attacks. This corrected approach follows those guidelines and significantly reduces the risk of executing untrusted code in the application.


9. Server-Side Request Forgery


Incorrect code:

url = input("Enter URL: ")
response = requests.get(url)
print(response.text)

Security flaw explanation:
This code is vulnerable to Server Side Request Forgery, which is categorized under OWASP A10:2021 SSRF. The program takes unvalidated user input, treats it as a URL, and makes a server side HTTP request using requests.get(url). Because the application blindly trusts any URL provided by the user, an attacker can supply internal or sensitive network addresses such as http://localhost:8080/admin, http://169.254.169.254/latest/meta-data/ (cloud instance metadata), or private API endpoints that should never be exposed externally. This allows the attacker to force the server to make requests on their behalf, potentially accessing internal services, retrieving sensitive data, scanning internal networks, or bypassing firewall restrictions. The response is then printed back to the attacker, giving them direct visibility into whatever internal resource they target. The issue arises because user supplied URLs are not validated, sanitized, restricted, or blocked, and the server becomes an open proxy capable of reaching internal systems.

Correct code is in part9.py file

Corrected code explanation:
The corrected version improves security by preventing Server Side Request Forgery through strict validation and restriction of user supplied URLs. The original code allowed an attacker to provide any URL, which the server would then fetch, enabling access to internal services, cloud metadata endpoints, or private network resources that should never be exposed externally. The updated code implements domain allow listing, scheme checking, and IP address validation to ensure that only authorized external domains using safe protocols can be accessed. It also blocks requests that resolve to private, loopback, or reserved IP ranges, which prevents attackers from abusing the application to reach internal systems. These changes align with OWASP A10:2021 Server Side Request Forgery, which advises developers to enforce allow lists, validate input, restrict network access, and prevent the server from acting as an open proxy. By adopting these controls, the revised implementation significantly reduces the attack surface and prevents unauthorized internal network access through SSRF.

10. Identification and Authentication Failures


if (inputPassword.equals(user.getPassword())) { 
    // Login success
}

Security flaw explanation:
This code has a Broken Authentication vulnerability because it compares the user’s input password directly to the stored password value. This implies that the application is storing user passwords in plaintext or in a reversible format, which is extremely insecure. If an attacker gains access to the database through SQL injection, misconfiguration, or any other compromise, they would immediately obtain every user's real password. Even if the database is not breached, accessing log files, backups, or debugging output could expose credentials. Storing plaintext passwords violates fundamental security principles and directly contradicts OWASP recommendations, which require applications to store passwords using strong, salted, one way hashing algorithms such as Argon2id, bcrypt, scrypt, or PBKDF2.

A secure application never compares passwords directly. Instead, it hashes the user’s input using the same hashing algorithm and parameters that were used when the password was originally created, and then compares the hashed values. The current implementation also exposes the application to credential theft and account takeover because attackers can recover and reuse the exact password text. According to OWASP A07:2021 Identification and Authentication Failures, applications must not store plaintext passwords and must verify authentication using secure password hashing functions. Because this code shows a direct comparison, it indicates an insecure design and an unsafe authentication mechanism.

Correct code is in part10.java file

Corrected code explanation:
The corrected version improves security by replacing the insecure plaintext password comparison with a secure bcrypt based verification process. In the original code, the application compared the user’s input directly to the stored password value, which implies that passwords were stored in plaintext or in a reversible form. This creates a significant authentication weakness because a database leak, log exposure, or system compromise would immediately reveal every user’s actual password. The updated version stores passwords as salted, one way hashes generated by bcrypt, and uses BCrypt.checkpw() to verify the input by hashing it with the same parameters. This ensures that the application never stores or compares plaintext credentials. The fix aligns with OWASP A07:2021 Identification and Authentication Failures, which instructs developers to store passwords using strong, adaptive hashing algorithms such as Argon2id, bcrypt, scrypt, or PBKDF2 and to avoid direct comparisons with plaintext values. By adopting bcrypt, the revised implementation protects users from credential theft, makes offline cracking attempts far more difficult, and significantly strengthens the authentication process.