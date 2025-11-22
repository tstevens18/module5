import bcrypt

def hash_password(password: str) -> str:
    # Generate a random salt and hash the password
    salt = bcrypt.gensalt()       # Includes cost/work factor
    hashed = bcrypt.hashpw(password.encode(), salt)
    return hashed.decode()
