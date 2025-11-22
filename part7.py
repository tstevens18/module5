from flask import Flask, request, jsonify
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash
from itsdangerous import URLSafeTimedSerializer

app = Flask(__name__)
app.config['SECRET_KEY'] = "CHANGE_THIS_SECRET_KEY"
app.config['SQLALCHEMY_DATABASE_URI'] = "sqlite:///users.db"

db = SQLAlchemy(app)
serializer = URLSafeTimedSerializer(app.config['SECRET_KEY'])



# User model for demonstration

class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password = db.Column(db.String(200), nullable=False)



# STEP 1: Request a password reset token

@app.route('/request-reset', methods=['POST'])
def request_reset():
    email = request.form.get('email')
    user = User.query.filter_by(email=email).first()

    # Always return same response to prevent user enumeration
    if not user:
        return jsonify({"message": "If the account exists, a reset link has been sent."})

    # Create a secure, signed token
    token = serializer.dumps(email, salt='password-reset-salt')

    reset_link = f"http://localhost:5000/reset-password/{token}"

    # In a real application, send this via email
    print("Password reset link:", reset_link)

    return jsonify({"message": "If the account exists, a reset link has been sent."})



# STEP 2: Use token to reset password

@app.route('/reset-password/<token>', methods=['POST'])
def reset_password(token):
    try:
        # Verify token and ensure it is less than 1 hour old
        email = serializer.loads(
            token,
            salt='password-reset-salt',
            max_age=3600
        )
    except Exception:
        return jsonify({"message": "Invalid or expired reset token"}), 400

    user = User.query.filter_by(email=email).first()
    if not user:
        return jsonify({"message": "Invalid user"}), 400

    new_password = request.form.get('new_password')

    # Always hash passwords before saving
    user.password = generate_password_hash(new_password)
    db.session.commit()

    return jsonify({"message": "Password has been reset securely"})



# Initialize DB for demonstration

@app.before_first_request
def create_tables():
    db.create_all()


# Run Flask app

if __name__ == '__main__':
    app.run(debug=True)
