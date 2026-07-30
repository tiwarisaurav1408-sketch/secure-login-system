# secure-login-system
import os
import sqlite3
from flask import Flask, render_template, request, redirect, url_for, session, flash
from flask_bcrypt import Bcrypt
from flask_wtf import CSRFProtect
from functools import wraps

app = Flask(__name__)

# -------------------------------------------------
# Configuration
# -------------------------------------------------

app.config["SECRET_KEY"] = os.environ.get(
    "SECRET_KEY",
    "change-this-secret-key-in-production"
)

app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

# Enable this when using HTTPS
# app.config["SESSION_COOKIE_SECURE"] = True

bcrypt = Bcrypt(app)
csrf = CSRFProtect(app)

DATABASE = "users.db"


# -------------------------------------------------
# Database
# -------------------------------------------------

def get_db():
    connection = sqlite3.connect(DATABASE)
    connection.row_factory = sqlite3.Row
    return connection


def init_db():
    connection = get_db()

    connection.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            email TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL
        )
    """)

    connection.commit()
    connection.close()


# -------------------------------------------------
# Validation
# -------------------------------------------------

def validate_password(password):
    if len(password) < 8:
        return False

    if not any(char.isupper() for char in password):
        return False

    if not any(char.islower() for char in password):
        return False

    if not any(char.isdigit() for char in password):
        return False

    return True


def validate_username(username):
    if not username:
        return False

    if len(username) < 3 or len(username) > 30:
        return False

    return username.replace("_", "").isalnum()


# -------------------------------------------------
# Login Required Decorator
# -------------------------------------------------

def login_required(function):
    @wraps(function)
    def wrapper(*args, **kwargs):

        if "user_id" not in session:
            flash("Please login first.")
            return redirect(url_for("login"))

        return function(*args, **kwargs)

    return wrapper


# -------------------------------------------------
# Home
# -------------------------------------------------

@app.route("/")
def home():

    if "user_id" in session:
        return redirect(url_for("dashboard"))

    return redirect(url_for("login"))


# -------------------------------------------------
# Registration
# -------------------------------------------------

@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()

        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        # Basic validation
        if not validate_username(username):
            flash(
                "Username must be 3-30 characters and contain "
                "letters, numbers, or underscores."
            )
            return redirect(url_for("register"))

        if "@" not in email or len(email) > 100:
            flash("Please enter a valid email address.")
            return redirect(url_for("register"))

        if not validate_password(password):
            flash(
                "Password must contain at least 8 characters, "
                "one uppercase letter, one lowercase letter, "
                "and one number."
            )
            return redirect(url_for("register"))

        if password != confirm_password:
            flash("Passwords do not match.")
            return redirect(url_for("register"))

        connection = get_db()

        try:

            # Check existing user
            existing_user = connection.execute(
                "SELECT id FROM users WHERE username = ? OR email = ?",
                (username, email)
            ).fetchone()

            if existing_user:
                flash("Username or email already exists.")
                return redirect(url_for("register"))

            # Hash password using bcrypt
            password_hash = bcrypt.generate_password_hash(
                password
            ).decode("utf-8")

            # Parameterized query prevents SQL injection
            connection.execute(
                """
                INSERT INTO users (username, email, password_hash)
                VALUES (?, ?, ?)
                """,
                (username, email, password_hash)
            )

            connection.commit()

            flash("Registration successful. Please login.")
            return redirect(url_for("login"))

        finally:
            connection.close()

    return render_template("register.html")


# -------------------------------------------------
# Login
# -------------------------------------------------

@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if not username or not password:
            flash("Username and password are required.")
            return redirect(url_for("login"))

        connection = get_db()

        try:

            # Parameterized query
            user = connection.execute(
                """
                SELECT id, username, password_hash
                FROM users
                WHERE username = ?
                """,
                (username,)
            ).fetchone()

        finally:
            connection.close()

        if user and bcrypt.check_password_hash(
            user["password_hash"],
            password
        ):

            # Clear old session data
            session.clear()

            # Store only required information
            session["user_id"] = user["id"]
            session["username"] = user["username"]

            flash("Login successful.")
            return redirect(url_for("dashboard"))

        flash("Invalid username or password.")

    return render_template("login.html")


# -------------------------------------------------
# Dashboard
# -------------------------------------------------

@app.route("/dashboard")
@login_required
def dashboard():

    return render_template(
        "dashboard.html",
        username=session.get("username")
    )


# -------------------------------------------------
# Logout
# -------------------------------------------------

@app.route("/logout")
@login_required
def logout():

    session.clear()

    flash("You have been logged out.")

    return redirect(url_for("login"))


# -------------------------------------------------
# Run Application
# -------------------------------------------------

if __name__ == "__main__":

    init_db()

    app.run(
        debug=True
    )
