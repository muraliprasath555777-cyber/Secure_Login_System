from flask import Flask, request, redirect, url_for, session, render_template_string
from flask_bcrypt import Bcrypt
import sqlite3
import os

app = Flask(__name__)

# Secret key for secure sessions
app.secret_key = os.environ.get("SECRET_KEY", "change-this-secret-key")

# Session security settings
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

bcrypt = Bcrypt(app)

DATABASE = "users.db"


# ---------------- DATABASE ----------------

def get_db():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()

    conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL
        )
    """)

    conn.commit()
    conn.close()


# ---------------- HTML STYLE ----------------

BASE_STYLE = """
<style>
    * {
        box-sizing: border-box;
        font-family: Arial, sans-serif;
    }

    body {
        margin: 0;
        background: #0f172a;
        color: white;
        min-height: 100vh;
        display: flex;
        justify-content: center;
        align-items: center;
    }

    .container {
        width: 400px;
        background: #1e293b;
        padding: 35px;
        border-radius: 15px;
        box-shadow: 0 10px 30px rgba(0,0,0,0.4);
    }

    h1 {
        text-align: center;
        margin-bottom: 25px;
    }

    label {
        display: block;
        margin-top: 15px;
        margin-bottom: 7px;
    }

    input {
        width: 100%;
        padding: 12px;
        border: none;
        border-radius: 8px;
        background: #334155;
        color: white;
        font-size: 15px;
    }

    button {
        width: 100%;
        padding: 12px;
        margin-top: 22px;
        border: none;
        border-radius: 8px;
        background: #2563eb;
        color: white;
        font-size: 16px;
        cursor: pointer;
    }

    button:hover {
        background: #1d4ed8;
    }

    .link {
        text-align: center;
        margin-top: 20px;
    }

    a {
        color: #60a5fa;
        text-decoration: none;
    }

    .message {
        padding: 10px;
        margin-bottom: 15px;
        background: #7f1d1d;
        border-radius: 8px;
        text-align: center;
    }

    .success {
        background: #14532d;
    }

    .dashboard {
        text-align: center;
    }

    .logout {
        display: block;
        margin-top: 20px;
        padding: 12px;
        background: #dc2626;
        color: white;
        border-radius: 8px;
    }
</style>
"""


# ---------------- HOME ----------------

@app.route("/")
def home():

    if "username" in session:
        return redirect(url_for("dashboard"))

    return render_template_string(BASE_STYLE + """
    <div class="container">
        <h1>🔐 Secure Login System</h1>

        <p style="text-align:center;">
            Secure authentication using Flask and bcrypt
        </p>

        <button onclick="location.href='/login'">
            Login
        </button>

        <button onclick="location.href='/register'">
            Create Account
        </button>
    </div>
    """)


# ---------------- REGISTER ----------------

@app.route("/register", methods=["GET", "POST"])
def register():

    message = ""

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        # Basic input validation
        if not username or not password:
            message = "Username and password are required."

        elif len(username) < 3:
            message = "Username must contain at least 3 characters."

        elif len(username) > 30:
            message = "Username is too long."

        elif len(password) < 8:
            message = "Password must contain at least 8 characters."

        else:
            # Hash password using bcrypt
            password_hash = bcrypt.generate_password_hash(
                password
            ).decode("utf-8")

            try:
                conn = get_db()

                # Parameterized SQL prevents SQL injection
                conn.execute(
                    "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                    (username, password_hash)
                )

                conn.commit()
                conn.close()

                return redirect(url_for("login"))

            except sqlite3.IntegrityError:
                message = "Username already exists."

    return render_template_string(BASE_STYLE + """
    <div class="container">
        <h1>📝 Register</h1>

        {% if message %}
            <div class="message">{{ message }}</div>
        {% endif %}

        <form method="POST">

            <label>Username</label>
            <input
                type="text"
                name="username"
                maxlength="30"
                required
            >

            <label>Password</label>
            <input
                type="password"
                name="password"
                minlength="8"
                required
            >

            <button type="submit">
                Create Account
            </button>

        </form>

        <div class="link">
            Already have an account?
            <a href="/login">Login</a>
        </div>
    </div>
    """, message=message)


# ---------------- LOGIN ----------------

@app.route("/login", methods=["GET", "POST"])
def login():

    message = ""

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if not username or not password:
            message = "Username and password are required."

        else:
            conn = get_db()

            # Parameterized query prevents SQL injection
            user = conn.execute(
                "SELECT * FROM users WHERE username = ?",
                (username,)
            ).fetchone()

            conn.close()

            if user and bcrypt.check_password_hash(
                user["password_hash"],
                password
            ):
                # Store only username in session
                session["username"] = user["username"]

                return redirect(url_for("dashboard"))

            else:
                message = "Invalid username or password."

    return render_template_string(BASE_STYLE + """
    <div class="container">
        <h1>🔐 Login</h1>

        {% if message %}
            <div class="message">{{ message }}</div>
        {% endif %}

        <form method="POST">

            <label>Username</label>
            <input
                type="text"
                name="username"
                maxlength="30"
                required
            >

            <label>Password</label>
            <input
                type="password"
                name="password"
                required
            >

            <button type="submit">
                Login
            </button>

        </form>

        <div class="link">
            Don't have an account?
            <a href="/register">Register</a>
        </div>
    </div>
    """, message=message)


# ---------------- DASHBOARD ----------------

@app.route("/dashboard")
def dashboard():

    if "username" not in session:
        return redirect(url_for("login"))

    return render_template_string(BASE_STYLE + """
    <div class="container dashboard">

        <h1>✅ Login Successful</h1>

        <h2>Welcome, {{ username }}!</h2>

        <p>
            You are successfully authenticated.
        </p>

        <p>
            Your password is stored securely using bcrypt hashing.
        </p>

        <a class="logout" href="/logout">
            Logout
        </a>

    </div>
    """, username=session["username"])


# ---------------- LOGOUT ----------------

@app.route("/logout")
def logout():

    session.clear()

    return redirect(url_for("home"))


# ---------------- START APPLICATION ----------------

if __name__ == "__main__":

    init_db()

    print("=" * 60)
    print("SECURE LOGIN SYSTEM")
    print("=" * 60)
    print("Server starting...")
    print("Open: http://127.0.0.1:5000")
    print("=" * 60)

    app.run(debug=True)