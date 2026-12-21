import os, sqlite3
import secrets
from flask import Flask, render_template, request, redirect, url_for, session, flash, abort
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = False

@app.context_processor
def csrf_context():
    return {"csrf_token": csrf_token}

def csrf_token():
    token = session.get("csrf_token")
    if token is None:
        token = secrets.token_hex(32)
        session["csrf_token"] = token
    return token

@app.before_request
def protect_forms():
    if request.method not in {"GET", "HEAD", "OPTIONS"}:
        expected = session.get("csrf_token")
        supplied = request.form.get("csrf_token", "")
        if not expected or not secrets.compare_digest(expected.encode(), supplied.encode()):
            abort(400, description="Missing or invalid CSRF token.")

DB_PATH = os.environ.get("DB_PATH", "/data/target.db")

def get_db():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db()
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'user',
            bio TEXT NOT NULL DEFAULT ''
        );
        CREATE TABLE IF NOT EXISTS messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            body TEXT NOT NULL
        );
    """)
    for u, p, r in [("admin","admin123","admin"),("user","user123","user")]:
        if not conn.execute("SELECT 1 FROM users WHERE username=?", (u,)).fetchone():
            conn.execute("INSERT INTO users(username,password_hash,role) VALUES (?,?,?)",
                         (u, generate_password_hash(p), r))
    admin = conn.execute("SELECT id FROM users WHERE username='admin'").fetchone()
    if admin and not conn.execute("SELECT 1 FROM messages WHERE user_id=?", (admin["id"],)).fetchone():
        conn.execute("INSERT INTO messages(user_id,body) VALUES (?,?)",
                     (admin["id"], "FLAG{xss_csrf_chain_ok}"))
    conn.commit(); conn.close()

def current_user():
    uid = session.get("uid")
    if not uid: return None
    conn = get_db(); u = conn.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone(); conn.close()
    return u

@app.route("/")
def index():
    return redirect(url_for("profile") if current_user() else url_for("login"))

@app.route("/login", methods=["GET","POST"])
def login():
    if request.method == "POST":
        u = request.form.get("username","").strip()
        p = request.form.get("password","")
        conn = get_db(); user = conn.execute("SELECT * FROM users WHERE username=?", (u,)).fetchone(); conn.close()
        if user and check_password_hash(user["password_hash"], p):
            session.clear()
            session["uid"] = user["id"]
            return redirect(url_for("profile"))
        flash("Invalid credentials","error")
    return render_template("login.html")

@app.route("/logout", methods=["POST"])
def logout():
    session.clear(); return redirect(url_for("login"))

@app.route("/profile", methods=["GET","POST"])
def profile():
    user = current_user()
    if not user: return redirect(url_for("login"))
    if request.method == "POST":
        conn = get_db()
        conn.execute("UPDATE users SET bio=? WHERE id=?", (request.form.get("bio",""), user["id"]))
        conn.commit(); conn.close()
        flash("Profile updated","success")
        return redirect(url_for("profile"))
    return render_template("profile.html", user=user)

@app.route("/admin")
def admin():
    user = current_user()
    if not user or user["role"] != "admin": return "Forbidden", 403
    conn = get_db()
    users = conn.execute("SELECT id,username,role,bio FROM users").fetchall()
    msgs = conn.execute("SELECT * FROM messages").fetchall()
    conn.close()
    return render_template("admin.html", users=users, messages=msgs)

@app.route("/inbox")
def inbox():
    user = current_user()
    if not user: return redirect(url_for("login"))
    conn = get_db(); msgs = conn.execute("SELECT * FROM messages WHERE user_id=?", (user["id"],)).fetchall(); conn.close()
    return render_template("inbox.html", messages=msgs)

if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", port=5000, debug=False)
