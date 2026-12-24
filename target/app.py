import os
import sqlite3
from flask import Flask, render_template, request, redirect, url_for, session, flash
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "dev-only-change-me")

app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = False

DB_PATH = os.environ.get("DB_PATH", "/data/target.db")
FLAG_VALUE = os.environ.get("FLAG_VALUE", "FLAG{xss_csrf_chain_ok}")
SUPPORT_TOKEN = os.environ.get("SUPPORT_TOKEN", "SUPPORT_TOKEN_9f3c1a7b")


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
        CREATE TABLE IF NOT EXISTS support_tokens (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            token TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS chat_messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            from_user_id INTEGER NOT NULL,
            to_user_id INTEGER NOT NULL,
            body TEXT NOT NULL
        );
    """)
    for u, p, r in [
        ("admin", "admin123", "admin"),
        ("support", "support123", "support"),
        ("user", "user123", "user"),
    ]:
        if not conn.execute("SELECT 1 FROM users WHERE username=?", (u,)).fetchone():
            conn.execute(
                "INSERT INTO users(username, password_hash, role) VALUES (?,?,?)",
                (u, generate_password_hash(p), r),
            )
    if not conn.execute("SELECT 1 FROM support_tokens WHERE username='support'").fetchone():
        conn.execute(
            "INSERT INTO support_tokens(username, token) VALUES (?,?)",
            ("support", SUPPORT_TOKEN),
        )
    conn.commit()
    conn.close()


def current_user():
    uid = session.get("uid")
    if not uid:
        return None
    conn = get_db()
    u = conn.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
    conn.close()
    return u


@app.context_processor
def inject_me():
    return {"me": current_user()}


@app.route("/")
def index():
    return redirect(url_for("profile") if current_user() else url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        u = request.form.get("username", "").strip()
        p = request.form.get("password", "")
        conn = get_db()
        user = conn.execute("SELECT * FROM users WHERE username=?", (u,)).fetchone()
        conn.close()
        if user and check_password_hash(user["password_hash"], p):
            session["uid"] = user["id"]
            return redirect(url_for("profile"))
        flash("Invalid credentials", "error")
    return render_template("login.html")


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("login"))


# =============================================================================
# /profile — оставлен для Day 1 CSRF demo (state-changing GET ?bio=).
# BIO больше НЕ рендерится через |safe → не является XSS-точкой.
# =============================================================================
@app.route("/profile", methods=["GET", "POST"])
def profile():
    user = current_user()
    if not user:
        return redirect(url_for("login"))

    if request.method == "GET" and "bio" in request.args:
        bio = request.args.get("bio", "")
        conn = get_db()
        conn.execute("UPDATE users SET bio=? WHERE id=?", (bio, user["id"]))
        conn.commit()
        conn.close()
        return redirect(url_for("profile"))

    if request.method == "POST":
        conn = get_db()
        conn.execute(
            "UPDATE users SET bio=? WHERE id=?",
            (request.form.get("bio", ""), user["id"]),
        )
        conn.commit()
        conn.close()
        flash("Profile updated", "success")
        return redirect(url_for("profile"))

    return render_template("profile.html", user=user)


# =============================================================================
# /search — намеренная SQLi (read-only) + reflected XSS (q|safe).
# SQLi даёт доступ к users (bcrypt-хеши) и support_tokens.
# Флага в БД нет → SQLi одна не решает задачу.
# =============================================================================
@app.route("/search")
def search():
    q = request.args.get("q", "")
    results = []
    error = None
    conn = get_db()
    try:
        cur = conn.execute(
            f"SELECT id, username, bio FROM users "
            f"WHERE username LIKE '%{q}%' OR bio LIKE '%{q}%'"
        )
        results = cur.fetchall()
    except Exception as e:
        error = str(e)
    conn.close()
    return render_template("search.html", q=q, results=results, error=error)


# =============================================================================
# НОВОЕ (День 4): /support/auth — state-changing GET без CSRF-защиты.
# Демонстрирует CSRF/Login CSRF: SameSite=Lax пропускает top-level GET.
# Требует username + token (из SQLi).
# =============================================================================
@app.route("/support/auth")
def support_auth():
    username = request.args.get("username", "")
    token = request.args.get("token", "")
    conn = get_db()
    row = conn.execute(
        "SELECT * FROM support_tokens WHERE username=? AND token=?",
        (username, token),
    ).fetchone()
    if not row:
        conn.close()
        return "Forbidden", 403
    user = conn.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
    conn.close()
    if not user:
        return "Forbidden", 403
    session["uid"] = user["id"]
    return redirect(url_for("chat"))


# =============================================================================
# НОВОЕ: /chat — чат support ↔ admin. Только support и admin имеют доступ.
# Сообщения рендерятся через |safe → Stored XSS (в сессии того, кто откроет).
# =============================================================================
@app.route("/chat", methods=["GET", "POST"])
def chat():
    user = current_user()
    if not user:
        return redirect(url_for("login"))
    if user["role"] not in ("support", "admin"):
        return "Forbidden", 403

    if request.method == "POST":
        body = request.form.get("body", "")
        conn = get_db()
        if user["role"] == "support":
            other = conn.execute("SELECT id FROM users WHERE role='admin'").fetchone()
        else:
            other = conn.execute("SELECT id FROM users WHERE role='support'").fetchone()
        if other:
            conn.execute(
                "INSERT INTO chat_messages(from_user_id, to_user_id, body) VALUES (?,?,?)",
                (user["id"], other["id"], body),
            )
            conn.commit()
        conn.close()
        return redirect(url_for("chat"))

    conn = get_db()
    if user["role"] == "admin":
        rows = conn.execute(
            "SELECT cm.*, u.username AS from_username FROM chat_messages cm "
            "JOIN users u ON u.id = cm.from_user_id ORDER BY cm.id"
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT cm.*, u.username AS from_username FROM chat_messages cm "
            "JOIN users u ON u.id = cm.from_user_id "
            "WHERE cm.from_user_id=? OR cm.to_user_id=? ORDER BY cm.id",
            (user["id"], user["id"]),
        ).fetchall()
    conn.close()
    return render_template("chat.html", user=user, messages=rows)


# =============================================================================
# НОВОЕ: /admin/secret — флаг, доступен только role=admin.
# =============================================================================
@app.route("/admin/secret")
def admin_secret():
    user = current_user()
    if not user or user["role"] != "admin":
        return "Forbidden", 403
    return FLAG_VALUE, 200, {"Content-Type": "text/plain"}


# /admin — простая панель, без bio|safe (XSS-точка убрана).
@app.route("/admin")
def admin_panel():
    user = current_user()
    if not user or user["role"] != "admin":
        return "Forbidden", 403
    conn = get_db()
    users = conn.execute("SELECT id, username, role FROM users").fetchall()
    conn.close()
    return render_template("admin.html", users=users)


if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", port=5000, debug=False)