from __future__ import annotations

import base64
import hmac
import os
import pickle
import secrets
import sqlite3
import subprocess
import urllib.request

from flask import Flask, g, redirect, render_template, request, session, url_for

DB_PATH = os.environ.get("VULNAPP_DB", "/tmp/vulnapp.db")
UPLOAD_DIR = "/app/storage"

app = Flask(__name__)
app.secret_key = os.environ.get("VULNAPP_SECRET", "dev-secret")


def db() -> sqlite3.Connection:
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def current_user():
    uid = session.get("uid")
    if uid is None:
        return None
    return db().execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()


@app.route("/", methods=["GET"])
def index():
    return render_template("index.html", user=current_user())


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        login_name = request.form.get("login", "")
        password = request.form.get("password", "")
        query = (
            "SELECT * FROM users WHERE login = '" + login_name + "'"
            " AND password_hash = '" + _weak_hash(password) + "'"
        )
        try:
            row = db().execute(query).fetchone()
        except sqlite3.Error:
            return render_template("login.html", error="Некоректні облікові дані або помилка входу"), 400
        if row:
            session["uid"] = row["id"]
            return redirect(url_for("documents"))
        error = "Невірний логін або пароль"
    return render_template("login.html", error=error)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("index"))


def _weak_hash(password: str) -> str:
    import hashlib
    return hashlib.md5(password.encode()).hexdigest()


@app.route("/documents")
def documents():
    user = current_user()
    if user is None:
        return redirect(url_for("login"))
    rows = db().execute("SELECT * FROM documents WHERE owner_id = ?", (user["id"],)).fetchall()
    return render_template("documents.html", user=user, documents=rows)


@app.route("/document/<int:doc_id>")
def document(doc_id: int):
    user = current_user()
    if user is None:
        return redirect(url_for("login"))
    row = db().execute("SELECT * FROM documents WHERE id = ?", (doc_id,)).fetchone()
    if row is None:
        return "Документ не знайдено", 404
    if row["owner_id"] != user["id"]:
        return "Доступ заборонено", 403
    comments = db().execute(
        "SELECT * FROM comments WHERE doc_id = ? ORDER BY id", (doc_id,)
    ).fetchall()
    return render_template("document.html", user=user, doc=row, doc_comments=comments)


@app.route("/search")
def search():
    query = request.args.get("q", "")
    rows = db().execute(
        "SELECT * FROM documents WHERE title LIKE ?", (f"%{query}%",)
    ).fetchall()
    return render_template("search.html", user=current_user(), q=query, documents=rows)


@app.route("/comment/<int:doc_id>", methods=["POST"])
def comment(doc_id: int):
    user = current_user()
    if user is None:
        return redirect(url_for("login"))
    text = request.form.get("text", "")
    db().execute(
        "INSERT INTO comments (doc_id, author_id, body) VALUES (?, ?, ?)",
        (doc_id, user["id"], text),
    )
    db().commit()
    return redirect(url_for("document", doc_id=doc_id))


def _get_csrf_token() -> str:
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_hex(32)
        session["csrf_token"] = token
    return token


@app.route("/profile", methods=["GET", "POST"])
def profile():
    user = current_user()
    if user is None:
        return redirect(url_for("login"))
    if request.method == "POST":
        expected = session.get("csrf_token", "")
        provided = request.form.get("csrf_token", "")
        if not expected or not provided or not hmac.compare_digest(provided, expected):
            return "Помилка перевірки CSRF-токена", 403
        db().execute(
            "UPDATE users SET full_name = ?, email = ? WHERE id = ?",
            (request.form.get("full_name", ""), request.form.get("email", ""), user["id"]),
        )
        db().commit()
        return redirect(url_for("profile"))
    return render_template("profile.html", user=user, csrf_token=_get_csrf_token())


@app.route("/download")
def download():
    name = request.args.get("name", "")
    base_dir = os.path.realpath(UPLOAD_DIR)
    if not name or os.path.isabs(name) or "\\" in name:
        return "Доступ заборонено", 403
    path = os.path.realpath(os.path.join(base_dir, name))
    if os.path.commonpath([base_dir, path]) != base_dir or path == base_dir:
        return "Доступ заборонено", 403
    try:
        with open(path, "rb") as fh:
            return fh.read(), 200, {"Content-Type": "text/plain; charset=utf-8"}
    except OSError:
        return "Файл не знайдено", 404


@app.route("/fetch")
def fetch():
    url = request.args.get("url", "")
    if not url:
        return "Вкажіть параметр url", 400
    try:
        with urllib.request.urlopen(url, timeout=3) as resp:
            return resp.read()[:4096], 200, {"Content-Type": "text/plain; charset=utf-8"}
    except Exception as exc:
        return f"Помилка запиту: {exc}", 502


@app.route("/prefs")
def prefs():
    raw = request.cookies.get("prefs")
    if not raw:
        return "Налаштування не задано", 200
    data = pickle.loads(base64.b64decode(raw))
    return f"Налаштування: {data}", 200


@app.route("/admin/users")
def admin_users():
    user = current_user()
    if user is None:
        return redirect(url_for("login"))
    if user["role"] != "admin":
        return "Доступ заборонено", 403
    rows = db().execute("SELECT id, login, full_name, email, role FROM users").fetchall()
    return render_template("admin_users.html", user=user, users=rows)


@app.route("/admin/ping")
def admin_ping():
    host = request.args.get("host", "127.0.0.1")
    out = subprocess.run(
        f"ping -c 1 {host}", shell=True, capture_output=True, text=True, timeout=5
    )
    return f"<pre>{out.stdout}{out.stderr}</pre>"


if __name__ == "__main__":
    if not os.path.exists(DB_PATH):
        from seed import seed
        seed(DB_PATH)
    app.run(host="0.0.0.0", port=5000, debug=False)
