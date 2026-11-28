"""
Security Practice Lab - A deliberately vulnerable Flask app for learning
cybersecurity fundamentals, with a built-in rule-based AI tutor.

RUN LOCALLY ONLY. Do not expose this to the public internet or a shared
network - it contains intentional vulnerabilities for learning purposes.

Challenges:
  1. SQL Injection  - vulnerable login form
  2. Stored XSS     - vulnerable comment box
  3. Broken Auth    - predictable session tokens / no server-side checks

Each challenge has a "vulnerable" mode and a "fixed" mode you can toggle,
so you can see the exploit, then see (and study) the fix.
"""

import os
import re
import sqlite3
import hashlib
import secrets
from flask import Flask, g, request, render_template, redirect, url_for, session, jsonify

APP_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(APP_DIR, "lab.db")

app = Flask(__name__)
app.secret_key = secrets.token_hex(16)  # fine for a local practice app


# ---------------------------------------------------------------------------
# Database setup
# ---------------------------------------------------------------------------

def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(exception=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    fresh = not os.path.exists(DB_PATH)
    db = sqlite3.connect(DB_PATH)
    db.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            is_admin INTEGER DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS comments (
            id INTEGER PRIMARY KEY,
            author TEXT NOT NULL,
            body TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS sessions (
            token TEXT PRIMARY KEY,
            username TEXT NOT NULL
        );
        """
    )
    if fresh:
        # Seed data. Note: plaintext password storage here is ALSO part of
        # the broken-auth lesson - see challenge 3.
        db.execute(
            "INSERT INTO users (username, password, is_admin) VALUES (?, ?, ?)",
            ("alice", "sunshine1", 0),
        )
        db.execute(
            "INSERT INTO users (username, password, is_admin) VALUES (?, ?, ?)",
            ("admin", "correct-horse-battery-staple", 1),
        )
        db.execute(
            "INSERT INTO comments (author, body) VALUES (?, ?)",
            ("alice", "Just getting started with this lab, excited!"),
        )
        db.commit()
    db.close()


# ---------------------------------------------------------------------------
# Tutor: rule-based hint engine (no internet / API required)
# ---------------------------------------------------------------------------
# Each challenge has staged hints. The tutor never just hands over the
# answer immediately - it nudges, then explains, then (only if you ask
# again) gives the concrete payload. After you find the bug, "explain"
# mode teaches why it works and how the fixed version prevents it.

TUTOR = {
    "sqli": {
        "title": "SQL Injection - Login Form",
        "stages": [
            "Try logging in with the username 'admin' and literally any password. Watch how the query is built - does the app treat your input as data, or as part of the command?",
            "The login query is built by gluing your input directly into a SQL string. If you can make the WHERE clause always evaluate to true, or comment out the password check entirely, you're in.",
            "A single quote (') often breaks a query enough to show you an error - that's a strong signal of injection. From there, try closing the string and adding a condition that's always true, then commenting out the rest of the line.",
            "Concrete payload to try in the username field: admin' -- \n(That closes the quoted string and comments out everything after it, including the password check.)",
        ],
        "explain": (
            "Why it worked: the vulnerable code builds SQL with Python string "
            "formatting, e.g. f\"SELECT * FROM users WHERE username='{username}' "
            "AND password='{password}'\". Anything you type becomes part of the "
            "command itself, not just a value. The payload admin'--  closes the "
            "quote early and turns -- into a SQL comment, deleting the password "
            "check.\n\n"
            "The fix: use parameterized queries (?, placeholders) so the "
            "database driver always treats your input as data, never as code. "
            "Check the fixed version's source - same logic, one structural "
            "change, vulnerability gone."
        ),
    },
    "xss": {
        "title": "Stored XSS - Comment Box",
        "stages": [
            "Post a comment and look at how it's displayed afterward. Does the app show your text exactly as you typed it, including any HTML tags?",
            "If HTML tags in your comment get rendered instead of shown as plain text, the app isn't escaping output. That means you can inject a <script> tag that runs in other visitors' browsers.",
            "Try posting a comment containing: <script>alert('xss')</script>\nIf you see a popup when the page reloads, you've confirmed stored XSS - your script is now permanently saved and runs for anyone who views that comment.",
        ],
        "explain": (
            "Why it worked: the vulnerable template inserts your comment "
            "directly into the page's HTML without escaping special "
            "characters, so <script> tags you submit are treated as real "
            "markup instead of as text.\n\n"
            "The fix: escape user-provided content before rendering it (Jinja2 "
            "does this automatically unless you explicitly mark something "
            "safe). The fixed version never disables that auto-escaping - "
            "compare the two templates side by side."
        ),
    },
    "authn": {
        "title": "Broken Authentication - Session Tokens",
        "stages": [
            "Log in as alice and look at the session token or cookie you're given. Log out, log in again. Does anything about the token look predictable or guessable?",
            "The vulnerable version issues tokens as a simple hash of the username with no secret key and no randomness - the same input always gives the same token, and there's no server-side expiry check.",
            "Try computing md5('admin') yourself and setting that as your session cookie value without ever submitting admin's password. If the server accepts it, authentication is broken.",
        ],
        "explain": (
            "Why it worked: the vulnerable token is a deterministic hash with "
            "no secret and no randomness, so anyone who can guess the "
            "username can derive a valid-looking token offline - no password "
            "needed. There's also no real server-side session store checking "
            "that the token was ever legitimately issued.\n\n"
            "The fix: generate session tokens with a cryptographically secure "
            "random generator (secrets.token_hex), store issued tokens "
            "server-side, and verify every request's token against that "
            "store rather than recomputing it from guessable data."
        ),
    },
}


@app.route("/api/tutor/<challenge>")
def tutor_hint(challenge):
    data = TUTOR.get(challenge)
    if not data:
        return jsonify({"error": "unknown challenge"}), 404
    stage = int(request.args.get("stage", 0))
    want_explain = request.args.get("explain") == "1"
    if want_explain:
        return jsonify({"title": data["title"], "message": data["explain"], "final": True})
    stages = data["stages"]
    stage = max(0, min(stage, len(stages) - 1))
    return jsonify({
        "title": data["title"],
        "message": stages[stage],
        "stage": stage,
        "has_more": stage < len(stages) - 1,
    })


# ---------------------------------------------------------------------------
# Home
# ---------------------------------------------------------------------------

@app.route("/")
def home():
    return render_template("home.html")


# ---------------------------------------------------------------------------
# Challenge 1: SQL Injection
# ---------------------------------------------------------------------------

@app.route("/sqli", methods=["GET"])
def sqli_page():
    mode = request.args.get("mode", "vulnerable")
    return render_template("sqli.html", mode=mode, result=None)


@app.route("/sqli/login", methods=["POST"])
def sqli_login():
    mode = request.form.get("mode", "vulnerable")
    username = request.form.get("username", "")
    password = request.form.get("password", "")
    db = get_db()

    if mode == "vulnerable":
        # INTENTIONALLY VULNERABLE: string-built query. Do not copy this
        # pattern into real code.
        query = f"SELECT * FROM users WHERE username='{username}' AND password='{password}'"
        try:
            cur = db.execute(query)
            row = cur.fetchone()
            executed_query = query
        except sqlite3.OperationalError as e:
            row = None
            executed_query = f"{query}   <-- SQL ERROR: {e}"
    else:
        # Fixed: parameterized query.
        query = "SELECT * FROM users WHERE username=? AND password=?"
        cur = db.execute(query, (username, password))
        row = cur.fetchone()
        executed_query = "SELECT * FROM users WHERE username=? AND password=?  (params bound safely, not shown)"

    if row:
        result = {"success": True, "user": dict(row), "query": executed_query}
    else:
        result = {"success": False, "query": executed_query}

    return render_template("sqli.html", mode=mode, result=result)


# ---------------------------------------------------------------------------
# Challenge 2: Stored XSS
# ---------------------------------------------------------------------------

@app.route("/xss", methods=["GET"])
def xss_page():
    mode = request.args.get("mode", "vulnerable")
    db = get_db()
    comments = db.execute("SELECT author, body FROM comments ORDER BY id DESC").fetchall()
    return render_template("xss.html", mode=mode, comments=comments)


@app.route("/xss/post", methods=["POST"])
def xss_post():
    mode = request.form.get("mode", "vulnerable")
    author = request.form.get("author", "anon")[:50]
    body = request.form.get("body", "")
    db = get_db()
    db.execute("INSERT INTO comments (author, body) VALUES (?, ?)", (author, body))
    db.commit()
    return redirect(url_for("xss_page", mode=mode))


# ---------------------------------------------------------------------------
# Challenge 3: Broken Authentication
# ---------------------------------------------------------------------------

def weak_token(username: str) -> str:
    # INTENTIONALLY WEAK: deterministic, no secret, no randomness.
    return hashlib.md5(username.encode()).hexdigest()


ISSUED_TOKENS = {}  # token -> username, used only by the "fixed" mode


@app.route("/authn", methods=["GET"])
def authn_page():
    mode = request.args.get("mode", "vulnerable")
    current_user = None
    token = request.cookies.get("session_token", "")

    if mode == "vulnerable":
        if token:
            # Vulnerable check: just recompute the hash for any username
            # claimed... but here we instead check it against all known
            # users, which is exactly the flaw: no server-side record of
            # who we *actually* issued a token to.
            db = get_db()
            for row in db.execute("SELECT username FROM users"):
                if weak_token(row["username"]) == token:
                    current_user = row["username"]
                    break
    else:
        if token in ISSUED_TOKENS:
            current_user = ISSUED_TOKENS[token]

    return render_template("authn.html", mode=mode, current_user=current_user, your_token=token)


@app.route("/authn/login", methods=["POST"])
def authn_login():
    mode = request.form.get("mode", "vulnerable")
    username = request.form.get("username", "")
    password = request.form.get("password", "")
    db = get_db()
    row = db.execute(
        "SELECT * FROM users WHERE username=? AND password=?", (username, password)
    ).fetchone()

    resp = redirect(url_for("authn_page", mode=mode))
    if row:
        if mode == "vulnerable":
            token = weak_token(username)
        else:
            token = secrets.token_hex(24)
            ISSUED_TOKENS[token] = username
        resp.set_cookie("session_token", token)
    return resp


@app.route("/authn/set_token", methods=["POST"])
def authn_set_token():
    """Lets you manually set a forged token to demonstrate the exploit."""
    mode = request.form.get("mode", "vulnerable")
    forged = request.form.get("forged_token", "")
    resp = redirect(url_for("authn_page", mode=mode))
    resp.set_cookie("session_token", forged)
    return resp


@app.route("/authn/logout", methods=["POST"])
def authn_logout():
    mode = request.form.get("mode", "vulnerable")
    resp = redirect(url_for("authn_page", mode=mode))
    resp.delete_cookie("session_token")
    return resp


# Initialize the database for both direct execution and WSGI imports.
with app.app_context():
    init_db()


if __name__ == "__main__":
    print("\\nSecurity Practice Lab running at http://127.0.0.1:5000")
    print("For use on your own device only - do not expose to a network.\\n")
    # Debug mode is disabled to avoid exposing an interactive debugger.
    app.run(host="127.0.0.1", port=5000, debug=False)
