import os
import sqlite3
import secrets
import hashlib
from datetime import datetime, timedelta, timezone
from functools import wraps

from flask import (
    Flask, request, redirect, session,
    jsonify, render_template_string, abort
)

app = Flask(__name__)

# ============================================================
# 🔐 HARDCODED LOGIN — ENV OVERRIDE DISABLED
# ============================================================
app.secret_key = "pandit-ji-secret-key-fixed-2025-xyz-abc-123"

ADMIN_USERNAME = "pandit-01@"
ADMIN_PASSWORD = "Pandit0099@"

DB_PATH = "licenses.db"


# -------- DATABASE --------

def get_db():
    db = sqlite3.connect(DB_PATH)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys=ON")
    return db


def init_db():
    with get_db() as db:
        db.execute("""
        CREATE TABLE IF NOT EXISTS licenses (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            key_hash TEXT UNIQUE NOT NULL,
            key_hint TEXT NOT NULL,
            expiry TEXT,
            status TEXT DEFAULT 'active',
            max_devices INTEGER DEFAULT 1,
            created TEXT NOT NULL
        )
        """)

        db.execute("""
        CREATE TABLE IF NOT EXISTS devices (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            license_id INTEGER NOT NULL,
            device_id TEXT NOT NULL,
            UNIQUE(license_id, device_id),
            FOREIGN KEY(license_id)
            REFERENCES licenses(id)
        )
        """)


def current_time():
    return datetime.now(timezone.utc)


def hash_key(key):
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


# -------- SECURITY / LOGIN --------

def csrf_token():
    if "_csrf" not in session:
        session["_csrf"] = secrets.token_urlsafe(32)
    return session["_csrf"]


def check_csrf():
    if request.form.get("_csrf") != session.get("_csrf"):
        abort(400, "Invalid request")


def admin_required(func):
    @wraps(func)
    def wrapper(*args, **kwargs):
        if not session.get("admin"):
            return redirect("/login")
        return func(*args, **kwargs)
    return wrapper


# -------- DESIGN --------

STYLE = """
<style>
* {box-sizing:border-box}
body {
    margin:0; padding:20px;
    background:#101827; color:white;
    font-family:Arial,sans-serif;
}
.container {max-width:1000px; margin:auto;}
.card {
    background:#1b2940; padding:20px;
    margin:15px 0; border-radius:12px;
}
h1 {color:#f6b84a}
input,select,button {
    padding:12px; margin:5px;
    border-radius:7px; border:1px solid #52627b;
}
input,select {background:#101827; color:white;}
button {
    background:#e94560; color:white;
    border:0; cursor:pointer; font-weight:bold;
}
table {width:100%; border-collapse:collapse;}
th,td {
    padding:10px;
    border-bottom:1px solid #52627b;
    text-align:left;
}
a {color:#8ecbff}
.key {overflow-wrap:anywhere; font-family:monospace;}
.scroll {overflow-x:auto;}
.green {color:#73e0a1}
.red {color:#ff8f8f}
</style>
"""


# -------- LOGIN PAGE --------

LOGIN_HTML = """
<!DOCTYPE html>
<html>
<head>
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Pandit Ji Login</title>
""" + STYLE + """
</head>
<body>
<div class="container">
<div class="card">
<h1>🔱 Pandit Ji Admin Login</h1>
{% if error %}<p class="red">{{error}}</p>{% endif %}
<form method="POST">
<input type="hidden" name="_csrf" value="{{csrf}}">
<input name="username" placeholder="Username" required>
<input name="password" type="password" placeholder="Password" required>
<button type="submit">Login</button>
</form>
</div>
</div>
</body>
</html>
"""


# -------- ADMIN PANEL --------

PANEL_HTML = """
<!DOCTYPE html>
<html>
<head>
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Pandit Ji License Manager</title>
""" + STYLE + """
</head>
<body>
<div class="container">

<h1>🔱 Pandit Ji License Manager</h1>
<p><a href="/logout">Logout</a></p>

{% if new_key %}
<div class="card">
<h2 class="green">New Key Generated!</h2>
<p>Copy your new key:</p>
<p class="key">{{new_key}}</p>
<p>Complete key is shown only once.</p>
</div>
{% endif %}

<div class="card">
<h2>Generate License Key</h2>
<form method="POST" action="/generate">
<input type="hidden" name="_csrf" value="{{csrf}}">
<select name="duration">
<option value="1">1 Day</option>
<option value="7">7 Days</option>
<option value="30">30 Days</option>
<option value="365">365 Days</option>
<option value="lifetime">Lifetime</option>
</select>
<input type="number" name="devices" value="1" min="1" max="10" required>
<button type="submit">Generate Key</button>
</form>
</div>

<div class="card">
<h2>All License Keys</h2>
<div class="scroll">
<table>
<tr>
<th>Key</th><th>Expiry</th><th>Status</th><th>Devices</th><th>Action</th>
</tr>
{% for k in keys %}
<tr>
<td class="key">****{{k.key_hint}}</td>
<td>{{k.expiry or 'Lifetime'}}</td>
<td>
{% if k.status == 'active' %}
<span class="green">Active</span>
{% else %}
<span class="red">Blocked</span>
{% endif %}
</td>
<td>{{k.used}} / {{k.max_devices}}</td>
<td>
<form method="POST" action="/toggle/{{k.id}}">
<input type="hidden" name="_csrf" value="{{csrf}}">
<button type="submit">
{% if k.status == 'active' %}Block{% else %}Unblock{% endif %}
</button>
</form>
</td>
</tr>
{% endfor %}
</table>
</div>
</div>

<div class="card">
<h2>Android Verification API</h2>
<p>POST /api/verify</p>
<p>Endpoint:</p>
<code>/api/verify</code>
</div>

</div>
</body>
</html>
"""


# -------- ADMIN LOGIN --------

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        check_csrf()

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "").strip()

        # Debug print — login ke baad hata dena
        print("USER:", repr(username), "| PASS:", repr(password))

        if username == ADMIN_USERNAME and password == ADMIN_PASSWORD:
            session.clear()
            session["admin"] = True
            csrf_token()
            return redirect("/")

        return render_template_string(
            LOGIN_HTML,
            error="Invalid username or password",
            csrf=csrf_token()
        )

    return render_template_string(
        LOGIN_HTML,
        error=None,
        csrf=csrf_token()
    )


# -------- DASHBOARD --------

@app.route("/")
@admin_required
def home():
    with get_db() as db:
        keys = db.execute("""
        SELECT l.*,
        (SELECT COUNT(*) FROM devices d WHERE d.license_id=l.id) AS used
        FROM licenses l
        ORDER BY l.id DESC
        """).fetchall()

    new_key = session.pop("new_key", None)

    return render_template_string(
        PANEL_HTML,
        keys=keys,
        new_key=new_key,
        csrf=csrf_token()
    )


# -------- GENERATE KEY --------

@app.route("/generate", methods=["POST"])
@admin_required
def generate():
    check_csrf()

    duration = request.form.get("duration")
    devices = request.form.get("devices", "1")

    if duration not in ["1", "7", "30", "365", "lifetime"]:
        abort(400)

    try:
        devices = int(devices)
    except ValueError:
        abort(400)

    if not 1 <= devices <= 10:
        abort(400)

    key = "PJ-" + secrets.token_hex(16).upper()

    expiry = None
    if duration != "lifetime":
        expiry = (current_time() + timedelta(days=int(duration))).isoformat()

    with get_db() as db:
        db.execute("""
        INSERT INTO licenses
        (key_hash,key_hint,expiry,status,max_devices,created)
        VALUES(?,?,?,?,?,?)
        """, (
            hash_key(key),
            key[-4:],
            expiry,
            "active",
            devices,
            current_time().isoformat()
        ))

    session["new_key"] = key
    return redirect("/")


# -------- BLOCK / UNBLOCK --------

@app.route("/toggle/<int:key_id>", methods=["POST"])
@admin_required
def toggle(key_id):
    check_csrf()

    with get_db() as db:
        item = db.execute(
            "SELECT status FROM licenses WHERE id=?",
            (key_id,)
        ).fetchone()

        if item is None:
            abort(404)

        status = "blocked" if item["status"] == "active" else "active"
        db.execute(
            "UPDATE licenses SET status=? WHERE id=?",
            (status, key_id)
        )

    return redirect("/")


# -------- ANDROID KEY VERIFY API --------

@app.route("/api/verify", methods=["POST"])
def verify():
    data = request.get_json(silent=True) or {}
    key = data.get("license_key", "")
    device = data.get("device_id", "")

    if not isinstance(key, str):
        return jsonify(valid=False), 400
    if not isinstance(device, str):
        return jsonify(valid=False), 400
    if not 8 <= len(key) <= 100:
        return jsonify(valid=False), 400
    if not 8 <= len(device) <= 128:
        return jsonify(valid=False), 400

    with get_db() as db:
        license_data = db.execute(
            "SELECT * FROM licenses WHERE key_hash=?",
            (hash_key(key),)
        ).fetchone()

        if not license_data:
            return jsonify(valid=False, message="Invalid Key"), 403

        if license_data["status"] != "active":
            return jsonify(valid=False, message="Blocked Key"), 403

        expiry = license_data["expiry"]
        if expiry:
            expiry_date = datetime.fromisoformat(expiry)
            if expiry_date <= current_time():
                return jsonify(valid=False, message="Expired Key"), 403

        existing = db.execute("""
        SELECT id FROM devices
        WHERE license_id=? AND device_id=?
        """, (license_data["id"], device)).fetchone()

        if not existing:
            count = db.execute("""
            SELECT COUNT(*) FROM devices WHERE license_id=?
            """, (license_data["id"],)).fetchone()[0]

            if count >= license_data["max_devices"]:
                return jsonify(valid=False, message="Device Limit Reached"), 403

            db.execute("""
            INSERT INTO devices (license_id,device_id)
            VALUES(?,?)
            """, (license_data["id"], device))

    return jsonify(valid=True, message="License Accepted")


# -------- LOGOUT --------

@app.route("/logout")
def logout():
    session.clear()
    return redirect("/login")


# -------- HEALTH CHECK --------

@app.route("/health")
def health():
    return jsonify(status="ok")


# -------- START SERVER --------

init_db()

if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=int(os.environ.get("PORT", 8080))
    )