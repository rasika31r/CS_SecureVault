import os
import io
import struct
import sqlite3
import secrets
from datetime import datetime, timezone
from pathlib import Path

from flask import (
    Flask, render_template, request, send_file, session,
    flash, redirect, url_for, abort
)
from werkzeug.utils import secure_filename
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.exceptions import InvalidTag

BASE_DIR = Path(__file__).resolve().parent
DATABASE = BASE_DIR / "securevault.db"

# File format:
# MAGIC (4 bytes) | VERSION (1 byte) | SALT (16 bytes) | NONCE (12 bytes) | CIPHERTEXT+TAG
MAGIC = b"SVLT"
FORMAT_VERSION = 1
SALT_SIZE = 16
NONCE_SIZE = 12
HEADER_SIZE = len(MAGIC) + 1 + SALT_SIZE + NONCE_SIZE
MAX_FILE_SIZE = 10 * 1024 * 1024  # 10 MiB
MAX_PASSWORD_LENGTH = 256

app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.environ.get("FLASK_SECRET_KEY") or "dev-only-change-this-secret-key",
    MAX_CONTENT_LENGTH=MAX_FILE_SIZE + 1024 * 1024,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "0") == "1",
)


def get_db():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with get_db() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS operation_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                operation TEXT NOT NULL,
                file_size INTEGER NOT NULL,
                status TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
        """)


def record_operation(operation, file_size, status):
    # Intentionally do not store filenames, passwords, keys, file contents or salts.
    with get_db() as conn:
        conn.execute(
            "INSERT INTO operation_history (operation, file_size, status, created_at) VALUES (?, ?, ?, ?)",
            (operation, file_size, status, datetime.now(timezone.utc).isoformat(timespec="seconds"))
        )


def derive_key(password: str, salt: bytes) -> bytes:
    if not isinstance(password, str) or not password:
        raise ValueError("Enter a password.")
    if len(password) > MAX_PASSWORD_LENGTH:
        raise ValueError(f"Password must be {MAX_PASSWORD_LENGTH} characters or fewer.")
    kdf = Scrypt(salt=salt, length=32, n=2**14, r=8, p=1)
    return kdf.derive(password.encode("utf-8"))


def encrypt_bytes(data: bytes, original_filename: str, password: str) -> bytes:
    if len(data) > MAX_FILE_SIZE:
        raise ValueError("The selected file exceeds the 10 MB limit.")
    safe_name = secure_filename(original_filename) or "download"
    name_bytes = safe_name.encode("utf-8")
    if len(name_bytes) > 65535:
        raise ValueError("Filename is too long.")

    # Store the original safe filename inside the encrypted payload, not in plaintext metadata.
    plaintext = struct.pack("!H", len(name_bytes)) + name_bytes + data
    salt = secrets.token_bytes(SALT_SIZE)
    nonce = secrets.token_bytes(NONCE_SIZE)
    header = MAGIC + bytes([FORMAT_VERSION]) + salt + nonce
    key = derive_key(password, salt)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, header)
    return header + ciphertext


def decrypt_bytes(encrypted: bytes, password: str):
    if len(encrypted) < HEADER_SIZE + 16:
        raise ValueError("This is not a valid SecureVault file.")

    header = encrypted[:HEADER_SIZE]
    if header[:4] != MAGIC or header[4] != FORMAT_VERSION:
        raise ValueError("Unsupported or invalid SecureVault file.")

    salt_start = 5
    salt = header[salt_start:salt_start + SALT_SIZE]
    nonce_start = salt_start + SALT_SIZE
    nonce = header[nonce_start:nonce_start + NONCE_SIZE]
    ciphertext = encrypted[HEADER_SIZE:]

    key = derive_key(password, salt)
    try:
        plaintext = AESGCM(key).decrypt(nonce, ciphertext, header)
    except InvalidTag:
        # Same message for a wrong password and tampered ciphertext.
        raise ValueError("Decryption failed. Check the password and encrypted file.")

    if len(plaintext) < 2:
        raise ValueError("Encrypted file payload is invalid.")
    name_length = struct.unpack("!H", plaintext[:2])[0]
    if len(plaintext) < 2 + name_length:
        raise ValueError("Encrypted file payload is invalid.")
    stored_name = plaintext[2:2 + name_length].decode("utf-8", errors="strict")
    safe_name = secure_filename(stored_name) or "decrypted-file"
    original_data = plaintext[2 + name_length:]
    if len(original_data) > MAX_FILE_SIZE:
        raise ValueError("Decrypted file exceeds the permitted size.")
    return original_data, safe_name


def get_csrf_token():
    if "_csrf_token" not in session:
        session["_csrf_token"] = secrets.token_urlsafe(32)
    return session["_csrf_token"]


@app.context_processor
def inject_csrf_token():
    return {"csrf_token": get_csrf_token}


@app.before_request
def check_csrf():
    if request.method == "POST":
        sent = request.form.get("csrf_token", "")
        expected = session.get("_csrf_token", "")
        if not expected or not secrets.compare_digest(sent, expected):
            abort(400, description="Invalid or missing form security token. Refresh and try again.")


@app.after_request
def security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; style-src 'self'; script-src 'self'; "
        "img-src 'self' data:; form-action 'self'; frame-ancestors 'none'"
    )
    return response


@app.errorhandler(413)
def too_large(_error):
    flash("Upload is too large. The maximum allowed file size is 10 MB.", "error")
    return redirect(url_for("index")), 303


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/encrypt", methods=["POST"])
def encrypt_route():
    uploaded = request.files.get("file")
    password = request.form.get("password", "")
    confirm = request.form.get("confirm_password", "")

    if not uploaded or not uploaded.filename:
        flash("Please select a file to encrypt.", "error")
        return redirect(url_for("index"))
    if not password or len(password) < 12:
        flash("Use a passphrase of at least 12 characters.", "error")
        return redirect(url_for("index"))
    if password != confirm:
        flash("The password and confirmation do not match.", "error")
        return redirect(url_for("index"))

    data = uploaded.read(MAX_FILE_SIZE + 1)
    try:
        encrypted = encrypt_bytes(data, uploaded.filename, password)
    except (ValueError, UnicodeError) as exc:
        record_operation("ENCRYPT", len(data), "FAILED")
        flash(str(exc), "error")
        return redirect(url_for("index"))

    output_name = (secure_filename(uploaded.filename) or "file") + ".svault"
    record_operation("ENCRYPT", len(data), "SUCCESS")
    return send_file(
        io.BytesIO(encrypted),
        mimetype="application/octet-stream",
        as_attachment=True,
        download_name=output_name,
        max_age=0
    )


@app.route("/decrypt", methods=["POST"])
def decrypt_route():
    uploaded = request.files.get("file")
    password = request.form.get("password", "")

    if not uploaded or not uploaded.filename:
        flash("Please select a .svault file to decrypt.", "error")
        return redirect(url_for("index"))
    if not password:
        flash("Enter the decryption password.", "error")
        return redirect(url_for("index"))

    encrypted = uploaded.read(MAX_FILE_SIZE + 1024)
    try:
        original_data, output_name = decrypt_bytes(encrypted, password)
    except (ValueError, UnicodeError) as exc:
        record_operation("DECRYPT", len(encrypted), "FAILED")
        flash(str(exc), "error")
        return redirect(url_for("index"))

    record_operation("DECRYPT", len(original_data), "SUCCESS")
    return send_file(
        io.BytesIO(original_data),
        mimetype="application/octet-stream",
        as_attachment=True,
        download_name=output_name,
        max_age=0
    )


@app.route("/history")
def history():
    with get_db() as conn:
        rows = conn.execute(
            "SELECT id, operation, file_size, status, created_at "
            "FROM operation_history ORDER BY id DESC LIMIT 50"
        ).fetchall()
    return render_template("history.html", records=rows)


@app.route("/about")
def about():
    return render_template("about.html")


@app.cli.command("init-db")
def init_db_command():
    init_db()
    print("SecureVault database initialized.")


init_db()

if __name__ == "__main__":
    # Local development only. Use a production WSGI server for deployment.
    app.run(host="127.0.0.1", port=5000, debug=False)
