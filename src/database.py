import sqlite3
import json
from datetime import datetime

import bcrypt
import pandas as pd

DB_PATH = "cyberphoria.db"
ROLES = ("Admin",)   # every account is an admin, each with its own login


def _conn():
    return sqlite3.connect(DB_PATH)


def init_db():
    conn = _conn()
    conn.execute("""CREATE TABLE IF NOT EXISTS scans (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        scanned_at TEXT, source TEXT, subject TEXT, sender TEXT,
        sender_domain TEXT, origin_ip TEXT,
        bert_prob REAL, header_score REAL, final_score REAL,
        risk_level TEXT, reasons TEXT,
        status TEXT DEFAULT 'New', notes TEXT DEFAULT '')""")
    # add newer columns to an existing database
    cols = [r[1] for r in conn.execute("PRAGMA table_info(scans)")]
    for name in ("message_key", "checks", "evidence_hash", "urls",
                 "updated_by", "updated_at"):
        if name not in cols:
            conn.execute(f"ALTER TABLE scans ADD COLUMN {name} TEXT")

    conn.execute("""CREATE TABLE IF NOT EXISTS users (
        username TEXT PRIMARY KEY,
        password_hash TEXT NOT NULL,
        role TEXT NOT NULL,
        created_at TEXT)""")
    conn.commit()
    conn.close()


# ---------------- scans ----------------
def save_scan(r: dict) -> int:
    conn = _conn()
    cur = conn.execute(
        """INSERT INTO scans (scanned_at, source, subject, sender, sender_domain,
           origin_ip, bert_prob, header_score, final_score, risk_level, reasons,
           message_key, checks, evidence_hash, urls)
           VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (r["scanned_at"], r["source"], r["subject"], r["sender"],
         r["sender_domain"], r["origin_ip"], r["bert_prob"], r["header_score"],
         r["final_score"], r["risk_level"], json.dumps(r["reasons"]),
         r["message_key"], json.dumps(r["checks"]) if r["checks"] else None,
         r["evidence_hash"], json.dumps(r["urls"])))
    conn.commit()
    scan_id = cur.lastrowid
    conn.close()
    return scan_id


def get_scans() -> pd.DataFrame:
    conn = _conn()
    df = pd.read_sql_query("SELECT * FROM scans ORDER BY id DESC", conn)
    conn.close()
    return df


def get_scan_by_key(key: str):
    conn = _conn()
    conn.row_factory = sqlite3.Row
    row = conn.execute(
        "SELECT * FROM scans WHERE message_key=? ORDER BY id DESC LIMIT 1",
        (key,)).fetchone()
    conn.close()
    return dict(row) if row else None


def update_status(scan_id: int, status: str, notes: str, user: str = ""):
    """Update a case and record who changed it and when."""
    conn = _conn()
    conn.execute(
        "UPDATE scans SET status=?, notes=?, updated_by=?, updated_at=? WHERE id=?",
        (status, notes, user, datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
         scan_id))
    conn.commit()
    conn.close()


# ---------------- users ----------------
def _hash(password: str) -> str:
    # bcrypt only uses the first 72 bytes of a password
    return bcrypt.hashpw(password.encode("utf-8")[:72], bcrypt.gensalt()).decode()


def create_user(username: str, password: str, role: str = "Admin") -> tuple:
    """Create a user. Returns (ok, message)."""
    username = username.strip().lower()
    if not username or not password:
        return False, "Username and password are required."
    if role not in ROLES:
        return False, "Invalid role."
    if len(password) < 8:
        return False, "Password must be at least 8 characters."
    conn = _conn()
    try:
        conn.execute(
            "INSERT INTO users (username, password_hash, role, created_at) "
            "VALUES (?,?,?,?)",
            (username, _hash(password), role,
             datetime.now().strftime("%Y-%m-%d %H:%M:%S")))
        conn.commit()
        return True, f"User '{username}' created."
    except sqlite3.IntegrityError:
        return False, f"User '{username}' already exists."
    finally:
        conn.close()


def verify_user(username: str, password: str):
    """Return the role if the login is correct, otherwise None."""
    conn = _conn()
    row = conn.execute(
        "SELECT password_hash, role FROM users WHERE username=?",
        (username.strip().lower(),)).fetchone()
    conn.close()
    if not row:
        return None
    try:
        ok = bcrypt.checkpw(password.encode("utf-8")[:72], row[0].encode())
    except ValueError:
        return None
    return row[1] if ok else None


def list_users() -> pd.DataFrame:
    conn = _conn()
    df = pd.read_sql_query(
        "SELECT username, role, created_at FROM users ORDER BY created_at", conn)
    conn.close()
    return df


def delete_user(username: str) -> tuple:
    """Delete a user. The last remaining Admin cannot be deleted."""
    conn = _conn()
    row = conn.execute("SELECT role FROM users WHERE username=?",
                       (username,)).fetchone()
    if not row:
        conn.close()
        return False, "User not found."
    if row[0] == "Admin":
        admins = conn.execute(
            "SELECT COUNT(*) FROM users WHERE role='Admin'").fetchone()[0]
        if admins <= 1:
            conn.close()
            return False, "You cannot delete the last Admin."
    conn.execute("DELETE FROM users WHERE username=?", (username,))
    conn.commit()
    conn.close()
    return True, f"User '{username}' deleted."


def set_password(username: str, new_password: str) -> tuple:
    if len(new_password) < 8:
        return False, "Password must be at least 8 characters."
    conn = _conn()
    cur = conn.execute("UPDATE users SET password_hash=? WHERE username=?",
                       (_hash(new_password), username))
    conn.commit()
    conn.close()
    return (cur.rowcount > 0,
            "Password updated." if cur.rowcount else "User not found.")


def ensure_admin(username: str, password: str):
    """Create the first Admin from the environment if no users exist yet."""
    conn = _conn()
    n = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    conn.close()
    if n == 0 and username and password:
        conn = _conn()
        conn.execute(
            "INSERT INTO users (username, password_hash, role, created_at) "
            "VALUES (?,?,?,?)",
            (username.strip().lower(), _hash(password), "Admin",
             datetime.now().strftime("%Y-%m-%d %H:%M:%S")))
        conn.commit()
        conn.close()