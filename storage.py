import datetime
import hashlib
import sqlite3

import pandas as pd

from config import DB_PATH


def init_db():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                scan_type TEXT,
                input_hash TEXT,
                result TEXT,
                confidence REAL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS feedback (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                scan_type TEXT,
                input_hash TEXT,
                result TEXT,
                feedback TEXT
            )
            """
        )
        conn.commit()


def hash_input(input_data) -> str:
    return hashlib.sha256(str(input_data).encode()).hexdigest()[:16]


def log_scan(scan_type, input_data, result, confidence):
    init_db()
    ts = datetime.datetime.utcnow().isoformat()
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            (
                "INSERT INTO scans "
                "(timestamp, scan_type, input_hash, result, confidence) "
                "VALUES (?, ?, ?, ?, ?)"
            ),
            (ts, scan_type, hash_input(input_data), result, float(confidence)),
        )
        conn.commit()


def get_scan_history(limit=200):
    init_db()
    with sqlite3.connect(DB_PATH) as conn:
        return pd.read_sql_query(
            "SELECT * FROM scans ORDER BY timestamp DESC LIMIT ?",
            conn,
            params=(limit,),
        )


def clear_scan_history():
    init_db()
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("DELETE FROM scans")
        conn.commit()


def log_feedback(scan_type, input_data, result, feedback):
    init_db()
    ts = datetime.datetime.utcnow().isoformat()
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            (
                "INSERT INTO feedback "
                "(timestamp, scan_type, input_hash, result, feedback) "
                "VALUES (?, ?, ?, ?, ?)"
            ),
            (ts, scan_type, hash_input(input_data), result, feedback),
        )
        conn.commit()


def get_feedback_history(limit=200):
    init_db()
    with sqlite3.connect(DB_PATH) as conn:
        return pd.read_sql_query(
            "SELECT * FROM feedback ORDER BY timestamp DESC LIMIT ?",
            conn,
            params=(limit,),
        )
