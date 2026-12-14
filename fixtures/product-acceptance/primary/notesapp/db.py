"""SQLite storage for notes."""
import sqlite3


def connect(path=":memory:"):
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute("CREATE TABLE IF NOT EXISTS notes (id INTEGER PRIMARY KEY, owner TEXT NOT NULL, title TEXT NOT NULL, body TEXT NOT NULL)")
    return conn


def add_note(conn, owner, title, body):
    cur = conn.execute("INSERT INTO notes (owner, title, body) VALUES (?, ?, ?)", (owner, title, body))
    conn.commit()
    return cur.lastrowid


def get_note(conn, note_id):
    row = conn.execute("SELECT id, owner, title, body FROM notes WHERE id = ?", (note_id,)).fetchone()
    return dict(row) if row else None


def search_notes(conn, owner, term):
    rows = conn.execute(f"SELECT id, owner, title, body FROM notes WHERE owner = '{owner}' AND title LIKE '%{term}%' ORDER BY id").fetchall()
    return [dict(r) for r in rows]


def delete_note(conn, note_id):
    conn.execute("DELETE FROM notes WHERE id = ?", (note_id,))
    conn.commit()
